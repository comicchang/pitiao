#!/usr/bin/env python3
"""Unit & protocol tests for remote-ssh-agent and remote-gpg-sign."""

import base64
import http.server
import importlib.machinery
import importlib.util
import json
import os
import socket
import socketserver
import struct
import tempfile
import threading
import unittest


SCRIPTS_DIR = os.environ.get("SCRIPTS_DIR", os.path.dirname(os.path.abspath(__file__)))


def load_script(name):
    path = os.path.join(SCRIPTS_DIR, name)
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class UnixHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    address_family = socket.AF_UNIX
    daemon_threads = True


class MockGatewayHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, _fmt, *_args):
        pass

    def _send_json(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/v1/ssh-agent/identities":
            key_blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 4) + b"TEST"
            self._send_json(
                200,
                {
                    "identities": [
                        {
                            "key_blob_base64": base64.b64encode(key_blob).decode("ascii"),
                            "comment": "test-gpg-ssh-key",
                            "fingerprint": "SHA256:testfp",
                        }
                    ]
                },
            )
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/v1/ssh-agent/sign":
            self.server.last_ssh_req = body
            self._send_json(200, {"request_id": "ssh-mock1", "ssh_user": "alice", "service": "ssh-connection"})
            return
        if self.path == "/v1/gpg/sign":
            self.server.last_gpg_req = body
            self._send_json(200, {"request_id": "gpg-mock1", "sha256": "deadbeef"})
            return
        if self.path == "/v1/wait":
            req_id = body.get("request_id")
            if req_id == "ssh-mock1":
                sig = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 4) + b"SIG!"
                self._send_json(
                    200,
                    {"status": "approved", "message": "ok", "signature": base64.b64encode(sig).decode("ascii")},
                )
                return
            if req_id == "gpg-mock1":
                self._send_json(
                    200,
                    {
                        "status": "approved",
                        "message": "ok",
                        "signature": "-----BEGIN PGP SIGNATURE-----\nMOCK\n-----END PGP SIGNATURE-----\n",
                    },
                )
                return
        self._send_json(404, {"error": "not found"})


class ClientProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ocgw-test-", dir="/tmp")
        self.rpc_sock = os.path.join(self.tmp, "rpc.sock")
        self.gw = UnixHTTPServer(self.rpc_sock, MockGatewayHandler)
        self.gw.last_ssh_req = None
        self.gw.last_gpg_req = None
        self.gw_thread = threading.Thread(target=self.gw.serve_forever, daemon=True)
        self.gw_thread.start()

    def tearDown(self):
        self.gw.shutdown()
        self.gw.server_close()
        for name in os.listdir(self.tmp):
            os.unlink(os.path.join(self.tmp, name))
        os.rmdir(self.tmp)

    def test_ssh_agent_identities_sign_and_block_mutation(self):
        mod = load_script("remote-ssh-agent")
        os.environ["GATEWAY_SOCKET"] = self.rpc_sock
        os.environ.pop("GATEWAY_URL", None)
        client = mod.GatewayClient(config_path="/nonexistent")

        agent_sock = os.path.join(self.tmp, "agent.sock")
        srv = mod.ThreadingUnixAgentServer(agent_sock, client, "tester@dev", "ssh demo", 30)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.connect(agent_sock)

                # 1. Request identities
                mod.write_agent_frame(s, mod.SSH_AGENTC_REQUEST_IDENTITIES)
                msg_type, payload = mod.read_agent_frame(s)
                self.assertEqual(msg_type, mod.SSH_AGENT_IDENTITIES_ANSWER)
                (count,) = struct.unpack(">I", payload[:4])
                self.assertEqual(count, 1)
                blob, off = mod.unpack_ssh_string(payload, 4)
                comment, _ = mod.unpack_ssh_string(payload, off)
                self.assertEqual(comment, b"test-gpg-ssh-key")

                # 2. Request signature
                sign_payload = mod.pack_ssh_string(blob) + mod.pack_ssh_string(b"challenge-data") + struct.pack(">I", 4)
                mod.write_agent_frame(s, mod.SSH_AGENTC_SIGN_REQUEST, sign_payload)
                msg_type, resp_payload = mod.read_agent_frame(s)
                self.assertEqual(msg_type, mod.SSH_AGENT_SIGN_RESPONSE)
                sig_blob, _ = mod.unpack_ssh_string(resp_payload, 0)
                self.assertTrue(sig_blob.endswith(b"SIG!"))
                self.assertEqual(self.gw.last_ssh_req["flags"], 4)
                self.assertEqual(self.gw.last_ssh_req["context"], "ssh demo")

                # 3. Block key mutation (SSH_AGENTC_ADD_IDENTITY = 17)
                mod.write_agent_frame(s, 17, b"\x00\x00\x00\x00")
                msg_type, _ = mod.read_agent_frame(s)
                self.assertEqual(msg_type, mod.SSH_AGENT_FAILURE)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_gpg_sign_git_compat_and_status_fd(self):
        mod = load_script("remote-gpg-sign")
        self.assertTrue(mod.is_gpg_compat_argv(["--status-fd=2", "-bsau", "DEADBEEF"]))
        self.assertFalse(mod.is_gpg_compat_argv(["--mode", "detach-armor", "--label", "foo"]))

        opts = mod.parse_gpg_compat_args(["--status-fd=2", "-bsau", "DEADBEEF"])
        self.assertEqual(opts["status_fd"], 2)
        self.assertTrue(opts["detach"])
        self.assertTrue(opts["armor"])
        self.assertEqual(opts["key_hint"], "DEADBEEF")

        commit_payload = (
            b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"
            b"author Alice <alice@example.com> 1700000000 +0000\n\n"
            b"feat: add gated signing\n"
        )
        label, reason = mod.infer_git_metadata(commit_payload)
        self.assertEqual(label, "git-commit")
        self.assertEqual(reason, "feat: add gated signing")

        os.environ["GATEWAY_SOCKET"] = self.rpc_sock
        os.environ.pop("GATEWAY_URL", None)
        client = mod.GatewayClient(config_path="/nonexistent")

        r_fd, w_fd = os.pipe()
        try:
            sig = mod.execute_sign(
                client=client,
                mode="detach-armor",
                label=label,
                reason=reason,
                requester="alice@dev",
                payload=commit_payload,
                timeout=30,
                status_fd=w_fd,
                key_hint="DEADBEEF",
            )
            os.close(w_fd)
            w_fd = None
            status_out = os.read(r_fd, 4096).decode("utf-8")
        finally:
            os.close(r_fd)
            if w_fd is not None:
                os.close(w_fd)

        self.assertIn("-----BEGIN PGP SIGNATURE-----", sig.decode("utf-8"))
        self.assertIn("[GNUPG:] BEGIN_SIGNING\n", status_out)
        self.assertIn("[GNUPG:] SIG_CREATED D 22 8 00 ", status_out)
        self.assertEqual(self.gw.last_gpg_req["mode"], "detach-armor")
        self.assertEqual(self.gw.last_gpg_req["label"], "git-commit")


if __name__ == "__main__":
    unittest.main()
