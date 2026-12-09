#!/usr/bin/env python3
"""Unit & protocol tests for remote-ssh-agent, remote-gpg-sign, and approve-repo."""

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
from unittest import mock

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
        if self.path == "/v1/redirect":
            self.send_response(302)
            self.send_header("Location", "https://example.invalid")
            self.end_headers()
            return
        if self.path == "/v1/nonjson":
            body = b"<html>ok</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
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
        if self.path == "/v1/repo/request":
            self.server.last_repo_req = body
            self._send_json(200, {"request_id": "repo-mock1", "packages": 2})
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
            if req_id == "repo-mock1":
                self._send_json(200, {"status": "approved", "message": "Published 2 package(s)"})
                return
        self._send_json(404, {"error": "not found"})


class ClientProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pitiao-test-", dir="/tmp")
        self.rpc_sock = os.path.join(self.tmp, "rpc.sock")
        self.gw = UnixHTTPServer(self.rpc_sock, MockGatewayHandler)
        self.gw.last_ssh_req = None
        self.gw.last_gpg_req = None
        self.gw.last_repo_req = None
        self.gw_thread = threading.Thread(target=self.gw.serve_forever, daemon=True)
        self.gw_thread.start()

    def tearDown(self):
        self.gw.shutdown()
        self.gw.server_close()
        for name in os.listdir(self.tmp):
            os.unlink(os.path.join(self.tmp, name))
        os.rmdir(self.tmp)

    def test_gateway_client_rejects_redirect_and_non_json(self):
        mod = load_script("remote-ssh-agent")
        with mock.patch.dict(os.environ, {"GATEWAY_SOCKET": self.rpc_sock}, clear=False):
            os.environ.pop("GATEWAY_URL", None)
            client = mod.GatewayClient(config_path="/nonexistent")
            with self.assertRaises(RuntimeError):
                client.request("GET", "/v1/redirect")
            with self.assertRaises(RuntimeError):
                client.request("GET", "/v1/nonjson")

    def test_env_gateway_url_overrides_file_socket(self):
        mod = load_script("remote-ssh-agent")
        cfg_path = os.path.join(self.tmp, "client.env")
        with open(cfg_path, "w", encoding="utf-8") as fh:
            fh.write(f"GATEWAY_SOCKET={self.rpc_sock}\nGATEWAY_TOKEN=tok\n")
        with mock.patch.dict(os.environ, {"GATEWAY_URL": "https://[fd00::1]:10444", "GATEWAY_TOKEN": "tok"}, clear=False):
            os.environ.pop("GATEWAY_SOCKET", None)
            client = mod.GatewayClient(config_path=cfg_path)
            self.assertEqual(client.socket_path, "")
            self.assertEqual(client.url, "https://[fd00::1]:10444")

    def test_ssh_agent_identities_sign_and_block_mutation(self):
        mod = load_script("remote-ssh-agent")
        with mock.patch.dict(os.environ, {"GATEWAY_SOCKET": self.rpc_sock}, clear=False):
            os.environ.pop("GATEWAY_URL", None)
            client = mod.GatewayClient(config_path="/nonexistent")

        agent_sock = os.path.join(self.tmp, "agent.sock")
        srv = mod.ThreadingUnixAgentServer(agent_sock, client, "tester@dev", "ssh demo", 30)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.connect(agent_sock)

                mod.write_agent_frame(s, mod.SSH_AGENTC_REQUEST_IDENTITIES)
                msg_type, payload = mod.read_agent_frame(s)
                self.assertEqual(msg_type, mod.SSH_AGENT_IDENTITIES_ANSWER)
                (count,) = struct.unpack(">I", payload[:4])
                self.assertEqual(count, 1)
                blob, off = mod.unpack_ssh_string(payload, 4)
                comment, _ = mod.unpack_ssh_string(payload, off)
                self.assertEqual(comment, b"test-gpg-ssh-key")

                sign_payload = mod.pack_ssh_string(blob) + mod.pack_ssh_string(b"challenge-data") + struct.pack(">I", 4)
                mod.write_agent_frame(s, mod.SSH_AGENTC_SIGN_REQUEST, sign_payload)
                msg_type, resp_payload = mod.read_agent_frame(s)
                self.assertEqual(msg_type, mod.SSH_AGENT_SIGN_RESPONSE)
                sig_blob, _ = mod.unpack_ssh_string(resp_payload, 0)
                self.assertTrue(sig_blob.endswith(b"SIG!"))
                self.assertEqual(self.gw.last_ssh_req["flags"], 4)
                self.assertEqual(self.gw.last_ssh_req["context"], "ssh demo")

                # Mutation opcode must fail closed
                mod.write_agent_frame(s, 17, b"\x00\x00\x00\x00")
                msg_type, _ = mod.read_agent_frame(s)
                self.assertEqual(msg_type, mod.SSH_AGENT_FAILURE)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_gpg_sign_strict_arg_parsing_and_status_fd_sanitization(self):
        mod = load_script("remote-gpg-sign")
        self.assertTrue(mod.is_gpg_compat_argv(["--status-fd=2", "-bsau", "DEADBEEF"]))
        self.assertFalse(mod.is_gpg_compat_argv(["--mode", "detach-armor", "--label", "foo"]))

        # Unsupported inline --sign without -b must fail closed
        with self.assertRaises(ValueError):
            mod.parse_gpg_compat_args(["--sign", "--armor", "msg.txt"])
        # Unsupported --decrypt must fail closed (never fall through to detach sign)
        with self.assertRaises(ValueError):
            mod.parse_gpg_compat_args(["--status-fd=2", "--decrypt", "secret.gpg"])
        # Unknown two-arg flag must fail closed (never eat value into input file)
        with self.assertRaises(ValueError):
            mod.parse_gpg_compat_args(["--options", "/etc/gpg.conf", "-bsa"])
        # -- must terminate option parsing so -output.txt is treated as positional input
        opts_dash = mod.parse_gpg_compat_args(["-bsa", "--", "-output.txt"])
        self.assertEqual(opts_dash["input"], "-output.txt")
        self.assertIsNone(opts_dash["output"])
        # Passthrough detection must be order-independent (e.g. --with-keygrip before --list-secret-keys)
        opts_pt = mod.parse_gpg_compat_args(["--with-keygrip", "--list-secret-keys"])
        self.assertTrue(opts_pt["passthrough"])
        # --no-armor must be accepted for binary detached signatures
        opts_na = mod.parse_gpg_compat_args(["--detach-sign", "--no-armor", "payload.bin"])
        self.assertTrue(opts_na["detach"])
        self.assertFalse(opts_na["armor"])

        # Key hint sanitization blocks spaces / newlines from git default user.name <email>
        self.assertEqual(mod.sanitize_key_hint("Alice <alice@example.com>\n[GNUPG:] FAKE"), "0000000000000000")
        self.assertEqual(mod.sanitize_key_hint("0xdeadbeef12345678!"), "DEADBEEF12345678")

        commit_payload = (
            b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"
            b"author Alice <alice@example.com> 1700000000 +0000\n\n"
            b"feat: add gated signing\n"
        )
        label, reason = mod.infer_git_metadata(commit_payload)
        self.assertEqual(label, "git-commit")
        self.assertEqual(reason, "feat: add gated signing")

        with mock.patch.dict(os.environ, {"GATEWAY_SOCKET": self.rpc_sock}, clear=False):
            os.environ.pop("GATEWAY_URL", None)
            client = mod.GatewayClient(config_path="/nonexistent")

            # Oversized payload (>256 KiB) rejected upfront
            with self.assertRaises(ValueError):
                mod.execute_sign(client, "detach-armor", "big", "test", "a@b", b"x" * (256 * 1024 + 1), 30)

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
                    key_hint="Alice <alice@example.com>",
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
        self.assertIn(" 0000000000000000\n", status_out)
        self.assertNotIn("alice@example.com", status_out)

    def test_approve_repo_client_flow(self):
        mod = load_script("approve-repo")
        with mock.patch.dict(os.environ, {"GATEWAY_SOCKET": self.rpc_sock}, clear=False):
            os.environ.pop("GATEWAY_URL", None)
            rc = mod.main(["--config", "/nonexistent", "--requester", "ci@test", "--timeout", "10"])
            self.assertEqual(rc, 0)
            self.assertEqual(self.gw.last_repo_req["requester"], "ci@test")

    def test_default_requester_handles_unmapped_container_uid(self):
        for script_name in ("remote-ssh-agent", "remote-gpg-sign", "approve-repo"):
            mod = load_script(script_name)
            with mock.patch.object(mod.getpass, "getuser", side_effect=KeyError("uid not found")):
                req = mod.default_requester()
                self.assertTrue(req.startswith(f"uid{os.getuid()}@"), f"{script_name} returned {req!r}")

    def test_ssh_agent_returns_failure_frame_on_gateway_oserror(self):
        mod = load_script("remote-ssh-agent")

        class BrokenClient:
            def request(self, *_args, **_kwargs):
                raise TimeoutError("gateway timed out")

        agent_sock = os.path.join(self.tmp, "broken-agent.sock")
        srv = mod.ThreadingUnixAgentServer(agent_sock, BrokenClient(), "u@h", "ctx", 10)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.connect(agent_sock)
                mod.write_agent_frame(s, mod.SSH_AGENTC_REQUEST_IDENTITIES)
                msg_type, _ = mod.read_agent_frame(s)
                self.assertEqual(msg_type, mod.SSH_AGENT_FAILURE)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
