package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	sshAgentFailure           byte = 5
	sshAgentRequestIdentities byte = 11
	sshAgentIdentitiesAnswer  byte = 12
	sshAgentSignRequest       byte = 13
	sshAgentSignResponse      byte = 14

	maxSSHAgentFrameBytes = 256 << 10
)

type sshIdentity struct {
	KeyBlobB64  string `json:"key_blob_base64"`
	Comment     string `json:"comment"`
	Fingerprint string `json:"fingerprint"`
}

func sshKeyFingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func readSSHString(b []byte) (val []byte, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b[:4])
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func appendSSHString(dst, s []byte) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, s...)
}

func readAgentFrame(r io.Reader) (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(hdr[:])
	if length == 0 || length > maxSSHAgentFrameBytes {
		return 0, nil, fmt.Errorf("invalid ssh-agent frame length: %d", length)
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

func writeAgentFrame(w io.Writer, msgType byte, payload []byte) error {
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(1+len(payload)))
	hdr[4] = msgType
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// parseSSHSignData inspects the raw SSH_AGENTC_SIGN_REQUEST data blob per RFC 4252 §7
// so the operator sees cryptographically bound username/service/algorithm (unforgeable by client metadata).
func parseSSHSignData(data []byte) (user, service, algorithm string) {
	if bytes.HasPrefix(data, []byte("SSHSIG")) {
		return "(sshsig)", "sshsig", "sshsig"
	}
	// RFC 4252 §7:
	//   string session_id
	//   byte   SSH_MSG_USERAUTH_REQUEST (50)
	//   string user_name
	//   string service_name ("ssh-connection")
	//   string "publickey"
	//   bool   TRUE (1)
	//   string algorithm
	//   string public_key_blob
	_, rest, ok := readSSHString(data)
	if !ok || len(rest) < 1 || rest[0] != 50 {
		return "(custom-blob)", "unknown", "unknown"
	}
	rest = rest[1:]
	u, rest, ok := readSSHString(rest)
	if !ok {
		return "(custom-blob)", "unknown", "unknown"
	}
	svc, rest, ok := readSSHString(rest)
	if !ok {
		return string(u), "unknown", "unknown"
	}
	method, rest, ok := readSSHString(rest)
	if !ok || string(method) != "publickey" || len(rest) < 1 || rest[0] != 1 {
		return string(u), string(svc), "unknown"
	}
	alg, _, ok := readSSHString(rest[1:])
	if !ok {
		return string(u), string(svc), "unknown"
	}
	return string(u), string(svc), string(alg)
}

func resolveUpstreamSSHAgentSock(cfg *Config) (string, error) {
	if strings.TrimSpace(cfg.UpstreamSSHAuthSock) != "" {
		return cfg.UpstreamSSHAuthSock, nil
	}
	out, err := exec.Command("gpgconf", "--list-dirs", "agent-ssh-socket").Output()
	if err != nil {
		return "", fmt.Errorf("cannot detect gpg-agent SSH socket: %w", err)
	}
	sock := strings.TrimSpace(string(out))
	if sock == "" {
		return "", errors.New("gpgconf returned empty agent-ssh-socket")
	}
	return sock, nil
}

func resolveSSHKeygrips(cfg *Config) ([]string, error) {
	if strings.TrimSpace(cfg.GPGSSHKeygrip) != "" {
		var res []string
		for _, p := range strings.Split(cfg.GPGSSHKeygrip, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				res = append(res, p)
			}
		}
		if len(res) > 0 {
			return res, nil
		}
	}
	out, err := exec.Command("gpg-connect-agent", "keyinfo --ssh-list", "/bye").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("gpg-connect-agent keyinfo --ssh-list failed: %s", strings.TrimSpace(string(out)))
	}
	var grips []string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "S" && fields[1] == "KEYINFO" {
			grips = append(grips, fields[2])
		}
	}
	if len(grips) == 0 {
		return nil, errors.New("no SSH authentication subkey found in gpg-agent (check sshcontrol)")
	}
	return grips, nil
}

func fetchSSHIdentities(cfg *Config) ([]sshIdentity, error) {
	sock, err := resolveUpstreamSSHAgentSock(cfg)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("unix", sock, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial upstream ssh-agent %s: %w", sock, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if err := writeAgentFrame(conn, sshAgentRequestIdentities, nil); err != nil {
		return nil, err
	}
	msgType, payload, err := readAgentFrame(conn)
	if err != nil {
		return nil, err
	}
	if msgType != sshAgentIdentitiesAnswer || len(payload) < 4 {
		return nil, fmt.Errorf("unexpected ssh-agent identities response type=%d", msgType)
	}
	count := binary.BigEndian.Uint32(payload[:4])
	rest := payload[4:]
	ids := make([]sshIdentity, 0, count)
	for i := uint32(0); i < count; i++ {
		blob, r1, ok := readSSHString(rest)
		if !ok {
			return nil, errors.New("truncated identity key blob")
		}
		comment, r2, ok := readSSHString(r1)
		if !ok {
			return nil, errors.New("truncated identity comment")
		}
		rest = r2
		ids = append(ids, sshIdentity{
			KeyBlobB64:  base64.StdEncoding.EncodeToString(blob),
			Comment:     string(comment),
			Fingerprint: sshKeyFingerprint(blob),
		})
	}
	return ids, nil
}

func presetPassphrase(keygrip, passphrase string, ttlSec int) error {
	hexPass := strings.ToUpper(hex.EncodeToString([]byte(passphrase)))
	cmd := exec.Command("gpg-connect-agent")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("PRESET_PASSPHRASE %s %d %s\n/bye\n", keygrip, ttlSec, hexPass))
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK") {
		return fmt.Errorf("PRESET_PASSPHRASE failed (ensure allow-preset-passphrase in gpg-agent.conf): %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func forwardSignToUpstreamAgent(sock string, keyBlob, data []byte, flags uint32) ([]byte, error) {
	conn, err := net.DialTimeout("unix", sock, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial upstream ssh-agent: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	var reqPayload []byte
	reqPayload = appendSSHString(reqPayload, keyBlob)
	reqPayload = appendSSHString(reqPayload, data)
	var flagBuf [4]byte
	binary.BigEndian.PutUint32(flagBuf[:], flags)
	reqPayload = append(reqPayload, flagBuf[:]...)

	if err := writeAgentFrame(conn, sshAgentSignRequest, reqPayload); err != nil {
		return nil, err
	}
	msgType, respPayload, err := readAgentFrame(conn)
	if err != nil {
		return nil, err
	}
	if msgType == sshAgentFailure {
		return nil, errInvalidPassphrase
	}
	if msgType != sshAgentSignResponse {
		return nil, fmt.Errorf("unexpected ssh-agent sign response type=%d", msgType)
	}
	sigBlob, _, ok := readSSHString(respPayload)
	if !ok || len(sigBlob) == 0 {
		return nil, errors.New("malformed signature response from upstream ssh-agent")
	}
	return sigBlob, nil
}

// signSSHViaGPGAgent unlocks ONLY the SSH authentication subkey for this single
// SSH_AGENTC_SIGN_REQUEST via PRESET_PASSPHRASE, obtains the signature blob from
// the host's real S.gpg-agent.ssh, and immediately clears the passphrase cache.
func signSSHViaGPGAgent(cfg *Config, spec *sshSignSpec, passphrase string) (string, error) {
	if spec == nil || len(spec.KeyBlob) == 0 || len(spec.DataToSign) == 0 {
		return "", errors.New("empty SSH sign request")
	}
	sum := sha256.Sum256(spec.DataToSign)
	if hex.EncodeToString(sum[:]) != spec.DataSHA256 {
		return "", errors.New("TOCTOU detected: SSH sign payload SHA256 mismatch")
	}

	sock, err := resolveUpstreamSSHAgentSock(cfg)
	if err != nil {
		return "", err
	}
	keygrips, err := resolveSSHKeygrips(cfg)
	if err != nil {
		return "", err
	}

	// Safety net TTL for PRESET_PASSPHRASE; always cleared immediately on exit when SSHUnlockTTL == 0.
	presetTTL := 15
	if cfg.SSHUnlockTTL > 0 {
		presetTTL = cfg.SSHUnlockTTL
	}

	clearAll := func() {
		for _, g := range keygrips {
			clearGPGCache(g)
		}
	}

	// Ensure stale cache doesn't bypass passphrase verification.
	clearAll()

	for _, g := range keygrips {
		if err := presetPassphrase(g, passphrase, presetTTL); err != nil {
			clearAll()
			return "", err
		}
	}

	sigBlob, err := forwardSignToUpstreamAgent(sock, spec.KeyBlob, spec.DataToSign, spec.Flags)
	if err != nil {
		clearAll()
		return "", err
	}
	if cfg.SSHUnlockTTL <= 0 {
		clearAll()
	}
	return base64.StdEncoding.EncodeToString(sigBlob), nil
}

// serveLocalSSHAgentSocket exposes a gated SSH_AUTH_SOCK Unix socket.
// Containers or local agents only mount this socket (never .gnupg or real S.gpg-agent.ssh).
func (s *gatewayServer) serveLocalSSHAgentSocket(sockPath string) error {
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return err
	}
	_ = os.Chmod(sockPath, 0o660)
	log.Printf("Gated SSH_AUTH_SOCK proxy listening on %s", sockPath)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			go s.handleLocalSSHAgentConn(conn)
		}
	}()
	return nil
}

func (s *gatewayServer) handleLocalSSHAgentConn(conn net.Conn) {
	defer conn.Close()
	for {
		_ = conn.SetReadDeadline(time.Now().Add(time.Duration(s.cfg.ApprovalTimeout+60) * time.Second))
		msgType, payload, err := readAgentFrame(conn)
		if err != nil {
			return
		}
		switch msgType {
		case sshAgentRequestIdentities:
			ids, err := fetchSSHIdentities(s.cfg)
			if err != nil {
				_ = writeAgentFrame(conn, sshAgentFailure, nil)
				continue
			}
			var out []byte
			var cnt [4]byte
			binary.BigEndian.PutUint32(cnt[:], uint32(len(ids)))
			out = append(out, cnt[:]...)
			for _, id := range ids {
				blob, err := base64.StdEncoding.DecodeString(id.KeyBlobB64)
				if err != nil {
					continue
				}
				out = appendSSHString(out, blob)
				out = appendSSHString(out, []byte(id.Comment))
			}
			_ = writeAgentFrame(conn, sshAgentIdentitiesAnswer, out)

		case sshAgentSignRequest:
			keyBlob, r1, ok := readSSHString(payload)
			if !ok {
				_ = writeAgentFrame(conn, sshAgentFailure, nil)
				continue
			}
			data, r2, ok := readSSHString(r1)
			if !ok || len(r2) < 4 {
				_ = writeAgentFrame(conn, sshAgentFailure, nil)
				continue
			}
			flags := binary.BigEndian.Uint32(r2[:4])
			req, err := s.createSSHSignRequest("local-ssh-agent", "local SSH_AUTH_SOCK", keyBlob, data, flags, s.cfg.ApprovalTimeout)
			if err != nil {
				_ = writeAgentFrame(conn, sshAgentFailure, nil)
				continue
			}
			select {
			case <-req.done:
			case <-time.After(time.Duration(s.cfg.ApprovalTimeout+15) * time.Second):
				_ = writeAgentFrame(conn, sshAgentFailure, nil)
				continue
			}
			st, _, sigB64, _, _ := req.snapshot()
			if st != stateApproved || sigB64 == "" {
				_ = writeAgentFrame(conn, sshAgentFailure, nil)
				continue
			}
			sigBlob, err := base64.StdEncoding.DecodeString(sigB64)
			if err != nil {
				_ = writeAgentFrame(conn, sshAgentFailure, nil)
				continue
			}
			var respPayload []byte
			respPayload = appendSSHString(respPayload, sigBlob)
			_ = writeAgentFrame(conn, sshAgentSignResponse, respPayload)

		default:
			// Explicitly reject ADD/REMOVE/LOCK/EXTENSION frames from untrusted clients.
			_ = writeAgentFrame(conn, sshAgentFailure, nil)
		}
	}
}
