package main

import (
	"bytes"
	"context"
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

func sanitizeSSHField(b []byte, maxLen int) string {
	var out strings.Builder
	for _, c := range b {
		if out.Len() >= maxLen {
			break
		}
		if c >= 0x20 && c < 0x7f {
			out.WriteByte(c)
		}
	}
	return strings.TrimSpace(out.String())
}

// parseSSHSignData strictly parses either an OpenSSH SSHSIG envelope or an
// RFC 4252 §7 SSH_MSG_USERAUTH_REQUEST (50) publickey signing payload.
// Unrecognized blobs, trailing garbage, or mismatched embedded public keys are
// rejected fail-closed so the gateway cannot be abused as an arbitrary signing oracle.
func parseSSHSignData(data, expectedKeyBlob []byte) (user, service, algorithm string, err error) {
	// Format 1: OpenSSH SSHSIG (PROTOCOL.sshsig):
	//   byte[6] "SSHSIG"
	//   string  namespace (non-empty)
	//   string  reserved
	//   string  hash_algorithm
	//   string  H(message)
	if bytes.HasPrefix(data, []byte("SSHSIG")) {
		rest := data[6:]
		ns, rest, ok := readSSHString(rest)
		if !ok || len(ns) == 0 {
			return "", "", "", errors.New("malformed SSHSIG: missing namespace")
		}
		_, rest, ok = readSSHString(rest) // reserved
		if !ok {
			return "", "", "", errors.New("malformed SSHSIG: missing reserved field")
		}
		hashAlg, rest, ok := readSSHString(rest)
		if !ok || len(hashAlg) == 0 {
			return "", "", "", errors.New("malformed SSHSIG: missing hash algorithm")
		}
		digest, rest, ok := readSSHString(rest)
		if !ok || len(digest) == 0 || len(rest) != 0 {
			return "", "", "", errors.New("malformed SSHSIG: invalid hash or trailing bytes")
		}
		nsClean := sanitizeSSHField(ns, 64)
		algClean := sanitizeSSHField(hashAlg, 32)
		if nsClean == "" || algClean == "" {
			return "", "", "", errors.New("malformed SSHSIG: non-printable namespace or hash_algorithm")
		}
		return "sshsig:" + nsClean, "sshsig", algClean, nil
	}

	// Format 2: RFC 4252 §7 publickey userauth:
	//   string session_id
	//   byte   SSH_MSG_USERAUTH_REQUEST (50)
	//   string user_name
	//   string service_name
	//   string "publickey"
	//   bool   TRUE (1)
	//   string algorithm
	//   string public_key_blob
	sessID, rest, ok := readSSHString(data)
	if !ok || len(sessID) == 0 || len(rest) < 1 || rest[0] != 50 {
		return "", "", "", errors.New("unsupported SSH sign payload (expected RFC 4252 §7 userauth or SSHSIG)")
	}
	rest = rest[1:]
	u, rest, ok := readSSHString(rest)
	if !ok || len(u) == 0 {
		return "", "", "", errors.New("malformed RFC 4252 payload: missing username")
	}
	svc, rest, ok := readSSHString(rest)
	if !ok || len(svc) == 0 {
		return "", "", "", errors.New("malformed RFC 4252 payload: missing service")
	}
	method, rest, ok := readSSHString(rest)
	methodStr := string(method)
	isHostBound := methodStr == "publickey-hostbound-v00@openssh.com"
	if !ok || (methodStr != "publickey" && !isHostBound) || len(rest) < 1 || rest[0] != 1 {
		return "", "", "", errors.New("malformed RFC 4252 payload: expected publickey or publickey-hostbound-v00@openssh.com with TRUE flag")
	}
	alg, rest, ok := readSSHString(rest[1:])
	if !ok || len(alg) == 0 {
		return "", "", "", errors.New("malformed RFC 4252 payload: missing algorithm")
	}
	embeddedPubKey, rest, ok := readSSHString(rest)
	if !ok || len(embeddedPubKey) == 0 {
		return "", "", "", errors.New("malformed RFC 4252 payload: missing public key")
	}
	if isHostBound {
		hostKeyBlob, rem, ok := readSSHString(rest)
		if !ok || len(hostKeyBlob) == 0 || len(rem) != 0 {
			return "", "", "", errors.New("malformed publickey-hostbound payload: invalid server host key or trailing bytes")
		}
	} else if len(rest) != 0 {
		return "", "", "", errors.New("malformed RFC 4252 payload: unexpected trailing bytes")
	}
	if len(expectedKeyBlob) > 0 && !bytes.Equal(embeddedPubKey, expectedKeyBlob) {
		return "", "", "", errors.New("RFC 4252 embedded public key does not match requested key_blob")
	}
	uClean := sanitizeSSHField(u, 64)
	svcClean := sanitizeSSHField(svc, 64)
	algClean := sanitizeSSHField(alg, 64)
	if uClean == "" || svcClean == "" || algClean == "" {
		return "", "", "", errors.New("malformed RFC 4252 payload: non-printable fields")
	}
	return uClean, svcClean, algClean, nil
}

func resolveUpstreamSSHAgentSock(cfg *Config) (string, error) {
	if strings.TrimSpace(cfg.UpstreamSSHAuthSock) != "" {
		return cfg.UpstreamSSHAuthSock, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "gpgconf", "--list-dirs", "agent-ssh-socket").Output()
	if err != nil {
		return "", fmt.Errorf("cannot detect gpg-agent SSH socket: %w", err)
	}
	sock := strings.TrimSpace(string(out))
	if sock == "" {
		return "", errors.New("gpgconf returned empty agent-ssh-socket")
	}
	return sock, nil
}

func resolveSSHKeygrips(ctx context.Context, cfg *Config) ([]string, error) {
	if strings.TrimSpace(cfg.GPGSSHKeygrip) != "" {
		var res []string
		for _, p := range strings.Split(cfg.GPGSSHKeygrip, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if !isValidKeygrip(p) {
				return nil, fmt.Errorf("invalid GPG_SSH_KEYGRIP format: %q", p)
			}
			res = append(res, strings.ToUpper(p))
		}
		if len(res) > 0 {
			return res, nil
		}
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "gpg-connect-agent", "keyinfo --ssh-list", "/bye").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("gpg-connect-agent keyinfo --ssh-list failed: %s", strings.TrimSpace(string(out)))
	}
	var grips []string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "S" && fields[1] == "KEYINFO" && isValidKeygrip(fields[2]) {
			grips = append(grips, strings.ToUpper(fields[2]))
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
	// Each identity occupies at least 8 bytes (two 4-byte length prefixes); guard against OOM.
	if uint64(count) > uint64(len(rest)/8) {
		return nil, fmt.Errorf("invalid ssh-agent identities count %d for %d bytes", count, len(rest))
	}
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

func isAllowedSSHKeyBlob(ids []sshIdentity, keyBlob []byte) bool {
	target := base64.StdEncoding.EncodeToString(keyBlob)
	for _, id := range ids {
		if id.KeyBlobB64 == target {
			return true
		}
	}
	return false
}

// presetPassphrase caches the passphrase in gpg-agent using timeout=-1, which is the
// ONLY timeout value implemented by GnuPG 2.4+ PRESET_PASSPHRASE. Callers MUST clear
// the cache immediately after signing via clearGPGCache (--mode=normal).
func presetPassphrase(ctx context.Context, keygrip, passphrase string) error {
	if !isValidKeygrip(keygrip) {
		return fmt.Errorf("invalid keygrip: %q", keygrip)
	}
	hexPass := strings.ToUpper(hex.EncodeToString([]byte(passphrase)))
	cmdCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, "gpg-connect-agent")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("PRESET_PASSPHRASE %s -1 %s\n/bye\n", keygrip, hexPass))
	out, err := cmd.CombinedOutput()
	if err != nil || !assuanSucceeded(string(out)) {
		return fmt.Errorf("PRESET_PASSPHRASE failed (ensure allow-preset-passphrase in gpg-agent.conf): %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func forwardSignToUpstreamAgent(ctx context.Context, sock string, keyBlob, data []byte, flags uint32) ([]byte, error) {
	var d net.Dialer
	d.Timeout = 5 * time.Second
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return nil, fmt.Errorf("dial upstream ssh-agent: %w", err)
	}
	defer conn.Close()
	deadline := time.Now().Add(10 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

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

// signSSHViaGPGAgent unlocks ONLY the configured SSH authentication subkey(s) for
// this single SSH_AGENTC_SIGN_REQUEST via PRESET_PASSPHRASE (-1), verifies the key
// belongs to the upstream agent, obtains the signature blob, and immediately clears
// the passphrase cache (fail-closed if cache clearing fails).
func signSSHViaGPGAgent(ctx context.Context, cfg *Config, spec *sshSignSpec, passphrase string) (string, error) {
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
	ids, err := fetchSSHIdentities(cfg)
	if err != nil {
		return "", err
	}
	if !isAllowedSSHKeyBlob(ids, spec.KeyBlob) {
		return "", errors.New("requested SSH key_blob is not present in authorized upstream ssh-agent")
	}
	keygrips, err := resolveSSHKeygrips(ctx, cfg)
	if err != nil {
		return "", err
	}

	clearAll := func() error {
		var errs []string
		for _, g := range keygrips {
			if err := clearGPGCache(ctx, g); err != nil {
				errs = append(errs, err.Error())
			}
		}
		if len(errs) > 0 {
			if reloadErr := reloadGPGAgent(ctx); reloadErr != nil {
				return fmt.Errorf("cache clear failed (%s) and reloadagent failed (%v)", strings.Join(errs, "; "), reloadErr)
			}
		}
		return nil
	}

	// Ensure stale cache never bypasses passphrase verification (fail-closed).
	if err := clearAll(); err != nil {
		return "", fmt.Errorf("pre-sign cache clear failed: %w", err)
	}

	for _, g := range keygrips {
		if err := presetPassphrase(ctx, g, passphrase); err != nil {
			if clearErr := clearAll(); clearErr != nil {
				return "", fmt.Errorf("preset failed (%v) and cache clear also failed: %w", err, clearErr)
			}
			return "", err
		}
	}

	sigBlob, signErr := forwardSignToUpstreamAgent(ctx, sock, spec.KeyBlob, spec.DataToSign, spec.Flags)
	clearErr := clearAll()
	if clearErr != nil {
		if signErr != nil {
			return "", fmt.Errorf("SSH sign failed (%v) and post-sign cache clear also failed: %w", signErr, clearErr)
		}
		return "", fmt.Errorf("post-sign cache clear failed (refusing to release signature): %w", clearErr)
	}
	if signErr != nil {
		return "", signErr
	}
	return base64.StdEncoding.EncodeToString(sigBlob), nil
}

// serveLocalSSHAgentSocket exposes a gated SSH_AUTH_SOCK Unix socket (0600 inside a 0700 dir).
// Containers or local agents only mount this socket (never .gnupg or real S.gpg-agent.ssh).
func (s *gatewayServer) serveLocalSSHAgentSocket(sockPath string) (net.Listener, error) {
	if err := ensurePrivateDir(filepath.Dir(sockPath)); err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod ssh-agent socket: %w", err)
	}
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
	return ln, nil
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
			ids, err := s.sshIDsFn(s.cfg)
			if err != nil {
				_ = writeAgentFrame(conn, sshAgentFailure, nil)
				continue
			}
			type decodedID struct {
				blob    []byte
				comment string
			}
			valid := make([]decodedID, 0, len(ids))
			for _, id := range ids {
				blob, decErr := base64.StdEncoding.DecodeString(id.KeyBlobB64)
				if decErr != nil || len(blob) == 0 {
					continue
				}
				valid = append(valid, decodedID{blob: blob, comment: id.Comment})
			}
			var ans []byte
			var countBuf [4]byte
			binary.BigEndian.PutUint32(countBuf[:], uint32(len(valid)))
			ans = append(ans, countBuf[:]...)
			for _, item := range valid {
				ans = appendSSHString(ans, item.blob)
				ans = appendSSHString(ans, []byte(item.comment))
			}
			if err := writeAgentFrame(conn, sshAgentIdentitiesAnswer, ans); err != nil {
				return
			}

		case sshAgentSignRequest:
			keyBlob, rest, ok := readSSHString(payload)
			if !ok {
				_ = writeAgentFrame(conn, sshAgentFailure, nil)
				continue
			}
			data, rest, ok := readSSHString(rest)
			if !ok {
				_ = writeAgentFrame(conn, sshAgentFailure, nil)
				continue
			}
			var flags uint32
			if len(rest) >= 4 {
				flags = binary.BigEndian.Uint32(rest[:4])
			}
			req, err := s.createSSHSignRequest("local-ssh-agent", "gated SSH_AUTH_SOCK", keyBlob, data, flags, s.cfg.ApprovalTimeout)
			if err != nil {
				log.Printf("local ssh-agent request rejected: %v", err)
				_ = writeAgentFrame(conn, sshAgentFailure, nil)
				continue
			}
			timer := time.NewTimer(time.Duration(s.cfg.ApprovalTimeout+15) * time.Second)
			select {
			case <-req.done:
				timer.Stop()
				state, _, sigB64, _, _ := req.snapshot()
				if state == stateApproved && sigB64 != "" {
					sigBlob, decErr := base64.StdEncoding.DecodeString(sigB64)
					if decErr == nil && len(sigBlob) > 0 {
						var resp []byte
						resp = appendSSHString(resp, sigBlob)
						if err := writeAgentFrame(conn, sshAgentSignResponse, resp); err != nil {
							return
						}
						continue
					}
				}
				_ = writeAgentFrame(conn, sshAgentFailure, nil)
			case <-timer.C:
				_ = writeAgentFrame(conn, sshAgentFailure, nil)
			}

		default:
			_ = writeAgentFrame(conn, sshAgentFailure, nil)
		}
	}
}
