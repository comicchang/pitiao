package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func buildSignedInitData(botToken string, userID int64, authDate int64) string {
	vals := url.Values{}
	vals.Set("auth_date", fmt.Sprintf("%d", authDate))
	vals.Set("query_id", "AAHdF6IQAAAAAN0XohDhrOrc")
	vals.Set("user", fmt.Sprintf(`{"id":%d,"first_name":"Admin"}`, userID))

	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+"="+vals.Get(k))
	}
	dcs := strings.Join(lines, "\n")

	secretMAC := hmac.New(sha256.New, []byte("WebAppData"))
	secretMAC.Write([]byte(botToken))
	secret := secretMAC.Sum(nil)

	sigMAC := hmac.New(sha256.New, secret)
	sigMAC.Write([]byte(dcs))
	vals.Set("hash", hex.EncodeToString(sigMAC.Sum(nil)))
	return vals.Encode()
}

func buildRFC4252Payload(user, svc, alg string, keyBlob []byte) []byte {
	var data []byte
	data = appendSSHString(data, []byte("session-id-bytes"))
	data = append(data, 50) // SSH_MSG_USERAUTH_REQUEST
	data = appendSSHString(data, []byte(user))
	data = appendSSHString(data, []byte(svc))
	data = appendSSHString(data, []byte("publickey"))
	data = append(data, 1) // TRUE
	data = appendSSHString(data, []byte(alg))
	data = appendSSHString(data, keyBlob)
	return data
}

func buildSSHSIGPayload(ns, hashAlg string, digest []byte) []byte {
	var data []byte
	data = append(data, []byte("SSHSIG")...)
	data = appendSSHString(data, []byte(ns))
	data = appendSSHString(data, nil) // reserved
	data = appendSSHString(data, []byte(hashAlg))
	data = appendSSHString(data, digest)
	return data
}

func TestVerifyTelegramInitData(t *testing.T) {
	now := time.Unix(1775000000, 0)
	token := "123456:TEST_BOT_TOKEN"

	good := buildSignedInitData(token, 424242, now.Unix()-10)
	if _, err := verifyTelegramInitData(good, token, 424242, now); err != nil {
		t.Fatalf("expected valid initData, got %v", err)
	}
	if _, err := verifyTelegramInitData(good, token, 999999, now); err == nil {
		t.Fatalf("expected error for wrong user ID")
	}
	if _, err := verifyTelegramInitData(good, "wrong-token", 424242, now); err == nil {
		t.Fatalf("expected error for wrong bot token")
	}
	expired := buildSignedInitData(token, 424242, now.Unix()-600)
	if _, err := verifyTelegramInitData(expired, token, 424242, now); err == nil {
		t.Fatalf("expected error for expired initData")
	}
}

func TestTGClientErrorRedactsBotToken(t *testing.T) {
	secretTok := "123456:FAKE_TEST_TOKEN_NEVER_LEAK"
	tg := newTGClient(secretTok, 42, 42, "https://sign.example.com:9443")
	tg.baseURL = "http://127.0.0.1:1/bot" + secretTok
	tg.apiHTTP = &http.Client{Timeout: 200 * time.Millisecond}
	tg.pollHTTP = &http.Client{Timeout: 200 * time.Millisecond}

	_, err := tg.postJSON("/sendMessage", map[string]any{"chat_id": 42})
	if err == nil {
		t.Fatalf("expected network error")
	}
	if strings.Contains(err.Error(), secretTok) {
		t.Fatalf("bot token leaked in postJSON error: %s", err.Error())
	}

	_, _, err = tg.getUpdates(context.Background(), 0)
	if err == nil {
		t.Fatalf("expected network error")
	}
	if strings.Contains(err.Error(), secretTok) {
		t.Fatalf("bot token leaked in getUpdates error: %s", err.Error())
	}
}

func TestParseSSHSignDataStrictRFC4252AndSSHSIG(t *testing.T) {
	keyBlob := appendSSHString(nil, []byte("ssh-ed25519"))
	keyBlob = appendSSHString(keyBlob, []byte("pubkey-32-bytes-placeholder-0000"))

	valid := buildRFC4252Payload("alice", "ssh-connection", "ssh-ed25519", keyBlob)
	u, svc, alg, err := parseSSHSignData(valid, keyBlob)
	if err != nil || u != "alice" || svc != "ssh-connection" || alg != "ssh-ed25519" {
		t.Fatalf("unexpected parse: u=%q svc=%q alg=%q err=%v", u, svc, alg, err)
	}

	// Trailing garbage must be rejected
	if _, _, _, err := parseSSHSignData(append(append([]byte(nil), valid...), 0x00), keyBlob); err == nil {
		t.Fatalf("expected error on trailing bytes")
	}

	// Mismatched embedded public key must be rejected
	otherKey := appendSSHString(nil, []byte("ssh-ed25519"))
	otherKey = appendSSHString(otherKey, []byte("different-key-bytes-placeholder!"))
	if _, _, _, err := parseSSHSignData(valid, otherKey); err == nil {
		t.Fatalf("expected error on embedded public key mismatch")
	}

	// Arbitrary custom blob must be rejected (no signing oracle)
	if _, _, _, err := parseSSHSignData([]byte("arbitrary-oracle-payload"), keyBlob); err == nil {
		t.Fatalf("expected error on arbitrary custom blob")
	}

	// Valid OpenSSH 8.9+ publickey-hostbound-v00@openssh.com payload
	var hostBound []byte
	hostBound = appendSSHString(hostBound, []byte("session-id-bytes"))
	hostBound = append(hostBound, 50)
	hostBound = appendSSHString(hostBound, []byte("bob"))
	hostBound = appendSSHString(hostBound, []byte("ssh-connection"))
	hostBound = appendSSHString(hostBound, []byte("publickey-hostbound-v00@openssh.com"))
	hostBound = append(hostBound, 1)
	hostBound = appendSSHString(hostBound, []byte("ssh-ed25519"))
	hostBound = appendSSHString(hostBound, keyBlob)
	hostBoundNoHost := append([]byte(nil), hostBound...)
	hostBound = appendSSHString(hostBound, []byte("server-host-key-blob"))
	uHB, svcHB, algHB, err := parseSSHSignData(hostBound, keyBlob)
	if err != nil || uHB != "bob" || svcHB != "ssh-connection" || algHB != "ssh-ed25519" {
		t.Fatalf("unexpected hostbound parse: u=%q svc=%q alg=%q err=%v", uHB, svcHB, algHB, err)
	}
	if _, _, _, err := parseSSHSignData(hostBoundNoHost, keyBlob); err == nil {
		t.Fatalf("expected error for publickey-hostbound missing server host key")
	}
	if _, _, _, err := parseSSHSignData(append(append([]byte(nil), hostBound...), 0x01), keyBlob); err == nil {
		t.Fatalf("expected error for publickey-hostbound trailing bytes")
	}

	// Valid SSHSIG
	sshsig := buildSSHSIGPayload("git", "sha512", []byte("0123456789abcdef"))
	u2, svc2, alg2, err := parseSSHSignData(sshsig, keyBlob)
	if err != nil || u2 != "sshsig:git" || svc2 != "sshsig" || alg2 != "sha512" {
		t.Fatalf("unexpected SSHSIG parse: u=%q svc=%q alg=%q err=%v", u2, svc2, alg2, err)
	}
}

func TestBearerAuthRequiresExactScheme(t *testing.T) {
	cfg := &Config{
		BotToken:        "123:TEST",
		AllowedChatID:   42,
		AllowedUserID:   42,
		PublicBaseURL:   "https://sign.example.com:9443",
		RPCSharedToken:  "super-secret-rpc-token",
		ApprovalTimeout: 60,
	}
	srv := newGatewayServer(cfg, nil)
	srv.sshIDsFn = func(_ *Config) ([]sshIdentity, error) { return []sshIdentity{}, nil }
	rpcSrv := httptest.NewServer(srv.rpcHandler(true))
	defer rpcSrv.Close()

	// Missing "Bearer " prefix must be rejected (401)
	req, _ := http.NewRequest(http.MethodGet, rpcSrv.URL+"/v1/ssh-agent/identities", nil)
	req.Header.Set("Authorization", cfg.RPCSharedToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer prefix, got %d", resp.StatusCode)
	}

	// Exact "Bearer <token>" must succeed (200)
	req2, _ := http.NewRequest(http.MethodGet, rpcSrv.URL+"/v1/ssh-agent/identities", nil)
	req2.Header.Set("Authorization", "Bearer "+cfg.RPCSharedToken)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid Bearer token, got %d", resp2.StatusCode)
	}
}

func TestStateMachineConcurrencyAndNoResurrection(t *testing.T) {
	cfg := &Config{
		BotToken:        "123:TEST_STATE",
		AllowedChatID:   42,
		AllowedUserID:   42,
		PublicBaseURL:   "https://sign.example.com:9443",
		RPCSharedToken:  "tok",
		ApprovalTimeout: 60,
	}
	srv := newGatewayServer(cfg, nil)
	started := make(chan struct{})
	release := make(chan struct{})
	srv.gpgSignFn = func(ctx context.Context, _ *Config, spec *gpgSignSpec, _ string) (string, error) {
		close(started)
		<-release
		// Reading spec.Payload after concurrent finalize/wipeSensitiveLocked MUST be race-free and intact.
		if string(spec.Payload) != "hello" {
			return "", fmt.Errorf("payload corrupted mid-sign: %q", string(spec.Payload))
		}
		return "SIG_SHOULD_NOT_WIN", nil
	}

	req, err := srv.createGPGSignRequest("detach-armor", "doc", "test", "alice", []byte("hello"), 60)
	if err != nil {
		t.Fatal(err)
	}

	webSrv := httptest.NewServer(srv.webHandler())
	defer webSrv.Close()

	initData := buildSignedInitData(cfg.BotToken, cfg.AllowedUserID, time.Now().Unix())
	var wg sync.WaitGroup
	var statusCode int
	wg.Add(1)
	go func() {
		defer wg.Done()
		body, _ := json.Marshal(map[string]any{
			"id":         req.ID,
			"token":      req.Token,
			"init_data":  initData,
			"passphrase": "good",
		})
		resp, err := http.Post(webSrv.URL+"/api/approve", "application/json", bytes.NewReader(body))
		if err == nil {
			statusCode = resp.StatusCode
			resp.Body.Close()
		}
	}()

	<-started
	// expireIfPending MUST NOT abort an already-running request
	if req.expireIfPending("should not expire running") {
		t.Fatalf("expireIfPending must not abort stateRunning request")
	}
	// Cancel while signing is in-flight (simulates /lock or deny)
	if !req.finalize(stateDenied, "locked by operator", "") {
		t.Fatalf("expected finalize to succeed")
	}
	// recordBadPassword on a finalized request must NOT resurrect it to pending
	_, locked, _, _ := req.recordBadPassword()
	if !locked {
		t.Fatalf("expected finalized request to stay locked")
	}
	if st, _, _, _, _ := req.snapshot(); st != stateDenied {
		t.Fatalf("state resurrected from denied to %q", st)
	}

	// recordBadPassword past Deadline while running must expire to stateTimeout (never leak pending)
	expReq := newApprovalReq("gpg-exp", "tok", kindGPGSign, "alice", time.Now().Add(50*time.Millisecond))
	expReq.GPGSpec = &gpgSignSpec{Payload: []byte("abc"), SHA256: "deadbeef"}
	if _, _, err := expReq.beginExecution(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	_, expLocked, _, expNow := expReq.recordBadPassword()
	if !expLocked || !expNow {
		t.Fatalf("expected past-deadline recordBadPassword to expire, got locked=%v expNow=%v", expLocked, expNow)
	}
	if st, _, _, _, _ := expReq.snapshot(); st != stateTimeout {
		t.Fatalf("expected stateTimeout, got %q", st)
	}

	close(release)
	wg.Wait()
	if statusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when canceled mid-sign, got %d", statusCode)
	}
	if st, _, _, _, _ := req.snapshot(); st != stateDenied {
		t.Fatalf("expected final state denied, got %q", st)
	}

	// closeAndCancelAll must atomically block subsequent add() calls
	srv.mgr.closeAndCancelAll("shutting down")
	if _, err := srv.createGPGSignRequest("detach-armor", "after-close", "test", "alice", []byte("x"), 30); !errors.Is(err, errShuttingDown) {
		t.Fatalf("expected errShuttingDown after closeAndCancelAll, got %v", err)
	}
}

func TestSSHAgentAndGPGSignApprovalFlows(t *testing.T) {
	cfg := &Config{
		BotToken:        "123456:TEST_TOKEN",
		AllowedChatID:   777,
		AllowedUserID:   777,
		PublicBaseURL:   "https://sign.example.com:9443",
		RPCSharedToken:  "rpc-secret-token",
		ApprovalTimeout: 60,
	}
	keyBlob := appendSSHString(nil, []byte("ssh-ed25519"))
	keyBlob = appendSSHString(keyBlob, []byte("fake-public-key-bytes-32-bytes!!"))

	srv := newGatewayServer(cfg, nil)
	srv.sshIDsFn = func(_ *Config) ([]sshIdentity, error) {
		return []sshIdentity{{
			KeyBlobB64:  base64.StdEncoding.EncodeToString(keyBlob),
			Comment:     "gpg-ssh-test",
			Fingerprint: sshKeyFingerprint(keyBlob),
		}}, nil
	}
	srv.sshSignFn = func(_ context.Context, _ *Config, spec *sshSignSpec, pass string) (string, error) {
		if pass != "good-pass" {
			return "", errInvalidPassphrase
		}
		return base64.StdEncoding.EncodeToString([]byte("MOCK-SSH-SIG:" + spec.SSHUser)), nil
	}
	srv.gpgSignFn = func(_ context.Context, _ *Config, spec *gpgSignSpec, pass string) (string, error) {
		if pass != "good-pass" {
			return "", errInvalidPassphrase
		}
		return "-----BEGIN PGP SIGNATURE-----\nMOCK-" + spec.Label + "\n-----END PGP SIGNATURE-----\n", nil
	}

	rpcSrv := httptest.NewServer(srv.rpcHandler(true))
	defer rpcSrv.Close()
	webSrv := httptest.NewServer(srv.webHandler())
	defer webSrv.Close()

	// 1. Reject unauthorized key_blob
	badKey := appendSSHString(nil, []byte("ssh-ed25519"))
	badKey = appendSSHString(badKey, []byte("unauthorized-other-key-bytes!!!!"))
	badReqBody, _ := json.Marshal(map[string]any{
		"requester":       "attacker",
		"key_blob_base64": base64.StdEncoding.EncodeToString(badKey),
		"data_base64":     base64.StdEncoding.EncodeToString(buildRFC4252Payload("ops", "ssh-connection", "ssh-ed25519", badKey)),
	})
	badReq, _ := http.NewRequest(http.MethodPost, rpcSrv.URL+"/v1/ssh-agent/sign", bytes.NewReader(badReqBody))
	badReq.Header.Set("Authorization", "Bearer "+cfg.RPCSharedToken)
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unauthorized key_blob, got %d", badResp.StatusCode)
	}

	// 2. Valid SSH sign request + POST /api/request + wrong pass + right pass
	sshData := buildRFC4252Payload("ops", "ssh-connection", "ssh-ed25519", keyBlob)
	signBody, _ := json.Marshal(map[string]any{
		"requester":       "dev-laptop",
		"context":         "ssh prod-box",
		"key_blob_base64": base64.StdEncoding.EncodeToString(keyBlob),
		"data_base64":     base64.StdEncoding.EncodeToString(sshData),
	})
	req, _ := http.NewRequest(http.MethodPost, rpcSrv.URL+"/v1/ssh-agent/sign", bytes.NewReader(signBody))
	req.Header.Set("Authorization", "Bearer "+cfg.RPCSharedToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var createRes map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&createRes)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ssh sign create failed: %d %v", resp.StatusCode, createRes)
	}
	reqID := createRes["request_id"].(string)
	stored, _ := srv.mgr.get(reqID)
	initData := buildSignedInitData(cfg.BotToken, cfg.AllowedUserID, time.Now().Unix())

	// Wrong passphrase -> 401 retryable
	badPassBody, _ := json.Marshal(map[string]any{"id": reqID, "token": stored.Token, "init_data": initData, "passphrase": "wrong"})
	wpResp, err := http.Post(webSrv.URL+"/api/approve", "application/json", bytes.NewReader(badPassBody))
	if err != nil {
		t.Fatal(err)
	}
	wpResp.Body.Close()
	if wpResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong passphrase, got %d", wpResp.StatusCode)
	}

	// Good passphrase -> 200 approved
	goodPassBody, _ := json.Marshal(map[string]any{"id": reqID, "token": stored.Token, "init_data": initData, "passphrase": "good-pass"})
	gpResp, err := http.Post(webSrv.URL+"/api/approve", "application/json", bytes.NewReader(goodPassBody))
	if err != nil {
		t.Fatal(err)
	}
	gpResp.Body.Close()
	if gpResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on good passphrase, got %d", gpResp.StatusCode)
	}

	// Wait returns signature
	waitBody, _ := json.Marshal(map[string]any{"request_id": reqID, "timeout_seconds": 5})
	wReq, _ := http.NewRequest(http.MethodPost, rpcSrv.URL+"/v1/wait", bytes.NewReader(waitBody))
	wReq.Header.Set("Authorization", "Bearer "+cfg.RPCSharedToken)
	wResp, err := http.DefaultClient.Do(wReq)
	if err != nil {
		t.Fatal(err)
	}
	var waitRes map[string]any
	_ = json.NewDecoder(wResp.Body).Decode(&waitRes)
	wResp.Body.Close()
	if waitRes["status"] != stateApproved {
		t.Fatalf("expected approved, got %v", waitRes)
	}
	decodedSig, _ := base64.StdEncoding.DecodeString(waitRes["signature"].(string))
	if string(decodedSig) != "MOCK-SSH-SIG:ops" {
		t.Fatalf("unexpected SSH signature: %q", string(decodedSig))
	}
}

func TestFakeGPGAgentSSHAndCacheClearFailClosed(t *testing.T) {
	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(tmpDir, "assuan.log")
	failClearFlag := filepath.Join(tmpDir, "fail-post-clear")

	// Fake gpg-connect-agent that records every Assuan command (including timeout=-1 check)
	fakeGCA := filepath.Join(binDir, "gpg-connect-agent")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$#" -gt 0 ]; then
  CMD="$1"
else
  CMD="$(cat)"
fi
printf '%%s\n' "$CMD" >> %q
if printf '%%s' "$CMD" | grep -q '^PRESET_PASSPHRASE '; then
  if ! printf '%%s' "$CMD" | grep -q ' -1 '; then
    echo "ERR 67108933 Not implemented <GPG Agent>"
    exit 0
  fi
fi
if [ -f %q ] && printf '%%s' "$CMD" | grep -q '^CLEAR_PASSPHRASE '; then
  echo "ERR 67108865 General error"
  exit 0
fi
if [ -f %q ] && printf '%%s' "$CMD" | grep -q '^reloadagent'; then
  echo "ERR 67108865 General error"
  exit 0
fi
echo "OK"
`, logFile, failClearFlag, failClearFlag)
	if err := os.WriteFile(fakeGCA, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	// Fake upstream S.gpg-agent.ssh Unix socket
	keyBlob := appendSSHString(nil, []byte("ssh-ed25519"))
	keyBlob = appendSSHString(keyBlob, []byte("fake-ssh-agent-pubkey-32-bytes!!"))
	sockPath := filepath.Join(tmpDir, "ssh.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				msgType, _, err := readAgentFrame(conn)
				if err != nil {
					return
				}
				switch msgType {
				case sshAgentRequestIdentities:
					var ans []byte
					var cnt [4]byte
					binary.BigEndian.PutUint32(cnt[:], 1)
					ans = append(ans, cnt[:]...)
					ans = appendSSHString(ans, keyBlob)
					ans = appendSSHString(ans, []byte("fake"))
					_ = writeAgentFrame(conn, sshAgentIdentitiesAnswer, ans)
				case sshAgentSignRequest:
					sig := appendSSHString(nil, []byte("ssh-ed25519"))
					sig = appendSSHString(sig, []byte("FAKE-SIG-BYTES"))
					_ = writeAgentFrame(conn, sshAgentSignResponse, appendSSHString(nil, sig))
				}
			}(c)
		}
	}()

	origPath := os.Getenv("PATH")
	t.Setenv("PATH", binDir+":"+origPath)

	grip := "0123456789ABCDEF0123456789ABCDEF01234567"
	cfg := &Config{
		UpstreamSSHAuthSock: sockPath,
		GPGSSHKeygrip:       grip,
	}
	data := buildRFC4252Payload("ops", "ssh-connection", "ssh-ed25519", keyBlob)
	sum := sha256.Sum256(data)
	spec := &sshSignSpec{
		KeyBlob:    keyBlob,
		DataToSign: data,
		DataSHA256: hex.EncodeToString(sum[:]),
	}

	// 1. Happy path: must pass timeout=-1 and clear before & after
	sigB64, err := signSSHViaGPGAgent(context.Background(), cfg, spec, "secret-pass")
	if err != nil || sigB64 == "" {
		t.Fatalf("expected SSH sign success, got err=%v", err)
	}
	rawLog, _ := os.ReadFile(logFile)
	logStr := string(rawLog)
	if !strings.Contains(logStr, "PRESET_PASSPHRASE "+grip+" -1 ") {
		t.Fatalf("expected PRESET_PASSPHRASE with -1 timeout, got log:\n%s", logStr)
	}
	if strings.Count(logStr, "CLEAR_PASSPHRASE --mode=normal "+grip) < 2 {
		t.Fatalf("expected pre-sign and post-sign CLEAR_PASSPHRASE --mode=normal, got log:\n%s", logStr)
	}

	// 2. Post-sign cache clear MUST still execute even when caller ctx is already canceled
	_ = os.Truncate(logFile, 0)
	canceledCtx, cancelFn := context.WithCancel(context.Background())
	cancelFn()
	if err := clearGPGCache(canceledCtx, grip); err != nil {
		t.Fatalf("expected clearGPGCache to succeed with WithoutCancel on canceled ctx, got %v", err)
	}
	canceledLog, _ := os.ReadFile(logFile)
	if !strings.Contains(string(canceledLog), "CLEAR_PASSPHRASE --mode=normal "+grip) {
		t.Fatalf("expected CLEAR_PASSPHRASE on canceled ctx, got:\n%s", string(canceledLog))
	}

	// 3. Fail-closed if cache clear returns Assuan ERR (even with exit code 0)
	if err := os.WriteFile(failClearFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := signSSHViaGPGAgent(context.Background(), cfg, spec, "secret-pass"); err == nil {
		t.Fatalf("expected fail-closed error when CLEAR_PASSPHRASE returns Assuan ERR")
	}
}

func TestSignAndPublishRepoStagesAndNeverWipesUntouchedArch(t *testing.T) {
	tmpDir := t.TempDir()
	binDir := filepath.Join(tmpDir, "bin")
	incomingDir := filepath.Join(tmpDir, "incoming")
	repoRoot := filepath.Join(tmpDir, "repo")
	for _, d := range []string{binDir, incomingDir, repoRoot} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Fake gpg, gpg-connect-agent, repo-add, rclone
	rcloneLog := filepath.Join(tmpDir, "rclone.log")
	repoAddLog := filepath.Join(tmpDir, "repoadd.log")
	writeStub := func(name, body string) {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/bin/sh\n"+body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeStub("gpg-connect-agent", "echo OK\n")
	writeStub("gpg", `
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--output" ]; then out="$2"; shift 2; continue; fi
  shift
done
printf "FAKE-SIG" > "$out"
`)
	writeStub("repo-add", fmt.Sprintf(`
echo "$@" >> %q
db="$2"
dir="$(dirname "$db")"
stem="$(basename "$db" | sed 's/\.db.*//')"
umask 077
printf "FAKE-DB" > "$db"
printf "FAKE-FILES" > "$dir/${stem}.files.tar.gz"
exit 0
`, repoAddLog))
	writeStub("rclone", fmt.Sprintf("echo \"$@\" >> %q\n", rcloneLog))
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	// Symlink in incoming must be rejected
	targetSecret := filepath.Join(tmpDir, "secret.txt")
	_ = os.WriteFile(targetSecret, []byte("secret"), 0o600)
	symPkg := filepath.Join(incomingDir, "evil-1-1-x86_64.pkg.tar.zst")
	_ = os.Symlink(targetSecret, symPkg)
	if _, err := scanIncomingPackages(incomingDir); err == nil {
		t.Fatalf("expected symlink in incoming dir to be rejected")
	}
	_ = os.Remove(symPkg)

	// Pre-populate an older version demo-1.9-1 in RepoRoot/x86_64; upgrading to demo-1.10-1
	// (lexicographically smaller!) MUST pass ONLY demo-1.10-1 to repo-add, NEVER demo-1.9-1!
	if err := os.MkdirAll(filepath.Join(repoRoot, "x86_64"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(repoRoot, "x86_64", "demo-1.9-1-x86_64.pkg.tar.zst"), []byte("old-ver"), 0o644)

	// Publish a single x86_64 package (demo-1.10-1); aarch64 was NEVER touched so rclone MUST NOT touch aarch64!
	pkgPath := filepath.Join(incomingDir, "demo-1.10-1-x86_64.pkg.tar.zst")
	_ = os.WriteFile(pkgPath, []byte("fake-zst-package-bytes"), 0o644)
	sum, sz, err := fileSHA256(pkgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		RepoIncomingDir: incomingDir,
		RepoRoot:        repoRoot,
		RepoDBName:      "test.db.tar.gz",
		RcloneRemote:    "onedrive:repo",
		GPGSignKeyID:    "DEADBEEF!",
		GPGSignKeygrip:  "FEDCBA9876543210FEDCBA9876543210FEDCBA98",
	}
	pkgs := []pkgSpec{{
		Filename: "demo-1.10-1-x86_64.pkg.tar.zst",
		Path:     pkgPath,
		Size:     sz,
		PkgName:  "demo",
		PkgVer:   "1.10-1",
		Arch:     "x86_64",
		SHA256:   sum,
	}}
	// Duplicate (pkgname, arch) in same batch must be rejected fail-closed
	if _, err := signAndPublishRepo(context.Background(), cfg, []pkgSpec{pkgs[0], pkgs[0]}, "pass", nil); err == nil {
		t.Fatalf("expected error on duplicate (pkgname, arch) in same batch")
	}

	if _, err := signAndPublishRepo(context.Background(), cfg, pkgs, "pass", nil); err != nil {
		t.Fatalf("expected publish success, got %v", err)
	}
	rawRepoAdd, _ := os.ReadFile(repoAddLog)
	if strings.Contains(string(rawRepoAdd), " -n ") || strings.HasPrefix(string(rawRepoAdd), "-R -n ") {
		t.Fatalf("repo-add must not pass -n (silently corrupts DB on same-version rebuild/re-sign): %s", string(rawRepoAdd))
	}
	if strings.Contains(string(rawRepoAdd), "demo-1.9-1") {
		t.Fatalf("CRITICAL: repo-add received old package demo-1.9-1 (would self-delete with -R): %s", string(rawRepoAdd))
	}
	if !strings.Contains(string(rawRepoAdd), "demo-1.10-1") {
		t.Fatalf("expected repo-add to receive new package demo-1.10-1, got: %s", string(rawRepoAdd))
	}
	pubInfo, err := os.Stat(filepath.Join(repoRoot, "x86_64", "demo-1.10-1-x86_64.pkg.tar.zst"))
	if err != nil {
		t.Fatal(err)
	}
	if pubInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected published package mode 0644 (nginx-readable), got %o", pubInfo.Mode().Perm())
	}
	for _, dbFile := range []string{"test.db.tar.gz", "test.files.tar.gz"} {
		dbInfo, err := os.Stat(filepath.Join(repoRoot, "x86_64", dbFile))
		if err != nil {
			t.Fatalf("missing %s: %v", dbFile, err)
		}
		if dbInfo.Mode().Perm() != 0o644 {
			t.Fatalf("expected %s mode 0644 despite umask 077, got %o", dbFile, dbInfo.Mode().Perm())
		}
	}

	rawRclone, err := os.ReadFile(rcloneLog)
	if err != nil {
		t.Fatal(err)
	}
	rcloneStr := string(rawRclone)
	if !strings.Contains(rcloneStr, "onedrive:repo/x86_64/") {
		t.Fatalf("expected rclone sync for x86_64, got:\n%s", rcloneStr)
	}
	if strings.Contains(rcloneStr, "aarch64") {
		t.Fatalf("CRITICAL: rclone touched untouched empty aarch64 dir:\n%s", rcloneStr)
	}
	if _, err := os.Stat(pkgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected incoming original to be removed after successful publish")
	}
}

func TestDedupeIncomingPackagesKeepsNewest(t *testing.T) {
	dir := t.TempDir()
	oldPath := filepath.Join(dir, "demo-pkg-0.4.2409-1-x86_64.pkg.tar.zst")
	newPath := filepath.Join(dir, "demo-pkg-0.4.2410-1-x86_64.pkg.tar.zst")
	otherPath := filepath.Join(dir, "other-pkg-1.0-1-any.pkg.tar.zst")
	for _, p := range []string{oldPath, newPath, otherPath} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pkgs := []pkgSpec{
		{Filename: filepath.Base(oldPath), Path: oldPath, PkgName: "demo-pkg", PkgVer: "0.4.2409-1", Arch: "x86_64"},
		{Filename: filepath.Base(newPath), Path: newPath, PkgName: "demo-pkg", PkgVer: "0.4.2410-1", Arch: "x86_64"},
		{Filename: filepath.Base(otherPath), Path: otherPath, PkgName: "other-pkg", PkgVer: "1.0-1", Arch: "any"},
	}
	kept, dropped := dedupeIncomingPackages(pkgs)
	if len(kept) != 2 || len(dropped) != 1 {
		t.Fatalf("expected 2 kept / 1 dropped, got %d / %d", len(kept), len(dropped))
	}
	if dropped[0].PkgVer != "0.4.2409-1" {
		t.Fatalf("expected 0.4.2409-1 dropped, got %s", dropped[0].PkgVer)
	}
	if kept[0].PkgVer != "0.4.2410-1" && kept[1].PkgVer != "0.4.2410-1" {
		t.Fatalf("expected 0.4.2410-1 kept, got %+v", kept)
	}
}

func TestGroupCardUsesStartDeepLinkAndThreadID(t *testing.T) {
	var captured map[string]any
	mockTG := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 99}})
	}))
	defer mockTG.Close()

	tg := newTGClient("123:TEST", -1009999999, 777, "https://sign.example.com:9443")
	tg.baseURL = mockTG.URL + "/bot123:TEST"
	tg.threadID = 7
	tg.botUsername = "example_pitiao_bot"

	req := newApprovalReq("req123", "tok456", kindRepoPublish, "tester", time.Now().Add(time.Minute))
	msgID, err := tg.sendApprovalCard(req)
	if err != nil || msgID != 99 {
		t.Fatalf("sendApprovalCard failed: msgID=%d err=%v", msgID, err)
	}
	if captured["message_thread_id"] != float64(7) {
		t.Fatalf("expected message_thread_id=7, got %v", captured["message_thread_id"])
	}
	rm := captured["reply_markup"].(map[string]any)
	kb := rm["inline_keyboard"].([]any)
	firstBtn := kb[0].([]any)[0].(map[string]any)
	if _, hasWebApp := firstBtn["web_app"]; hasWebApp {
		t.Fatalf("group chat card must not use web_app button (Telegram BUTTON_TYPE_INVALID)")
	}
	if firstBtn["url"] != "https://sign.example.com:9443/app?id=req123&t=tok456" {
		t.Fatalf("unexpected group direct approval url: %v", firstBtn["url"])
	}
}

func TestRepoPublishVerifiesPassphraseSyncThenRunsAsync(t *testing.T) {
	cfg := &Config{
		BotToken:        "123:TEST",
		AllowedChatID:   -1009999999,
		AllowedUserID:   42,
		PublicBaseURL:   "https://sign.example.com:9443",
		RPCSharedToken:  "tok",
		ApprovalTimeout: 60,
	}
	srv := newGatewayServer(cfg, nil)
	published := make(chan string, 1)
	srv.verifyPassFn = func(_ context.Context, _ *Config, pass string) error {
		if pass != "good-pass" {
			return errInvalidPassphrase
		}
		return nil
	}
	srv.publishFn = func(_ context.Context, _ *Config, _ []pkgSpec, pass string, _ func(func() error) error) (string, error) {
		published <- pass
		return "published 1 pkg", nil
	}
	req := newApprovalReq("repo-123456789012", "tok-abc", kindRepoPublish, "tester", time.Now().Add(time.Minute))
	srv.mgr.add(req)

	webSrv := httptest.NewServer(srv.webHandler())
	defer webSrv.Close()

	// Wrong passphrase must fail synchronously with 401 retryable
	badBody, _ := json.Marshal(map[string]any{"id": req.ID, "token": req.Token, "passphrase": "wrong"})
	resp1, err := http.Post(webSrv.URL+"/api/approve", "application/json", bytes.NewReader(badBody))
	if err != nil {
		t.Fatal(err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad passphrase, got %d", resp1.StatusCode)
	}

	// Correct passphrase returns 200 immediately and finalizes asynchronously
	goodBody, _ := json.Marshal(map[string]any{"id": req.ID, "token": req.Token, "passphrase": "good-pass"})
	resp2, err := http.Post(webSrv.URL+"/api/approve", "application/json", bytes.NewReader(goodBody))
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for good passphrase, got %d", resp2.StatusCode)
	}
	select {
	case gotPass := <-published:
		if gotPass != "good-pass" {
			t.Fatalf("unexpected passphrase passed to publishFn: %q", gotPass)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async publishFn")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st, _, _, _, _ := req.snapshot()
		if st == stateApproved {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, _, _, _, _ := req.snapshot()
	t.Fatalf("expected req state=%s, got %s", stateApproved, st)
}

func TestDirectRepoOpenEndpoint(t *testing.T) {
	inDir := t.TempDir()
	repoDir := t.TempDir()
	cfg := &Config{
		BotToken:        "123:TEST",
		AllowedChatID:   -1009999999,
		AllowedUserID:   42,
		PublicBaseURL:   "https://sign.example.com:9443",
		RPCSharedToken:  "tok",
		ApprovalTimeout: 300,
		RepoIncomingDir: inDir,
		RepoRoot:        repoDir,
		RepoEntryKey:    "secret-entry-key-123",
	}
	srv := newGatewayServer(cfg, nil)
	webSrv := httptest.NewServer(srv.webHandler())
	defer webSrv.Close()

	// Missing/wrong key -> 404 on GET /repo, 403 on POST /api/repo/open
	r1, err := http.Get(webSrv.URL + "/repo?k=wrong")
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for bad /repo key, got %d", r1.StatusCode)
	}

	r2, err := http.Get(webSrv.URL + "/repo?k=secret-entry-key-123")
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid /repo key, got %d", r2.StatusCode)
	}

	// Empty incoming dir -> 200 {empty: true}
	openBody, _ := json.Marshal(map[string]any{"key": "secret-entry-key-123"})
	r3, err := http.Post(webSrv.URL+"/api/repo/open", "application/json", bytes.NewReader(openBody))
	if err != nil {
		t.Fatal(err)
	}
	var emptyResp map[string]any
	_ = json.NewDecoder(r3.Body).Decode(&emptyResp)
	r3.Body.Close()
	if r3.StatusCode != http.StatusOK || emptyResp["empty"] != true {
		t.Fatalf("expected empty=true, got status=%d body=%v", r3.StatusCode, emptyResp)
	}
}
