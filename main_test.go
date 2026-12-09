package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func buildSignedInitData(botToken string, userID int64, authDate time.Time) string {
	userJSON := fmt.Sprintf(`{"id":%d,"first_name":"Alice","username":"alice"}`, userID)
	vals := url.Values{}
	vals.Set("auth_date", strconv.FormatInt(authDate.Unix(), 10))
	vals.Set("query_id", "AAHdF6IQAAAAAN0XohDhrOrc")
	vals.Set("user", userJSON)

	keys := []string{"auth_date", "query_id", "user"}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+"="+vals.Get(k))
	}
	secret := hmac.New(sha256.New, []byte("WebAppData"))
	secret.Write([]byte(botToken))
	mac := hmac.New(sha256.New, secret.Sum(nil))
	mac.Write([]byte(strings.Join(lines, "\n")))
	vals.Set("hash", hex.EncodeToString(mac.Sum(nil)))
	return vals.Encode()
}

func buildRFC4252UserAuthBlob(user, service, alg string, pubBlob []byte) []byte {
	var b []byte
	b = appendSSHString(b, []byte("session-id-32-bytes-placeholder!"))
	b = append(b, 50)
	b = appendSSHString(b, []byte(user))
	b = appendSSHString(b, []byte(service))
	b = appendSSHString(b, []byte("publickey"))
	b = append(b, 1)
	b = appendSSHString(b, []byte(alg))
	b = appendSSHString(b, pubBlob)
	return b
}

func TestVerifyTelegramInitData(t *testing.T) {
	const botToken = "123456:TEST-BOT-TOKEN"
	const ownerID int64 = 99887766
	now := time.Now()

	valid := buildSignedInitData(botToken, ownerID, now.Add(-10*time.Second))
	u, err := verifyTelegramInitData(valid, botToken, ownerID, now)
	if err != nil || u.ID != ownerID {
		t.Fatalf("expected valid initData, got u=%v err=%v", u, err)
	}
	if _, err := verifyTelegramInitData(buildSignedInitData(botToken, 111111, now), botToken, ownerID, now); err == nil {
		t.Fatal("expected unauthorized user to be rejected")
	}
	if _, err := verifyTelegramInitData(buildSignedInitData(botToken, ownerID, now.Add(-10*time.Minute)), botToken, ownerID, now); err == nil {
		t.Fatal("expected expired initData to be rejected")
	}
	if _, err := verifyTelegramInitData(strings.Replace(valid, "Alice", "Eve", 1), botToken, ownerID, now); err == nil {
		t.Fatal("expected tampered initData to be rejected")
	}
}

func TestParseSSHSignData(t *testing.T) {
	blob := buildRFC4252UserAuthBlob("deploy", "ssh-connection", "ssh-ed25519", []byte("fake-key-blob"))
	user, svc, alg := parseSSHSignData(blob)
	if user != "deploy" || svc != "ssh-connection" || alg != "ssh-ed25519" {
		t.Fatalf("unexpected parsed userauth: user=%q svc=%q alg=%q", user, svc, alg)
	}
	u2, s2, a2 := parseSSHSignData([]byte("SSHSIG\x00\x00\x00\x03git"))
	if u2 != "(sshsig)" || s2 != "sshsig" || a2 != "sshsig" {
		t.Fatalf("expected sshsig detection, got %q %q %q", u2, s2, a2)
	}
}

func TestTOCTOUDetection(t *testing.T) {
	dir := t.TempDir()
	pkgPath := filepath.Join(dir, "demo-1.0-1-x86_64.pkg.tar.zst")
	if err := os.WriteFile(pkgPath, []byte("original-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum, size, err := fileSHA256(pkgPath)
	if err != nil {
		t.Fatal(err)
	}
	pkgs := []pkgSpec{{Filename: filepath.Base(pkgPath), Path: pkgPath, Size: size, SHA256: sum}}

	if err := verifyPackagesUnchanged(pkgs); err != nil {
		t.Fatalf("unchanged package should pass: %v", err)
	}
	if err := os.WriteFile(pkgPath, []byte("tampered-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyPackagesUnchanged(pkgs); err == nil || !strings.Contains(err.Error(), "TOCTOU") {
		t.Fatalf("expected TOCTOU error, got: %v", err)
	}
}

func TestSSHAgentAndGPGSignApprovalFlows(t *testing.T) {
	const botToken = "123456:TEST-BOT-TOKEN"
	const ownerID int64 = 777777
	cfg := &Config{
		BotToken:        botToken,
		AllowedChatID:   ownerID,
		AllowedUserID:   ownerID,
		RPCSharedToken:  "test-bearer-secret",
		ApprovalTimeout: 120,
	}
	srv := newGatewayServer(cfg, nil)
	srv.sshSignFn = func(_ *Config, spec *sshSignSpec, pass string) (string, error) {
		if pass != "correct-secret" {
			return "", errInvalidPassphrase
		}
		return base64.StdEncoding.EncodeToString([]byte("signed:" + spec.SSHUser)), nil
	}
	srv.gpgSignFn = func(_ *Config, spec *gpgSignSpec, pass string) (string, error) {
		if pass != "correct-secret" {
			return "", errInvalidPassphrase
		}
		return "-----BEGIN PGP SIGNATURE-----\nMOCK-" + spec.SHA256[:8] + "\n-----END PGP SIGNATURE-----\n", nil
	}

	rpcTS := httptest.NewServer(srv.rpcHandler(true))
	defer rpcTS.Close()
	webTS := httptest.NewServer(srv.webHandler())
	defer webTS.Close()

	r0, err := http.Get(webTS.URL + "/")
	if err != nil || r0.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on /, got %v %v", r0, err)
	}
	r0.Body.Close()

	rUnauth, err := http.Post(rpcTS.URL+"/v1/ssh-agent/sign", "application/json", strings.NewReader(`{}`))
	if err != nil || rUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %v %v", rUnauth, err)
	}
	rUnauth.Body.Close()

	pubBlob := []byte("ssh-ed25519-keyblob")
	userAuth := buildRFC4252UserAuthBlob("ops", "ssh-connection", "ssh-ed25519", pubBlob)
	sshReqBody, _ := json.Marshal(map[string]any{
		"requester":       "dev-laptop",
		"context":         "ssh prod",
		"key_blob_base64": base64.StdEncoding.EncodeToString(pubBlob),
		"data_base64":     base64.StdEncoding.EncodeToString(userAuth),
		"flags":           0,
	})
	hReq, _ := http.NewRequest(http.MethodPost, rpcTS.URL+"/v1/ssh-agent/sign", bytes.NewReader(sshReqBody))
	hReq.Header.Set("Authorization", "Bearer test-bearer-secret")
	hReq.Header.Set("Content-Type", "application/json")
	r1, err := http.DefaultClient.Do(hReq)
	if err != nil || r1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /v1/ssh-agent/sign, got %v %v", r1, err)
	}
	var sshCreated struct {
		RequestID string `json:"request_id"`
		SSHUser   string `json:"ssh_user"`
	}
	_ = json.NewDecoder(r1.Body).Decode(&sshCreated)
	r1.Body.Close()
	if sshCreated.SSHUser != "ops" {
		t.Fatalf("expected parsed ssh_user=ops, got %q", sshCreated.SSHUser)
	}

	reqObj, ok := srv.mgr.get(sshCreated.RequestID)
	if !ok {
		t.Fatal("missing ssh request")
	}

	noInitBody, _ := json.Marshal(map[string]string{
		"id": reqObj.ID, "token": reqObj.Token, "init_data": "", "passphrase": "correct-secret",
	})
	rNoInit, _ := http.Post(webTS.URL+"/api/approve", "application/json", bytes.NewReader(noInitBody))
	if rNoInit.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without initData, got %d", rNoInit.StatusCode)
	}
	rNoInit.Body.Close()

	validInit := buildSignedInitData(botToken, ownerID, time.Now())

	badBody, _ := json.Marshal(map[string]string{
		"id": reqObj.ID, "token": reqObj.Token, "init_data": validInit, "passphrase": "wrong",
	})
	rBad, _ := http.Post(webTS.URL+"/api/approve", "application/json", bytes.NewReader(badBody))
	if rBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong passphrase, got %d", rBad.StatusCode)
	}
	rBad.Body.Close()

	goodBody, _ := json.Marshal(map[string]string{
		"id": reqObj.ID, "token": reqObj.Token, "init_data": validInit, "passphrase": "correct-secret",
	})
	rGood, _ := http.Post(webTS.URL+"/api/approve", "application/json", bytes.NewReader(goodBody))
	if rGood.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid approval, got %d", rGood.StatusCode)
	}
	rGood.Body.Close()

	wReq, _ := http.NewRequest(http.MethodPost, rpcTS.URL+"/v1/wait",
		strings.NewReader(fmt.Sprintf(`{"request_id":%q,"timeout_seconds":5}`, reqObj.ID)))
	wReq.Header.Set("Authorization", "Bearer test-bearer-secret")
	rWait, err := http.DefaultClient.Do(wReq)
	if err != nil || rWait.StatusCode != http.StatusOK {
		t.Fatalf("wait failed: %v %v", rWait, err)
	}
	var waited struct {
		Status    string `json:"status"`
		Signature string `json:"signature"`
	}
	_ = json.NewDecoder(rWait.Body).Decode(&waited)
	rWait.Body.Close()
	sigRaw, _ := base64.StdEncoding.DecodeString(waited.Signature)
	if waited.Status != stateApproved || string(sigRaw) != "signed:ops" {
		t.Fatalf("unexpected ssh wait result: status=%s sig=%q", waited.Status, string(sigRaw))
	}

	gpgReq, err := srv.createGPGSignRequest("detach-armor", "commit.txt", "git commit", "laptop", []byte("tree 123\n"), 60)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 3; attempt++ {
		b, _ := json.Marshal(map[string]string{
			"id": gpgReq.ID, "token": gpgReq.Token, "init_data": validInit, "passphrase": "wrong",
		})
		r, _ := http.Post(webTS.URL+"/api/approve", "application/json", bytes.NewReader(b))
		r.Body.Close()
		if attempt == 3 && r.StatusCode != http.StatusForbidden {
			t.Fatalf("attempt 3 expected 403 locked, got %d", r.StatusCode)
		}
	}
	good2, _ := json.Marshal(map[string]string{
		"id": gpgReq.ID, "token": gpgReq.Token, "init_data": validInit, "passphrase": "correct-secret",
	})
	rLocked, _ := http.Post(webTS.URL+"/api/approve", "application/json", bytes.NewReader(good2))
	rLocked.Body.Close()
	if rLocked.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 after lockout, got %d", rLocked.StatusCode)
	}
}
