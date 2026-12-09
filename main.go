package main

import (
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/app.html
var appHTML []byte

const (
	maxBodyBytes           = 512 << 10
	maxGPGSignPayloadBytes = 256 << 10
	maxSSHSignDataBytes    = 64 << 10
)

type Config struct {
	BotToken            string
	AllowedChatID       int64
	AllowedUserID       int64
	PublicBaseURL       string
	WebListenAddr       string
	TLSCertFile         string
	TLSKeyFile          string
	RPCSocketPath       string
	RPCTCPListenAddr    string
	RPCSharedToken      string
	SSHAgentProxySocket string
	UpstreamSSHAuthSock string
	GPGSignKeyID        string
	GPGSignKeygrip      string
	GPGSSHKeygrip       string
	SSHUnlockTTL        int
	ApprovalTimeout     int
	RepoIncomingDir     string
	RepoRoot            string
	RepoDBName          string
	RcloneRemote        string
	WatchIncoming       bool
	WatchStableSec      int
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envIntOr(k string, def int) int {
	raw := strings.TrimSpace(os.Getenv(k))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		log.Printf("warn: invalid int for %s=%q, using %d", k, raw, def)
		return def
	}
	return v
}

func loadConfig() (*Config, error) {
	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		runtimeDir = "/tmp"
	}

	botToken := strings.TrimSpace(os.Getenv("TELEGRAM_BOT_TOKEN"))
	if botToken == "" {
		return nil, errors.New("TELEGRAM_BOT_TOKEN is required")
	}
	chatID, err := strconv.ParseInt(strings.TrimSpace(os.Getenv("TELEGRAM_CHAT_ID")), 10, 64)
	if err != nil || chatID == 0 {
		return nil, errors.New("TELEGRAM_CHAT_ID is required")
	}
	userIDStr := strings.TrimSpace(os.Getenv("TELEGRAM_USER_ID"))
	if userIDStr == "" {
		userIDStr = strconv.FormatInt(chatID, 10)
	}
	userID, err := strconv.ParseInt(userIDStr, 10, 64)
	if err != nil || userID <= 0 {
		return nil, errors.New("TELEGRAM_USER_ID must be a positive Telegram user ID")
	}
	publicBase := strings.TrimSpace(os.Getenv("PUBLIC_BASE_URL"))
	if !strings.HasPrefix(publicBase, "https://") {
		return nil, errors.New("PUBLIC_BASE_URL must be an https:// URL (required by Telegram Mini Apps)")
	}
	tlsCert := strings.TrimSpace(os.Getenv("TLS_CERT_FILE"))
	tlsKey := strings.TrimSpace(os.Getenv("TLS_KEY_FILE"))
	if tlsCert == "" || tlsKey == "" {
		return nil, errors.New("TLS_CERT_FILE and TLS_KEY_FILE are required")
	}

	return &Config{
		BotToken:            botToken,
		AllowedChatID:       chatID,
		AllowedUserID:       userID,
		PublicBaseURL:       publicBase,
		WebListenAddr:       envOr("WEB_LISTEN_ADDR", ":9443"),
		TLSCertFile:         tlsCert,
		TLSKeyFile:          tlsKey,
		RPCSocketPath:       envOr("RPC_SOCKET_PATH", filepath.Join(runtimeDir, "openclaw-secure-gateway/rpc.sock")),
		RPCTCPListenAddr:    strings.TrimSpace(os.Getenv("RPC_TCP_LISTEN_ADDR")),
		RPCSharedToken:      strings.TrimSpace(os.Getenv("RPC_SHARED_TOKEN")),
		SSHAgentProxySocket: envOr("SSH_AGENT_PROXY_SOCKET", filepath.Join(runtimeDir, "openclaw-secure-gateway/ssh-agent.sock")),
		UpstreamSSHAuthSock: strings.TrimSpace(os.Getenv("UPSTREAM_SSH_AUTH_SOCK")),
		GPGSignKeyID:        strings.TrimSpace(os.Getenv("GPG_SIGN_KEY_ID")),
		GPGSignKeygrip:      strings.TrimSpace(os.Getenv("GPG_SIGN_KEYGRIP")),
		GPGSSHKeygrip:       strings.TrimSpace(os.Getenv("GPG_SSH_KEYGRIP")),
		SSHUnlockTTL:        envIntOr("SSH_UNLOCK_TTL_SECONDS", 0),
		ApprovalTimeout:     envIntOr("APPROVAL_TIMEOUT_SECONDS", 300),
		RepoIncomingDir:     strings.TrimSpace(os.Getenv("REPO_INCOMING_DIR")),
		RepoRoot:            strings.TrimSpace(os.Getenv("REPO_ROOT")),
		RepoDBName:          envOr("REPO_DB_NAME", "custom.db.tar.gz"),
		RcloneRemote:        strings.TrimSpace(os.Getenv("RCLONE_REMOTE")),
		WatchIncoming:       envOr("WATCH_INCOMING", "false") == "true",
		WatchStableSec:      envIntOr("WATCH_STABLE_SECONDS", 15),
	}, nil
}

type certReloader struct {
	certPath string
	keyPath  string
	mu       sync.RWMutex
	cert     *tls.Certificate
	modTime  time.Time
}

func newCertReloader(certPath, keyPath string) (*certReloader, error) {
	r := &certReloader{certPath: certPath, keyPath: keyPath}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) reload() error {
	info, err := os.Stat(r.certPath)
	if err != nil {
		return err
	}
	c, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.cert = &c
	r.modTime = info.ModTime()
	r.mu.Unlock()
	return nil
}

func (r *certReloader) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if info, err := os.Stat(r.certPath); err == nil {
		r.mu.RLock()
		changed := info.ModTime().After(r.modTime)
		r.mu.RUnlock()
		if changed {
			if err := r.reload(); err != nil {
				log.Printf("warn: failed to hot-reload TLS cert: %v", err)
			} else {
				log.Printf("hot-reloaded TLS certificate from %s", r.certPath)
			}
		}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cert, nil
}

type gatewayServer struct {
	cfg       *Config
	mgr       *approvalManager
	tg        *tgClient
	sshSignFn func(cfg *Config, spec *sshSignSpec, passphrase string) (string, error)
	gpgSignFn func(cfg *Config, spec *gpgSignSpec, passphrase string) (string, error)
	publishFn func(cfg *Config, pkgs []pkgSpec, passphrase string) (string, error)
	sshIDsFn  func(cfg *Config) ([]sshIdentity, error)
}

func newGatewayServer(cfg *Config, tg *tgClient) *gatewayServer {
	return &gatewayServer{
		cfg:       cfg,
		mgr:       newApprovalManager(),
		tg:        tg,
		sshSignFn: signSSHViaGPGAgent,
		gpgSignFn: signPayloadGPG,
		publishFn: signAndPublishRepo,
		sshIDsFn:  fetchSSHIdentities,
	}
}

func (s *gatewayServer) scheduleTimeout(req *approvalReq) {
	d := time.Until(req.Deadline)
	if d < 0 {
		d = 0
	}
	go func() {
		<-time.After(d)
		if req.finalize(stateTimeout, "approval timed out", "") {
			s.tg.updateCardStatus(req, "⏱️ 审批已超时失效")
			log.Printf("request expired id=%s kind=%s", req.ID, req.Kind)
		}
	}()
}

func sanitizePreview(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	max := 400
	if len(b) < max {
		max = len(b)
	}
	sub := b[:max]
	printable := 0
	for _, c := range sub {
		if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7f) || c >= 0x80 {
			printable++
		}
	}
	if printable*10 < len(sub)*8 {
		return fmt.Sprintf("[binary payload, %d bytes]", len(b))
	}
	out := strings.TrimSpace(string(sub))
	if len(b) > max {
		out += "\n…(truncated)"
	}
	return out
}

func (s *gatewayServer) createSSHSignRequest(requester, context string, keyBlob, data []byte, flags uint32, timeoutSec int) (*approvalReq, error) {
	if len(keyBlob) == 0 || len(keyBlob) > 8192 {
		return nil, errors.New("invalid key_blob size")
	}
	if len(data) == 0 || len(data) > maxSSHSignDataBytes {
		return nil, fmt.Errorf("data size must be 1..%d bytes", maxSSHSignDataBytes)
	}
	requester = strings.TrimSpace(requester)
	if requester == "" {
		requester = "remote-agent"
	}
	if len(requester) > 64 {
		requester = requester[:64]
	}
	context = strings.TrimSpace(context)
	if len(context) > 200 {
		context = context[:200]
	}
	if timeoutSec <= 0 {
		timeoutSec = s.cfg.ApprovalTimeout
	}
	if timeoutSec > 1800 {
		timeoutSec = 1800
	}
	id, err := randomToken(9)
	if err != nil {
		return nil, err
	}
	tok, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	sshUser, svc, alg := parseSSHSignData(data)
	sum := sha256.Sum256(data)
	spec := &sshSignSpec{
		Requester:   requester,
		Context:     context,
		SSHUser:     sshUser,
		Service:     svc,
		Algorithm:   alg,
		Fingerprint: sshKeyFingerprint(keyBlob),
		DataSHA256:  hex.EncodeToString(sum[:]),
		KeyBlob:     append([]byte(nil), keyBlob...),
		DataToSign:  append([]byte(nil), data...),
		Flags:       flags,
	}
	req := &approvalReq{
		ID:        "ssh-" + id,
		Token:     tok,
		Kind:      kindSSHSign,
		CreatedAt: time.Now(),
		Deadline:  time.Now().Add(time.Duration(timeoutSec) * time.Second),
		Requester: requester,
		SSHSpec:   spec,
		state:     statePending,
		done:      make(chan string, 1),
	}
	msgID, err := s.tg.sendApprovalCard(req)
	if err != nil {
		return nil, err
	}
	req.setMessageID(msgID)
	s.mgr.add(req)
	s.scheduleTimeout(req)
	log.Printf("created ssh_sign request id=%s user=%s svc=%s requester=%s", req.ID, sshUser, svc, requester)
	return req, nil
}

func (s *gatewayServer) createGPGSignRequest(mode, label, reason, requester string, payload []byte, timeoutSec int) (*approvalReq, error) {
	if len(payload) == 0 || len(payload) > maxGPGSignPayloadBytes {
		return nil, fmt.Errorf("payload size must be 1..%d bytes", maxGPGSignPayloadBytes)
	}
	mode = strings.TrimSpace(mode)
	if mode == "" {
		mode = "detach-armor"
	}
	if mode != "detach" && mode != "detach-armor" && mode != "clearsign" {
		return nil, fmt.Errorf("invalid mode %q (allowed: detach, detach-armor, clearsign)", mode)
	}
	label = strings.TrimSpace(label)
	if label == "" {
		label = "payload"
	}
	if len(label) > 128 {
		label = label[:128]
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "(no reason provided)"
	}
	if len(reason) > 240 {
		reason = reason[:240]
	}
	requester = strings.TrimSpace(requester)
	if requester == "" {
		requester = "remote-agent"
	}
	if len(requester) > 64 {
		requester = requester[:64]
	}
	if timeoutSec <= 0 {
		timeoutSec = s.cfg.ApprovalTimeout
	}
	if timeoutSec > 1800 {
		timeoutSec = 1800
	}
	id, err := randomToken(9)
	if err != nil {
		return nil, err
	}
	tok, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	spec := &gpgSignSpec{
		Mode:      mode,
		Label:     label,
		Reason:    reason,
		Requester: requester,
		Size:      len(payload),
		SHA256:    hex.EncodeToString(sum[:]),
		Preview:   sanitizePreview(payload),
		Payload:   append([]byte(nil), payload...),
	}
	req := &approvalReq{
		ID:        "gpg-" + id,
		Token:     tok,
		Kind:      kindGPGSign,
		CreatedAt: time.Now(),
		Deadline:  time.Now().Add(time.Duration(timeoutSec) * time.Second),
		Requester: requester,
		GPGSpec:   spec,
		state:     statePending,
		done:      make(chan string, 1),
	}
	msgID, err := s.tg.sendApprovalCard(req)
	if err != nil {
		return nil, err
	}
	req.setMessageID(msgID)
	s.mgr.add(req)
	s.scheduleTimeout(req)
	log.Printf("created gpg_sign request id=%s mode=%s label=%s size=%d requester=%s", req.ID, mode, label, len(payload), requester)
	return req, nil
}

func (s *gatewayServer) createRepoRequest(requester string, timeoutSec int) (*approvalReq, error) {
	if s.cfg.RepoIncomingDir == "" || s.cfg.RepoRoot == "" {
		return nil, errors.New("repo pipeline not configured (set REPO_INCOMING_DIR and REPO_ROOT)")
	}
	pkgs, err := scanIncomingPackages(s.cfg.RepoIncomingDir)
	if err != nil {
		return nil, err
	}
	if len(pkgs) == 0 {
		return nil, errors.New("no .pkg.tar.zst files found in incoming directory")
	}
	if timeoutSec <= 0 {
		timeoutSec = s.cfg.ApprovalTimeout
	}
	if timeoutSec > 1800 {
		timeoutSec = 1800
	}
	id, err := randomToken(9)
	if err != nil {
		return nil, err
	}
	tok, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	if requester == "" {
		requester = "cli"
	}
	req := &approvalReq{
		ID:        "repo-" + id,
		Token:     tok,
		Kind:      kindRepoPublish,
		CreatedAt: time.Now(),
		Deadline:  time.Now().Add(time.Duration(timeoutSec) * time.Second),
		Requester: requester,
		Packages:  pkgs,
		state:     statePending,
		done:      make(chan string, 1),
	}
	msgID, err := s.tg.sendApprovalCard(req)
	if err != nil {
		return nil, err
	}
	req.setMessageID(msgID)
	s.mgr.add(req)
	s.scheduleTimeout(req)
	log.Printf("created repo_publish request id=%s pkgs=%d requester=%s", req.ID, len(pkgs), requester)
	return req, nil
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; script-src 'unsafe-inline' https://telegram.org; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'")
}

func writeJSONResp(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *gatewayServer) verifyWebAuth(req *approvalReq, token, initData string) error {
	if req == nil || !constantTimeEqual(req.Token, token) {
		return errors.New("invalid request or token")
	}
	if _, err := verifyTelegramInitData(initData, s.cfg.BotToken, s.cfg.AllowedUserID, time.Now()); err != nil {
		return err
	}
	return nil
}

func (s *gatewayServer) handlePassphraseError(w http.ResponseWriter, req *approvalReq, err error, failPrefix string) {
	if errors.Is(err, errInvalidPassphrase) {
		rem, locked := req.recordBadPassword()
		if locked {
			s.tg.updateCardStatus(req, "🔒 密码连续错误已达上限，审批单自动作废")
			writeJSONResp(w, http.StatusForbidden, map[string]any{
				"error":     "密码错误次数过多，本审批单已锁定作废",
				"retryable": false,
			})
			return
		}
		writeJSONResp(w, http.StatusUnauthorized, map[string]any{
			"error":     fmt.Sprintf("GPG 密码错误，请重试（剩余 %d 次机会）", rem),
			"retryable": true,
		})
		return
	}
	req.finalize(stateFailed, err.Error(), "")
	s.tg.updateCardStatus(req, "❌ "+failPrefix+": <code>"+html.EscapeString(err.Error())+"</code>")
	writeJSONResp(w, http.StatusInternalServerError, map[string]any{
		"error":     err.Error(),
		"retryable": false,
	})
}

func (s *gatewayServer) webHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/app", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		id := r.URL.Query().Get("id")
		tok := r.URL.Query().Get("t")
		req, ok := s.mgr.get(id)
		if !ok || !constantTimeEqual(req.Token, tok) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(appHTML)
	})

	mux.HandleFunc("/api/request", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if r.Method != http.MethodGet {
			writeJSONResp(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		id := r.URL.Query().Get("id")
		tok := r.URL.Query().Get("t")
		initData := r.Header.Get("X-Telegram-Init-Data")
		req, ok := s.mgr.get(id)
		if !ok {
			writeJSONResp(w, http.StatusNotFound, map[string]any{"error": "审批单不存在或已过期"})
			return
		}
		if err := s.verifyWebAuth(req, tok, initData); err != nil {
			writeJSONResp(w, http.StatusForbidden, map[string]any{"error": err.Error()})
			return
		}
		state, msg, _, _, _ := req.snapshot()
		expiresIn := int(time.Until(req.Deadline).Seconds())
		if expiresIn < 0 {
			expiresIn = 0
		}
		writeJSONResp(w, http.StatusOK, map[string]any{
			"id":         req.ID,
			"kind":       req.Kind,
			"state":      state,
			"message":    msg,
			"requester":  req.Requester,
			"expires_in": expiresIn,
			"packages":   req.Packages,
			"gpg":        req.GPGSpec,
			"ssh":        req.SSHSpec,
		})
	})

	mux.HandleFunc("/api/approve", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if r.Method != http.MethodPost {
			writeJSONResp(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		var body struct {
			ID         string `json:"id"`
			Token      string `json:"token"`
			InitData   string `json:"init_data"`
			Passphrase string `json:"passphrase"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "bad json"})
			return
		}
		req, ok := s.mgr.get(body.ID)
		if !ok {
			writeJSONResp(w, http.StatusNotFound, map[string]any{"error": "审批单不存在或已过期"})
			return
		}
		if err := s.verifyWebAuth(req, body.Token, body.InitData); err != nil {
			writeJSONResp(w, http.StatusForbidden, map[string]any{"error": err.Error()})
			return
		}
		if err := req.beginExecution(); err != nil {
			writeJSONResp(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		if body.Passphrase == "" {
			rem, locked := req.recordBadPassword()
			writeJSONResp(w, http.StatusBadRequest, map[string]any{
				"error":     fmt.Sprintf("密码不能为空（剩余 %d 次机会）", rem),
				"retryable": !locked,
			})
			return
		}

		pass := body.Passphrase
		body.Passphrase = ""

		switch req.Kind {
		case kindSSHSign:
			sigB64, err := s.sshSignFn(s.cfg, req.SSHSpec, pass)
			pass = ""
			if err != nil {
				s.handlePassphraseError(w, req, err, "SSH 签名失败")
				return
			}
			msg := fmt.Sprintf("已授权 %s (%s) 单次 SSH 签名", req.SSHSpec.SSHUser, req.SSHSpec.Service)
			req.finalize(stateApproved, msg, sigB64)
			s.tg.updateCardStatus(req, "✅ "+html.EscapeString(msg)+"\n🔒 SSH 子密钥缓存已清除")
			writeJSONResp(w, http.StatusOK, map[string]any{"status": stateApproved, "message": msg})

		case kindGPGSign:
			sig, err := s.gpgSignFn(s.cfg, req.GPGSpec, pass)
			pass = ""
			if err != nil {
				s.handlePassphraseError(w, req, err, "GPG 签名失败")
				return
			}
			msg := fmt.Sprintf("已签署 %s (%s)", req.GPGSpec.Label, req.GPGSpec.Mode)
			req.finalize(stateApproved, msg, sig)
			s.tg.updateCardStatus(req, "✅ "+html.EscapeString(msg)+"\n🔒 GPG 签名缓存已清除")
			writeJSONResp(w, http.StatusOK, map[string]any{"status": stateApproved, "message": msg})

		case kindRepoPublish:
			summary, err := s.publishFn(s.cfg, req.Packages, pass)
			pass = ""
			if err != nil {
				s.handlePassphraseError(w, req, err, "发布失败")
				return
			}
			req.finalize(stateApproved, summary, "")
			s.tg.updateCardStatus(req, "✅ "+html.EscapeString(summary)+"\n🔒 GPG 签名缓存已清除")
			writeJSONResp(w, http.StatusOK, map[string]any{"status": stateApproved, "message": summary})

		default:
			req.finalize(stateFailed, "unsupported request kind", "")
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "unsupported kind"})
		}
	})

	mux.HandleFunc("/api/deny", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if r.Method != http.MethodPost {
			writeJSONResp(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		var body struct {
			ID       string `json:"id"`
			Token    string `json:"token"`
			InitData string `json:"init_data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "bad json"})
			return
		}
		req, ok := s.mgr.get(body.ID)
		if !ok {
			writeJSONResp(w, http.StatusNotFound, map[string]any{"error": "审批单不存在"})
			return
		}
		if err := s.verifyWebAuth(req, body.Token, body.InitData); err != nil {
			writeJSONResp(w, http.StatusForbidden, map[string]any{"error": err.Error()})
			return
		}
		if req.finalize(stateDenied, "denied by operator", "") {
			s.tg.updateCardStatus(req, "❌ 已拒绝")
		}
		writeJSONResp(w, http.StatusOK, map[string]any{"status": stateDenied})
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		http.NotFound(w, r)
	})
	return mux
}

func (s *gatewayServer) rpcHandler(requireBearer bool) http.Handler {
	mux := http.NewServeMux()

	authWrap := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if requireBearer {
				hdr := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				if s.cfg.RPCSharedToken == "" || !constantTimeEqual(hdr, s.cfg.RPCSharedToken) {
					writeJSONResp(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
					return
				}
			}
			next(w, r)
		}
	}

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONResp(w, http.StatusOK, map[string]any{
			"ok":      true,
			"pending": s.mgr.pendingCount(),
		})
	})

	mux.HandleFunc("/v1/ssh-agent/identities", authWrap(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSONResp(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		ids, err := s.sshIDsFn(s.cfg)
		if err != nil {
			writeJSONResp(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]any{"identities": ids})
	}))

	mux.HandleFunc("/v1/ssh-agent/sign", authWrap(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONResp(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		var body struct {
			Requester      string `json:"requester"`
			Context        string `json:"context"`
			KeyBlobB64     string `json:"key_blob_base64"`
			DataB64        string `json:"data_base64"`
			Flags          uint32 `json:"flags"`
			TimeoutSeconds int    `json:"timeout_seconds"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "bad json"})
			return
		}
		keyBlob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body.KeyBlobB64))
		if err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "invalid key_blob_base64"})
			return
		}
		data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body.DataB64))
		if err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "invalid data_base64"})
			return
		}
		req, err := s.createSSHSignRequest(body.Requester, body.Context, keyBlob, data, body.Flags, body.TimeoutSeconds)
		if err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]any{
			"request_id": req.ID,
			"ssh_user":   req.SSHSpec.SSHUser,
			"service":    req.SSHSpec.Service,
		})
	}))

	mux.HandleFunc("/v1/gpg/sign", authWrap(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONResp(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		var body struct {
			Mode           string `json:"mode"`
			Label          string `json:"label"`
			Reason         string `json:"reason"`
			Requester      string `json:"requester"`
			PayloadBase64  string `json:"payload_base64"`
			TimeoutSeconds int    `json:"timeout_seconds"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "bad json"})
			return
		}
		payload, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body.PayloadBase64))
		if err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "invalid payload_base64"})
			return
		}
		req, err := s.createGPGSignRequest(body.Mode, body.Label, body.Reason, body.Requester, payload, body.TimeoutSeconds)
		if err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]any{
			"request_id": req.ID,
			"sha256":     req.GPGSpec.SHA256,
		})
	}))

	mux.HandleFunc("/v1/repo/request", authWrap(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONResp(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		var body struct {
			Requester      string `json:"requester"`
			TimeoutSeconds int    `json:"timeout_seconds"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		req, err := s.createRepoRequest(body.Requester, body.TimeoutSeconds)
		if err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]any{
			"request_id": req.ID,
			"packages":   len(req.Packages),
		})
	}))

	mux.HandleFunc("/v1/wait", authWrap(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONResp(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		var body struct {
			RequestID      string `json:"request_id"`
			TimeoutSeconds int    `json:"timeout_seconds"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "bad json"})
			return
		}
		req, ok := s.mgr.get(strings.TrimSpace(body.RequestID))
		if !ok {
			writeJSONResp(w, http.StatusNotFound, map[string]any{"error": "not found"})
			return
		}
		waitSec := body.TimeoutSeconds
		if waitSec <= 0 {
			waitSec = 310
		}
		if waitSec > 1860 {
			waitSec = 1860
		}
		state, msg, sig, _, _ := req.snapshot()
		if state != statePending && state != stateRunning {
			writeJSONResp(w, http.StatusOK, map[string]any{"status": state, "message": msg, "signature": sig})
			return
		}
		select {
		case <-req.done:
			state, msg, sig, _, _ = req.snapshot()
			writeJSONResp(w, http.StatusOK, map[string]any{"status": state, "message": msg, "signature": sig})
		case <-time.After(time.Duration(waitSec) * time.Second):
			writeJSONResp(w, http.StatusOK, map[string]any{"status": "wait_timeout"})
		}
	}))

	return mux
}

func (s *gatewayServer) watchIncomingLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	lastSeen := ""
	stableSince := time.Time{}

	for range ticker.C {
		entries, err := os.ReadDir(s.cfg.RepoIncomingDir)
		if err != nil {
			continue
		}
		var rawNames []string
		hasTmp := false
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, ".syncthing.") {
				hasTmp = true
				continue
			}
			if !e.IsDir() && !strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".pkg.tar.zst") {
				rawNames = append(rawNames, name)
			}
		}
		if hasTmp || len(rawNames) == 0 {
			lastSeen = ""
			continue
		}
		pkgs, err := scanIncomingPackages(s.cfg.RepoIncomingDir)
		if err != nil || len(pkgs) == 0 {
			lastSeen = ""
			continue
		}
		sig := repoBatchDigest(pkgs)
		if sig != lastSeen {
			lastSeen = sig
			stableSince = time.Now()
			continue
		}
		if time.Since(stableSince) < time.Duration(s.cfg.WatchStableSec)*time.Second {
			continue
		}
		if s.mgr.hasPendingRepoSignature(sig) {
			continue
		}
		if _, err := s.createRepoRequest("auto-watch", s.cfg.ApprovalTimeout); err != nil {
			log.Printf("auto-watch createRepoRequest failed: %v", err)
		}
	}
}

func (s *gatewayServer) handleTelegramUpdate(upd tgUpdate) {
	if cb := upd.CallbackQuery; cb != nil {
		if cb.Message == nil || cb.Message.Chat.ID != s.cfg.AllowedChatID || cb.From.ID != s.cfg.AllowedUserID {
			s.tg.answerCallback(cb.ID, "未授权的操作者", true)
			return
		}
		action, reqID, ok := strings.Cut(cb.Data, ":")
		if !ok || action != "deny" {
			s.tg.answerCallback(cb.ID, "无效操作", false)
			return
		}
		req, exists := s.mgr.get(reqID)
		if !exists {
			s.tg.answerCallback(cb.ID, "请求不存在或已过期", false)
			return
		}
		if req.finalize(stateDenied, "denied via Telegram button", "") {
			s.tg.updateCardStatus(req, "❌ 已拒绝")
		}
		s.tg.answerCallback(cb.ID, "❌ 已拒绝", false)
	}

	if msg := upd.Message; msg != nil {
		if msg.Chat.ID != s.cfg.AllowedChatID || msg.From.ID != s.cfg.AllowedUserID {
			return
		}
		text := strings.TrimSpace(msg.Text)
		switch {
		case strings.HasPrefix(text, "/status"):
			extra := ""
			if s.cfg.RepoIncomingDir != "" {
				pkgs, _ := scanIncomingPackages(s.cfg.RepoIncomingDir)
				extra = fmt.Sprintf("\n待签包数: <code>%d</code>", len(pkgs))
			}
			_ = s.tg.sendText(fmt.Sprintf(
				"<b>🛡️ openclaw-secure-gateway 状态</b>\n待审批请求: <code>%d</code>%s",
				s.mgr.pendingCount(), extra,
			))
		case strings.HasPrefix(text, "/publish"):
			if _, err := s.createRepoRequest("telegram:/publish", s.cfg.ApprovalTimeout); err != nil {
				_ = s.tg.sendText("ℹ️ " + html.EscapeString(err.Error()))
			}
		case strings.HasPrefix(text, "/lock"):
			cancelled := s.mgr.cancelAllPending("locked by operator")
			for _, req := range cancelled {
				s.tg.updateCardStatus(req, "🔒 管理员执行 /lock，已中止")
			}
			_ = exec.Command("gpg-connect-agent", "reloadagent", "/bye").Run()
			_ = s.tg.sendText(fmt.Sprintf("🔒 已锁定 GPG agent 并作废 <code>%d</code> 个待审批请求", len(cancelled)))
		}
	}
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}
	reloader, err := newCertReloader(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		log.Fatalf("TLS cert load error: %v", err)
	}

	tg := newTGClient(cfg.BotToken, cfg.AllowedChatID, cfg.AllowedUserID, cfg.PublicBaseURL)
	srv := newGatewayServer(cfg, tg)

	if err := os.MkdirAll(filepath.Dir(cfg.RPCSocketPath), 0o700); err != nil {
		log.Fatalf("mkdir rpc socket dir: %v", err)
	}
	_ = os.Remove(cfg.RPCSocketPath)
	unixLn, err := net.Listen("unix", cfg.RPCSocketPath)
	if err != nil {
		log.Fatalf("listen unix rpc: %v", err)
	}
	_ = os.Chmod(cfg.RPCSocketPath, 0o600)
	go func() {
		httpSrv := &http.Server{Handler: srv.rpcHandler(false), ReadHeaderTimeout: 10 * time.Second}
		log.Printf("Unix RPC listening on %s", cfg.RPCSocketPath)
		if err := httpSrv.Serve(unixLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("unix rpc error: %v", err)
		}
	}()

	if cfg.SSHAgentProxySocket != "" {
		if err := srv.serveLocalSSHAgentSocket(cfg.SSHAgentProxySocket); err != nil {
			log.Fatalf("gated ssh-agent proxy error: %v", err)
		}
	}

	if cfg.RPCTCPListenAddr != "" {
		if cfg.RPCSharedToken == "" {
			log.Fatalf("RPC_SHARED_TOKEN is required when RPC_TCP_LISTEN_ADDR is set")
		}
		for _, rawAddr := range strings.Split(cfg.RPCTCPListenAddr, ",") {
			addr := strings.TrimSpace(rawAddr)
			if addr == "" {
				continue
			}
			go func(listenAddr string) {
				tcpSrv := &http.Server{
					Addr:              listenAddr,
					Handler:           srv.rpcHandler(true),
					ReadHeaderTimeout: 10 * time.Second,
					TLSConfig: &tls.Config{
						MinVersion:     tls.VersionTLS13,
						GetCertificate: reloader.getCertificate,
					},
				}
				log.Printf("Remote Agent TLS RPC listening on %s", listenAddr)
				if err := tcpSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Fatalf("remote tcp rpc error (%s): %v", listenAddr, err)
				}
			}(addr)
		}
	}

	go func() {
		webSrv := &http.Server{
			Addr:              cfg.WebListenAddr,
			Handler:           srv.webHandler(),
			ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{
				MinVersion:     tls.VersionTLS12,
				GetCertificate: reloader.getCertificate,
			},
		}
		log.Printf("HTTPS Telegram Mini App listening on %s (public=%s)", cfg.WebListenAddr, cfg.PublicBaseURL)
		if err := webSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("web server error: %v", err)
		}
	}()

	if cfg.WatchIncoming && cfg.RepoIncomingDir != "" && cfg.RepoRoot != "" {
		log.Printf("auto-watching %s (stable=%ds)", cfg.RepoIncomingDir, cfg.WatchStableSec)
		go srv.watchIncomingLoop()
	}

	log.Printf("Telegram polling started (allowed_user=%d chat=%d)", cfg.AllowedUserID, cfg.AllowedChatID)
	offset := int64(0)
	for {
		updates, nextOffset, err := tg.getUpdates(offset)
		if err != nil {
			log.Printf("getUpdates error: %v", err)
			time.Sleep(3 * time.Second)
			continue
		}
		offset = nextOffset
		for _, upd := range updates {
			srv.handleTelegramUpdate(upd)
		}
	}
}
