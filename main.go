package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	MessageThreadID     int64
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
	ApprovalTimeout     int
	RepoIncomingDir     string
	RepoRoot            string
	RepoDBName          string
	RcloneRemote        string
	WatchIncoming       bool
	WatchStableSec      int
	RepoEntryKey        string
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

func defaultRuntimeDir() string {
	if d := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); d != "" {
		return filepath.Join(d, "pitiao")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("pitiao-%d", os.Getuid()))
}

// ensurePrivateDir creates dir (0700) if missing and verifies it is a real directory
// owned by the current UID with no group/other permissions (preventing /tmp hijacking).
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("socket dir %s is not a real directory", dir)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if st.Uid != uint32(os.Getuid()) {
			return fmt.Errorf("socket dir %s is owned by uid %d (expected %d)", dir, st.Uid, os.Getuid())
		}
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("failed tightening permissions on %s: %w", dir, err)
		}
	}
	return nil
}

func loadConfig() (*Config, error) {
	runtimeDir := defaultRuntimeDir()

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
	var threadID int64
	if rawTid := strings.TrimSpace(os.Getenv("TELEGRAM_MESSAGE_THREAD_ID")); rawTid != "" {
		if v, err := strconv.ParseInt(rawTid, 10, 64); err == nil && v > 0 {
			threadID = v
		}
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

	signGrip := strings.TrimSpace(os.Getenv("GPG_SIGN_KEYGRIP"))
	if signGrip != "" && !isValidKeygrip(signGrip) {
		return nil, fmt.Errorf("GPG_SIGN_KEYGRIP must be 40 hex chars (got %q)", signGrip)
	}
	sshGrip := strings.TrimSpace(os.Getenv("GPG_SSH_KEYGRIP"))
	if sshGrip != "" {
		for _, g := range strings.Split(sshGrip, ",") {
			g = strings.TrimSpace(g)
			if g != "" && !isValidKeygrip(g) {
				return nil, fmt.Errorf("GPG_SSH_KEYGRIP entry must be 40 hex chars (got %q)", g)
			}
		}
	}

	approvalTimeout := envIntOr("APPROVAL_TIMEOUT_SECONDS", 300)
	if approvalTimeout < 10 {
		approvalTimeout = 10
	}
	if approvalTimeout > 1800 {
		approvalTimeout = 1800
	}

	return &Config{
		BotToken:            botToken,
		AllowedChatID:       chatID,
		MessageThreadID:     threadID,
		AllowedUserID:       userID,
		PublicBaseURL:       publicBase,
		WebListenAddr:       envOr("WEB_LISTEN_ADDR", ":9443"),
		TLSCertFile:         tlsCert,
		TLSKeyFile:          tlsKey,
		RPCSocketPath:       envOr("RPC_SOCKET_PATH", filepath.Join(runtimeDir, "rpc.sock")),
		RPCTCPListenAddr:    strings.TrimSpace(os.Getenv("RPC_TCP_LISTEN_ADDR")),
		RPCSharedToken:      strings.TrimSpace(os.Getenv("RPC_SHARED_TOKEN")),
		SSHAgentProxySocket: envOr("SSH_AGENT_PROXY_SOCKET", filepath.Join(runtimeDir, "ssh-agent.sock")),
		UpstreamSSHAuthSock: strings.TrimSpace(os.Getenv("UPSTREAM_SSH_AUTH_SOCK")),
		GPGSignKeyID:        strings.TrimSpace(os.Getenv("GPG_SIGN_KEY_ID")),
		GPGSignKeygrip:      strings.ToUpper(signGrip),
		GPGSSHKeygrip:       strings.ToUpper(sshGrip),
		ApprovalTimeout:     approvalTimeout,
		RepoIncomingDir:     strings.TrimSpace(os.Getenv("REPO_INCOMING_DIR")),
		RepoRoot:            strings.TrimSpace(os.Getenv("REPO_ROOT")),
		RepoDBName:          envOr("REPO_DB_NAME", "custom.db.tar.gz"),
		RcloneRemote:        strings.TrimSpace(os.Getenv("RCLONE_REMOTE")),
		WatchIncoming:       envOr("WATCH_INCOMING", "false") == "true",
		WatchStableSec:      envIntOr("WATCH_STABLE_SECONDS", 15),
		RepoEntryKey:        strings.TrimSpace(os.Getenv("REPO_ENTRY_KEY")),
	}, nil
}

type certReloader struct {
	certPath string
	keyPath  string
	reloadMu sync.Mutex
	mu       sync.RWMutex
	cert     *tls.Certificate
	certMod  time.Time
	certSize int64
	keyMod   time.Time
	keySize  int64
}

func newCertReloader(certPath, keyPath string) (*certReloader, error) {
	r := &certReloader{certPath: certPath, keyPath: keyPath}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) reload() error {
	cInfo, err := os.Stat(r.certPath)
	if err != nil {
		return err
	}
	kInfo, err := os.Stat(r.keyPath)
	if err != nil {
		return err
	}
	c, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.cert = &c
	r.certMod = cInfo.ModTime()
	r.certSize = cInfo.Size()
	r.keyMod = kInfo.ModTime()
	r.keySize = kInfo.Size()
	r.mu.Unlock()
	return nil
}

func (r *certReloader) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cInfo, err1 := os.Stat(r.certPath)
	kInfo, err2 := os.Stat(r.keyPath)
	if err1 == nil && err2 == nil {
		r.mu.RLock()
		changed := !cInfo.ModTime().Equal(r.certMod) || cInfo.Size() != r.certSize ||
			!kInfo.ModTime().Equal(r.keyMod) || kInfo.Size() != r.keySize
		r.mu.RUnlock()
		if changed {
			r.reloadMu.Lock()
			r.mu.RLock()
			stillChanged := !cInfo.ModTime().Equal(r.certMod) || cInfo.Size() != r.certSize ||
				!kInfo.ModTime().Equal(r.keyMod) || kInfo.Size() != r.keySize
			r.mu.RUnlock()
			if stillChanged {
				if err := r.reload(); err != nil {
					log.Printf("warn: failed to hot-reload TLS cert: %v", err)
				} else {
					log.Printf("hot-reloaded TLS certificate from %s", r.certPath)
				}
			}
			r.reloadMu.Unlock()
		}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cert, nil
}

type gatewayServer struct {
	cfg          *Config
	mgr          *approvalManager
	tg           *tgClient
	shuttingDown atomic.Bool
	signMu       sync.Mutex // Serializes gpg-agent cache/sign/reload operations only
	repoMu       sync.Mutex // Serializes Arch Repo staging/repo-add/rclone operations
	sshSignFn    func(ctx context.Context, cfg *Config, spec *sshSignSpec, passphrase string) (string, error)
	gpgSignFn    func(ctx context.Context, cfg *Config, spec *gpgSignSpec, passphrase string) (string, error)
	publishFn    func(ctx context.Context, cfg *Config, pkgs []pkgSpec, passphrase string, withSignLock func(func() error) error) (string, error)
	verifyPassFn func(ctx context.Context, cfg *Config, passphrase string) error
	sshIDsFn     func(cfg *Config) ([]sshIdentity, error)
	reloadFn     func(ctx context.Context) error
	directMu     sync.Mutex
	directFails  int
	directLockTo time.Time
}

func newGatewayServer(cfg *Config, tg *tgClient) *gatewayServer {
	return &gatewayServer{
		cfg:       cfg,
		mgr:       newApprovalManager(),
		tg:        tg,
		sshSignFn: signSSHViaGPGAgent,
		gpgSignFn: signPayloadGPG,
		publishFn:    signAndPublishRepo,
		verifyPassFn: verifyGPGPassphrase,
		sshIDsFn:  fetchSSHIdentities,
		reloadFn:  reloadGPGAgent,
	}
}

func (s *gatewayServer) scheduleTimeout(req *approvalReq) {
	d := time.Until(req.Deadline)
	if d < 0 {
		d = 0
	}
	go func() {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-req.done:
			return
		case <-timer.C:
			if req.expireIfPending("approval timed out") {
				s.tg.updateCardStatusWithMarkup(req, "⏱️ 批条已超时失效", retryMarkup(req.ID))
				log.Printf("request expired id=%s kind=%s", req.ID, req.Kind)
			}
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

func (s *gatewayServer) deliverApprovalCard(req *approvalReq) error {
	if err := s.mgr.add(req); err != nil {
		return err
	}
	msgID, err := s.tg.sendApprovalCard(req)
	if err != nil {
		s.mgr.remove(req.ID)
		log.Printf("telegram card delivery failed id=%s: %v", req.ID, err)
		return errors.New("telegram approval card delivery failed")
	}
	if alreadyFin, st := req.setMessageID(msgID); alreadyFin {
		s.tg.updateCardStatus(req, "ℹ️ 批条状态已更新: "+html.EscapeString(st))
	}
	s.scheduleTimeout(req)
	return nil
}

func (s *gatewayServer) createSSHSignRequest(requester, contextStr string, keyBlob, data []byte, flags uint32, timeoutSec int) (*approvalReq, error) {
	if len(keyBlob) == 0 || len(keyBlob) > 8192 {
		return nil, errors.New("invalid key_blob size")
	}
	if len(data) == 0 || len(data) > maxSSHSignDataBytes {
		return nil, fmt.Errorf("data size must be 1..%d bytes", maxSSHSignDataBytes)
	}
	if s.sshIDsFn != nil {
		ids, err := s.sshIDsFn(s.cfg)
		if err != nil {
			return nil, fmt.Errorf("cannot verify authorized SSH keys: %w", err)
		}
		if !isAllowedSSHKeyBlob(ids, keyBlob) {
			return nil, errors.New("requested SSH key_blob is not authorized in upstream ssh-agent")
		}
	}
	sshUser, svc, alg, err := parseSSHSignData(data, keyBlob)
	if err != nil {
		return nil, err
	}

	requester = strings.TrimSpace(requester)
	if requester == "" {
		requester = "remote-agent"
	}
	if len(requester) > 64 {
		requester = requester[:64]
	}
	contextStr = strings.TrimSpace(contextStr)
	if len(contextStr) > 200 {
		contextStr = contextStr[:200]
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
	sum := sha256.Sum256(data)
	req := newApprovalReq("ssh-"+id, tok, kindSSHSign, requester, time.Now().Add(time.Duration(timeoutSec)*time.Second))
	req.SSHSpec = &sshSignSpec{
		Requester:   requester,
		Context:     contextStr,
		SSHUser:     sshUser,
		Service:     svc,
		Algorithm:   alg,
		Fingerprint: sshKeyFingerprint(keyBlob),
		DataSHA256:  hex.EncodeToString(sum[:]),
		KeyBlob:     append([]byte(nil), keyBlob...),
		DataToSign:  append([]byte(nil), data...),
		Flags:       flags,
	}
	if err := s.deliverApprovalCard(req); err != nil {
		return nil, err
	}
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
	req := newApprovalReq("gpg-"+id, tok, kindGPGSign, requester, time.Now().Add(time.Duration(timeoutSec)*time.Second))
	req.GPGSpec = &gpgSignSpec{
		Mode:      mode,
		Label:     label,
		Reason:    reason,
		Requester: requester,
		Size:      len(payload),
		SHA256:    hex.EncodeToString(sum[:]),
		Preview:   sanitizePreview(payload),
		Payload:   append([]byte(nil), payload...),
	}
	if err := s.deliverApprovalCard(req); err != nil {
		return nil, err
	}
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
	req := newApprovalReq("repo-"+id, tok, kindRepoPublish, requester, time.Now().Add(time.Duration(timeoutSec)*time.Second))
	req.Packages = pkgs
	if err := s.deliverApprovalCard(req); err != nil {
		return nil, err
	}
	log.Printf("created repo_publish request id=%s pkgs=%d requester=%s", req.ID, len(pkgs), requester)
	return req, nil
}

func (s *gatewayServer) openDirectRepoRequest() (*approvalReq, bool, error) {
	if s.cfg.RepoIncomingDir == "" || s.cfg.RepoRoot == "" {
		return nil, false, errors.New("repo pipeline not configured (set REPO_INCOMING_DIR and REPO_ROOT)")
	}
	pkgs, err := scanIncomingPackages(s.cfg.RepoIncomingDir)
	if err != nil {
		return nil, false, err
	}
	if len(pkgs) == 0 {
		return nil, true, nil
	}
	sig := repoBatchDigest(pkgs)
	if existing, ok := s.mgr.findActiveDirectRepo(sig); ok {
		return existing, false, nil
	}
	timeoutSec := s.cfg.ApprovalTimeout
	if timeoutSec <= 0 {
		timeoutSec = 300
	}
	if timeoutSec > 1800 {
		timeoutSec = 1800
	}
	id, err := randomToken(9)
	if err != nil {
		return nil, false, err
	}
	tok, err := randomToken(32)
	if err != nil {
		return nil, false, err
	}
	req := newApprovalReq("repo-"+id, tok, kindRepoPublish, "direct-web", time.Now().Add(time.Duration(timeoutSec)*time.Second))
	req.Packages = pkgs
	if err := s.mgr.add(req); err != nil {
		return nil, false, err
	}
	s.scheduleTimeout(req)
	log.Printf("opened direct-web repo_publish request id=%s pkgs=%d", req.ID, len(pkgs))
	return req, false, nil
}

func (s *gatewayServer) checkDirectLocked() (bool, int) {
	s.directMu.Lock()
	defer s.directMu.Unlock()
	if rem := time.Until(s.directLockTo); rem > 0 {
		return true, int(rem.Seconds()) + 1
	}
	return false, 0
}

func (s *gatewayServer) recordDirectPassResult(ok bool) {
	s.directMu.Lock()
	defer s.directMu.Unlock()
	if ok {
		s.directFails = 0
		s.directLockTo = time.Time{}
		return
	}
	s.directFails++
	if s.directFails >= 5 {
		s.directLockTo = time.Now().Add(10 * time.Minute)
		s.directFails = 0
	}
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
	// initData is optional: when opened as a plain URL (not Mini App),
	// Telegram does not provide initData. The request token is sufficient.
	if strings.TrimSpace(initData) != "" {
		if _, err := verifyTelegramInitData(initData, s.cfg.BotToken, s.cfg.AllowedUserID, time.Now()); err != nil {
			return err
		}
	}
	return nil
}

func (s *gatewayServer) handlePassphraseError(w http.ResponseWriter, req *approvalReq, err error, failPrefix string) {
	if errors.Is(err, errInvalidPassphrase) {
		rem, locked, newlyLocked, expiredNow := req.recordBadPassword()
		if locked {
			if newlyLocked {
				s.tg.updateCardStatus(req, "🔒 密码连续错误已达上限，批条自动作废")
			} else if expiredNow {
				s.tg.updateCardStatusWithMarkup(req, "⏱️ 批条已超时失效", retryMarkup(req.ID))
			}
			msg := "密码错误次数过多或批条已终结，本单已作废"
			if expiredNow {
				msg = "批条已超时失效"
			}
			writeJSONResp(w, http.StatusForbidden, map[string]any{
				"error":     msg,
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
	if req.finalize(stateFailed, err.Error(), "") {
		s.tg.updateCardStatus(req, "❌ "+failPrefix+": <code>"+html.EscapeString(err.Error())+"</code>")
	}
	writeJSONResp(w, http.StatusInternalServerError, map[string]any{
		"error":     err.Error(),
		"retryable": false,
	})
}

func (s *gatewayServer) webHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/app", func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Second))
		setSecurityHeaders(w)
		if r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		id := r.URL.Query().Get("id")
		tok := r.URL.Query().Get("t")
		// When opened via t.me startapp, query params are absent but the
		// page reads them from initDataUnsafe.start_param client-side.
		// Only 404 when explicit id/t are present but wrong (bad token).
		if id != "" || tok != "" {
			req, ok := s.mgr.get(id)
			if !ok || !constantTimeEqual(req.Token, tok) {
				http.NotFound(w, r)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(appHTML)
	})

	mux.HandleFunc("/repo", func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Second))
		setSecurityHeaders(w)
		if r.Method != http.MethodGet || s.cfg.RepoEntryKey == "" {
			http.NotFound(w, r)
			return
		}
		k := r.URL.Query().Get("k")
		if !constantTimeEqual(s.cfg.RepoEntryKey, k) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(appHTML)
	})

	mux.HandleFunc("/api/repo/open", func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Second))
		setSecurityHeaders(w)
		if s.cfg.RepoEntryKey == "" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			writeJSONResp(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		var body struct {
			Key string `json:"key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "bad json"})
			return
		}
		if !constantTimeEqual(s.cfg.RepoEntryKey, body.Key) {
			writeJSONResp(w, http.StatusForbidden, map[string]any{"error": "invalid entry key"})
			return
		}
		if locked, waitSec := s.checkDirectLocked(); locked {
			writeJSONResp(w, http.StatusTooManyRequests, map[string]any{
				"error": fmt.Sprintf("密码连续错误过多，直开入口已临时冷却，请 %d 秒后重试", waitSec),
			})
			return
		}
		req, empty, err := s.openDirectRepoRequest()
		if err != nil {
			writeJSONResp(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if empty {
			writeJSONResp(w, http.StatusOK, map[string]any{
				"empty":   true,
				"message": "arch-pkg-incoming 当前没有待签名的包（可能已完成发布）。",
			})
			return
		}
		state, msg, _, _, _ := req.snapshot()
		expiresIn := int(time.Until(req.Deadline).Seconds())
		if expiresIn < 0 {
			expiresIn = 0
		}
		writeJSONResp(w, http.StatusOK, map[string]any{
			"empty":      false,
			"id":         req.ID,
			"token":      req.Token,
			"kind":       req.Kind,
			"state":      state,
			"message":    msg,
			"requester":  req.Requester,
			"expires_in": expiresIn,
			"packages":   req.Packages,
		})
	})

	mux.HandleFunc("/api/request", func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Second))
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
			writeJSONResp(w, http.StatusNotFound, map[string]any{"error": "批条单不存在或已过期"})
			return
		}
		if err := s.verifyWebAuth(req, body.Token, body.InitData); err != nil {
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
		// Allow up to 15 minutes for repo_publish (repo-add + rclone sync) without WriteTimeout truncation.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Minute))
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
			writeJSONResp(w, http.StatusNotFound, map[string]any{"error": "批条单不存在或已过期"})
			return
		}
		if err := s.verifyWebAuth(req, body.Token, body.InitData); err != nil {
			writeJSONResp(w, http.StatusForbidden, map[string]any{"error": err.Error()})
			return
		}
		snap, expiredNow, err := req.beginExecution()
		if err != nil {
			if expiredNow {
				s.tg.updateCardStatusWithMarkup(req, "⏱️ 批条已超时失效", retryMarkup(req.ID))
			}
			writeJSONResp(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}

		if body.Passphrase == "" {
			rem, locked, newlyLocked, expiredNow := req.recordBadPassword()
			if newlyLocked {
				s.tg.updateCardStatus(req, "🔒 密码连续错误已达上限，批条自动作废")
			} else if expiredNow {
				s.tg.updateCardStatusWithMarkup(req, "⏱️ 批条已超时失效", retryMarkup(req.ID))
			}
			writeJSONResp(w, http.StatusBadRequest, map[string]any{
				"error":     fmt.Sprintf("密码不能为空（剩余 %d 次机会）", rem),
				"retryable": !locked,
			})
			return
		}

		pass := body.Passphrase
		body.Passphrase = ""
		withSignLock := func(fn func() error) error {
			s.signMu.Lock()
			defer s.signMu.Unlock()
			if s.shuttingDown.Load() || req.ctx.Err() != nil {
				return context.Canceled
			}
			return fn()
		}

		if req.Kind == kindRepoPublish {
			if s.verifyPassFn != nil {
				verifyErr := withSignLock(func() error {
					return s.verifyPassFn(req.ctx, s.cfg, pass)
				})
				if verifyErr != nil {
					if req.Requester == "direct-web" && errors.Is(verifyErr, errInvalidPassphrase) {
						s.recordDirectPassResult(false)
					}
					pass = ""
					snap.wipe()
					if errors.Is(verifyErr, context.Canceled) {
						writeJSONResp(w, http.StatusConflict, map[string]any{"error": "批条已中止或作废", "retryable": false})
						return
					}
					s.handlePassphraseError(w, req, verifyErr, "GPG 密码验证失败")
					return
				}
			}
			if req.Requester == "direct-web" {
				s.recordDirectPassResult(true)
			}
			_, _, _, _, cardMsgID := req.snapshot()
			if cardMsgID > 0 {
				s.tg.updateCardStatus(req, "⏳ 密码验证通过，正在后台签名并发布…")
			}
			go func(p string, sn *execSnapshot, hasCard bool) {
				defer sn.wipe()
				s.repoMu.Lock()
				resultStr, signErr := s.publishFn(req.ctx, s.cfg, sn.Pkgs, p, withSignLock)
				s.repoMu.Unlock()
				p = ""
				if signErr != nil {
					if errors.Is(signErr, context.Canceled) {
						req.finalize(stateFailed, "批条已中止或作废", "")
						if hasCard {
							s.tg.updateCardStatus(req, "❌ 批条已中止或作废")
						} else {
							_ = s.tg.sendText("📦 <b>PiTiao · Arch Repo</b>\n❌ 批条已中止或作废")
						}
						return
					}
					log.Printf("发布失败: %v", signErr)
					req.finalize(stateFailed, signErr.Error(), "")
					notice := "❌ " + html.EscapeString("发布失败: "+signErr.Error())
					if hasCard {
						s.tg.updateCardStatus(req, notice)
					} else {
						_ = s.tg.sendText("📦 <b>PiTiao · Arch Repo</b>\n" + notice)
					}
					return
				}
				cardNotice := "✅ " + html.EscapeString(resultStr) + "\n🔒 GPG 签名缓存已清零"
				if !req.finalize(stateApproved, resultStr, "") {
					if hasCard {
						s.tg.updateCardStatus(req, "❌ 批条在签名期间已被拒绝、锁定或超时作废")
					}
					return
				}
				if hasCard {
					s.tg.updateCardStatus(req, cardNotice)
				} else {
					_ = s.tg.sendText("📦 <b>PiTiao · Arch Repo 发布完成</b>\n" + cardNotice)
				}
			}(pass, snap, cardMsgID > 0)
			pass = ""
			writeJSONResp(w, http.StatusOK, map[string]any{
				"status":  stateApproved,
				"message": "密码验证通过，正在后台签名发布，可以关闭此页面",
			})
			return
		}

		defer snap.wipe()
		var (
			resultStr  string
			signErr    error
			okMsg      string
			cardNotice string
			failPrefix string
		)
		switch req.Kind {
		case kindSSHSign:
			signErr = withSignLock(func() error {
				var e error
				resultStr, e = s.sshSignFn(req.ctx, s.cfg, snap.SSH, pass)
				return e
			})
			okMsg = fmt.Sprintf("已批条放行 %s (%s) 单次 SSH 签名", snap.SSH.SSHUser, snap.SSH.Service)
			cardNotice = "✅ " + html.EscapeString(okMsg) + "\n🔒 SSH 子密钥缓存已清零"
			failPrefix = "SSH 签名失败"
		case kindGPGSign:
			signErr = withSignLock(func() error {
				var e error
				resultStr, e = s.gpgSignFn(req.ctx, s.cfg, snap.GPG, pass)
				return e
			})
			okMsg = fmt.Sprintf("已批条签署 %s (%s)", snap.GPG.Label, snap.GPG.Mode)
			cardNotice = "✅ " + html.EscapeString(okMsg) + "\n🔒 GPG 签名缓存已清零"
			failPrefix = "GPG 签名失败"
		default:
			signErr = errors.New("unsupported request kind")
			failPrefix = "不支持的请求类型"
		}
		pass = ""

		if signErr != nil {
			if errors.Is(signErr, context.Canceled) {
				writeJSONResp(w, http.StatusConflict, map[string]any{"error": "批条已中止或作废", "retryable": false})
				return
			}
			s.handlePassphraseError(w, req, signErr, failPrefix)
			return
		}
		if !req.finalize(stateApproved, okMsg, resultStr) {
			writeJSONResp(w, http.StatusConflict, map[string]any{
				"error":     "批条在签名期间已被拒绝、锁定或超时作废",
				"retryable": false,
			})
			return
		}
		s.tg.updateCardStatus(req, cardNotice)
		writeJSONResp(w, http.StatusOK, map[string]any{"status": stateApproved, "message": okMsg})
	})

	mux.HandleFunc("/api/deny", func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Second))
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
			writeJSONResp(w, http.StatusNotFound, map[string]any{"error": "批条单不存在"})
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
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(appHTML)
			return
		}
		http.NotFound(w, r)
	})
	return mux
}

func (s *gatewayServer) rpcHandler(requireBearer bool) http.Handler {
	mux := http.NewServeMux()

	authWrap := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if requireBearer {
				tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
				if !ok || s.cfg.RPCSharedToken == "" || !constantTimeEqual(tok, s.cfg.RPCSharedToken) {
					writeJSONResp(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
					return
				}
			}
			next(w, r)
		}
	}

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		if requireBearer {
			writeJSONResp(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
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
			status := http.StatusBadRequest
			if errors.Is(err, errTooManyPending) {
				status = http.StatusTooManyRequests
			}
			writeJSONResp(w, status, map[string]any{"error": err.Error()})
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
			status := http.StatusBadRequest
			if errors.Is(err, errTooManyPending) {
				status = http.StatusTooManyRequests
			}
			writeJSONResp(w, status, map[string]any{"error": err.Error()})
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
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "bad json"})
			return
		}
		req, err := s.createRepoRequest(body.Requester, body.TimeoutSeconds)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, errTooManyPending) {
				status = http.StatusTooManyRequests
			}
			writeJSONResp(w, status, map[string]any{"error": err.Error()})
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
		if waitSec > 2760 {
			waitSec = 2760
		}
		state, msg, sig, _, _ := req.snapshot()
		if state != statePending && state != stateRunning {
			writeJSONResp(w, http.StatusOK, map[string]any{"status": state, "message": msg, "signature": sig})
			return
		}
		timer := time.NewTimer(time.Duration(waitSec) * time.Second)
		defer timer.Stop()
		select {
		case <-req.done:
			state, msg, sig, _, _ = req.snapshot()
			writeJSONResp(w, http.StatusOK, map[string]any{"status": state, "message": msg, "signature": sig})
		case <-r.Context().Done():
			return
		case <-timer.C:
			writeJSONResp(w, http.StatusOK, map[string]any{"status": "wait_timeout"})
		}
	}))

	return mux
}

func (s *gatewayServer) watchIncomingLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	lastSeen := ""
	lastRequestedSig := ""
	stableSince := time.Time{}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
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
			if len(rawNames) == 0 {
				lastRequestedSig = ""
			}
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
		if sig == lastRequestedSig || s.mgr.hasPendingRepoSignature(sig) {
			continue
		}
		lastRequestedSig = sig
		if _, err := s.createRepoRequest("auto-watch", s.cfg.ApprovalTimeout); err != nil {
			log.Printf("auto-watch createRepoRequest failed: %v", err)
		}
	}
}

func (s *gatewayServer) isAllowedChat(chatID int64) bool {
	return chatID == s.cfg.AllowedChatID || (s.cfg.AllowedUserID > 0 && chatID == s.cfg.AllowedUserID)
}

func (s *gatewayServer) handleTelegramUpdate(upd tgUpdate) {
	if cb := upd.CallbackQuery; cb != nil {
		if cb.Message == nil || !s.isAllowedChat(cb.Message.Chat.ID) || cb.From.ID != s.cfg.AllowedUserID {
			s.tg.answerCallback(cb.ID, "未授权的操作者", true)
			return
		}
		action, reqID, ok := strings.Cut(cb.Data, ":")
		if !ok {
			s.tg.answerCallback(cb.ID, "无效操作", false)
			return
		}
		switch action {
		case "deny":
			req, exists := s.mgr.get(reqID)
			if !exists {
				s.tg.answerCallback(cb.ID, "批条单不存在或已过期", false)
				return
			}
			if req.finalize(stateDenied, "denied via Telegram button", "") {
				s.tg.updateCardStatus(req, "❌ 已拒绝")
			}
			s.tg.answerCallback(cb.ID, "❌ 已拒绝", false)
		case "retry":
			s.tg.answerCallback(cb.ID, "🔄 正在重新发起签批...", false)
			go func() {
				if newReq, err := s.createRepoRequest("telegram:retry:"+reqID, s.cfg.ApprovalTimeout); err != nil {
					log.Printf("retry createRepoRequest failed: %v", err)
					_ = s.tg.sendText("🔄 重试失败: " + html.EscapeString(err.Error()))
				} else {
					log.Printf("retry created new request id=%s (from %s)", newReq.ID, reqID)
				}
			}()
		default:
			s.tg.answerCallback(cb.ID, "无效操作", false)
		}
	}

	if msg := upd.Message; msg != nil {
		isAnonAdmin := msg.SenderChat != nil && msg.SenderChat.ID == s.cfg.AllowedChatID && msg.Chat.ID == s.cfg.AllowedChatID
		if !s.isAllowedChat(msg.Chat.ID) || (msg.From.ID != s.cfg.AllowedUserID && !isAnonAdmin) {
			return
		}
		text := strings.TrimSpace(msg.Text)
		fields := strings.Fields(text)
		if len(fields) == 0 {
			return
		}
		cmd := fields[0]
		if idx := strings.Index(cmd, "@"); idx > 0 {
			cmd = cmd[:idx]
		}
		switch cmd {
		case "/start":
			// Handle group->DM deep link: /start req_<id>
			if msg.Chat.ID == s.cfg.AllowedUserID && len(fields) >= 2 && strings.HasPrefix(fields[1], "req_") {
				reqID := strings.TrimPrefix(fields[1], "req_")
				req, exists := s.mgr.get(reqID)
				if !exists {
					_ = s.tg.sendTextTo(msg.Chat.ID, 0, "ℹ️ 该批条单不存在或已过期。")
					return
				}
				st, _, _, _, _ := req.snapshot()
				if st != statePending {
					_ = s.tg.sendTextTo(msg.Chat.ID, 0, fmt.Sprintf("ℹ️ 批条单 <code>%s</code> 当前状态为 <code>%s</code>，无需再审批。", html.EscapeString(reqID), html.EscapeString(st)))
					return
				}
				if dmID, err := s.tg.sendDMWebAppCard(req); err != nil {
					log.Printf("sendDMWebAppCard(%s) failed: %v", reqID, err)
				} else if dmID > 0 {
					if fin, curState := req.setDMMessageID(dmID); fin {
						s.tg.updateCardStatus(req, "ℹ️ 已结束: "+html.EscapeString(curState))
					}
				}
			}
		case "/status":
			extra := ""
			if s.cfg.RepoIncomingDir != "" {
				pkgs, _ := scanIncomingPackages(s.cfg.RepoIncomingDir)
				extra = fmt.Sprintf("\n待签包数: <code>%d</code>", len(pkgs))
			}
			_ = s.tg.sendText(fmt.Sprintf(
				"<b>🛡️ PiTiao (批条) 状态</b>\n待审批批条: <code>%d</code>%s",
				s.mgr.pendingCount(), extra,
			))
		case "/publish":
			go func() {
				if _, err := s.createRepoRequest("telegram:/publish", s.cfg.ApprovalTimeout); err != nil {
					_ = s.tg.sendText("ℹ️ " + html.EscapeString(err.Error()))
				}
			}()
		case "/lock":
			cancelled := s.mgr.cancelAllPending("locked by operator")
			for _, req := range cancelled {
				s.tg.updateCardStatus(req, "🔒 管理员执行 /lock，已中止")
			}
			s.signMu.Lock()
			reloadErr := s.reloadFn(context.Background())
			s.signMu.Unlock()
			if reloadErr != nil {
				_ = s.tg.sendText(fmt.Sprintf("⚠️ 已作废 <code>%d</code> 个批条，但 gpg-agent 重载失败: <code>%s</code>",
					len(cancelled), html.EscapeString(reloadErr.Error())))
			} else {
				_ = s.tg.sendText(fmt.Sprintf("🔒 已锁定 GPG agent 并作废 <code>%d</code> 个待审批批条", len(cancelled)))
			}
		default:
			// Ignore commands belonging to other bots in shared groups.
		}
	}
}

func main() {
	syscall.Umask(0o077)
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("config error: %v", err)
	}
	reloader, err := newCertReloader(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		log.Fatalf("TLS cert load error: %v", err)
	}

	tg := newTGClient(cfg.BotToken, cfg.AllowedChatID, cfg.AllowedUserID, cfg.PublicBaseURL)
	tg.threadID = cfg.MessageThreadID
	if tg.isGroupChat() {
		if uname := tg.fetchBotUsername(); uname != "" {
			log.Printf("Group chat mode enabled (chat=%d thread=%d bot=@%s)", cfg.AllowedChatID, cfg.MessageThreadID, uname)
		} else {
			log.Printf("warn: group chat mode enabled but failed to resolve bot username via getMe")
		}
	}
	srv := newGatewayServer(cfg, tg)

	if err := ensurePrivateDir(filepath.Dir(cfg.RPCSocketPath)); err != nil {
		log.Fatalf("prepare rpc socket dir: %v", err)
	}
	_ = os.Remove(cfg.RPCSocketPath)
	unixLn, err := net.Listen("unix", cfg.RPCSocketPath)
	if err != nil {
		log.Fatalf("listen unix rpc: %v", err)
	}
	if err := os.Chmod(cfg.RPCSocketPath, 0o600); err != nil {
		log.Fatalf("chmod unix rpc: %v", err)
	}
	unixHTTP := &http.Server{
		Handler:           srv.rpcHandler(false),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		log.Printf("Unix RPC listening on %s", cfg.RPCSocketPath)
		if err := unixHTTP.Serve(unixLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			log.Fatalf("unix rpc error: %v", err)
		}
	}()

	var sshLn net.Listener
	if cfg.SSHAgentProxySocket != "" {
		sshLn, err = srv.serveLocalSSHAgentSocket(cfg.SSHAgentProxySocket)
		if err != nil {
			log.Fatalf("gated ssh-agent proxy error: %v", err)
		}
	}

	var tcpSrvs []*http.Server
	if cfg.RPCTCPListenAddr != "" {
		if cfg.RPCSharedToken == "" {
			log.Fatalf("RPC_SHARED_TOKEN is required when RPC_TCP_LISTEN_ADDR is set")
		}
		for _, rawAddr := range strings.Split(cfg.RPCTCPListenAddr, ",") {
			addr := strings.TrimSpace(rawAddr)
			if addr == "" {
				continue
			}
			tcpSrv := &http.Server{
				Addr:              addr,
				Handler:           srv.rpcHandler(true),
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       15 * time.Second,
				IdleTimeout:       120 * time.Second,
				TLSConfig: &tls.Config{
					MinVersion:     tls.VersionTLS13,
					GetCertificate: reloader.getCertificate,
				},
			}
			tcpSrvs = append(tcpSrvs, tcpSrv)
			go func(listenAddr string, s *http.Server) {
				log.Printf("Remote Agent TLS RPC listening on %s", listenAddr)
				if err := s.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Fatalf("remote tcp rpc error (%s): %v", listenAddr, err)
				}
			}(addr, tcpSrv)
		}
	}

	webSrv := &http.Server{
		Addr:              cfg.WebListenAddr,
		Handler:           srv.webHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: reloader.getCertificate,
		},
	}
	go func() {
		log.Printf("HTTPS Telegram Mini App listening on %s (public=%s)", cfg.WebListenAddr, cfg.PublicBaseURL)
		if err := webSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("web server error: %v", err)
		}
	}()

	rootCtx, rootCancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer rootCancel()

	// Periodic background GC for finalized approval requests.
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-rootCtx.Done():
				return
			case <-ticker.C:
				srv.mgr.gc()
			}
		}
	}()

	if cfg.WatchIncoming && cfg.RepoIncomingDir != "" && cfg.RepoRoot != "" {
		log.Printf("auto-watching %s (stable=%ds)", cfg.RepoIncomingDir, cfg.WatchStableSec)
		go srv.watchIncomingLoop(rootCtx)
	}

	// Acquire a file lock on the bot token to prevent two processes
	// from competing on getUpdates (which steals callbacks from each other).
	botLockPath := filepath.Join(os.TempDir(), "pitiao-bot-"+func() string { b := sha256.Sum256([]byte(cfg.BotToken)); return fmt.Sprintf("%x", b[:8]) }()+".lock")
	botLockFile, err := os.OpenFile(botLockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		log.Fatalf("cannot open bot lock file %s: %v", botLockPath, err)
	}
	defer botLockFile.Close()
	// flock(2) between two different processes: second one gets EWOULDBLOCK.
	// (Within one process two fds can both hold flock, but we only need
	// cross-process exclusion here.)
	if err := syscall.Flock(int(botLockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		log.Fatalf("another process is already polling this bot (lock %s held) — refusing to start", botLockPath)
	}
	log.Printf("Telegram polling started (allowed_user=%d chat=%d, lock=%s)", cfg.AllowedUserID, cfg.AllowedChatID, botLockPath)
	offset := int64(0)
	for rootCtx.Err() == nil {
		updates, nextOffset, err := tg.getUpdates(rootCtx, offset)
		if err != nil {
			if rootCtx.Err() != nil {
				break
			}
			log.Printf("getUpdates error: %v", err)
			timer := time.NewTimer(3 * time.Second)
			select {
			case <-rootCtx.Done():
				timer.Stop()
			case <-timer.C:
			}
			continue
		}
		offset = nextOffset
		for _, upd := range updates {
			srv.handleTelegramUpdate(upd)
		}
	}

	// Synchronous graceful shutdown in main():
	// 1. Set shuttingDown barrier so no queued approver can enter gpg-agent after reloadagent.
	// 2. Close all inbound servers/listeners first.
	// 3. Atomically close approvalManager and cancel all active requests.
	// 4. Acquire signMu, lock gpg-agent via reloadagent, and keep signMu held through exit.
	log.Printf("shutdown signal received; closing listeners, locking gpg-agent, and cleaning up sockets")
	srv.shuttingDown.Store(true)
	_ = webSrv.Close()
	for _, ts := range tcpSrvs {
		_ = ts.Close()
	}
	_ = unixHTTP.Close()
	_ = unixLn.Close()
	if sshLn != nil {
		_ = sshLn.Close()
	}
	srv.mgr.closeAndCancelAll("gateway shutting down")
	srv.signMu.Lock()
	if err := srv.reloadFn(context.Background()); err != nil {
		log.Printf("warn: reloadagent on shutdown failed: %v", err)
	}
	_ = os.Remove(cfg.RPCSocketPath)
	if sshLn != nil {
		_ = os.Remove(cfg.SSHAgentProxySocket)
	}
	// Intentionally keep srv.signMu locked until main() returns so no late goroutine touches gpg-agent.
}
