package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	kindSSHSign     = "ssh_sign"
	kindGPGSign     = "gpg_sign"
	kindRepoPublish = "repo_publish"

	statePending  = "pending"
	stateRunning  = "running"
	stateApproved = "approved"
	stateDenied   = "denied"
	stateTimeout  = "timeout"
	stateFailed   = "failed"
	stateLocked   = "locked"

	maxPasswordAttempts = 3
	maxPendingRequests  = 64
	retainCompletedFor  = 30 * time.Minute
)

var (
	errTooManyPending = errors.New("too many pending approval requests")
	errShuttingDown   = errors.New("gateway is shutting down")
)

type pkgSpec struct {
	Filename string `json:"filename"`
	Path     string `json:"-"`
	Size     int64  `json:"size"`
	PkgName  string `json:"pkgname"`
	PkgVer   string `json:"pkgver"`
	Arch     string `json:"arch"`
	SHA256   string `json:"sha256"`
}

type gpgSignSpec struct {
	Mode      string `json:"mode"` // detach | detach-armor | clearsign
	Label     string `json:"label"`
	Reason    string `json:"reason"`
	Requester string `json:"requester"`
	Size      int    `json:"size"`
	SHA256    string `json:"sha256"`
	Preview   string `json:"preview"`
	Payload   []byte `json:"-"`
}

func (g *gpgSignSpec) clone() *gpgSignSpec {
	if g == nil {
		return nil
	}
	cp := *g
	if g.Payload != nil {
		cp.Payload = append([]byte(nil), g.Payload...)
	}
	return &cp
}

type sshSignSpec struct {
	Requester   string `json:"requester"`
	Context     string `json:"context"`
	SSHUser     string `json:"ssh_user"`
	Service     string `json:"service"`
	Algorithm   string `json:"algorithm"`
	Fingerprint string `json:"fingerprint"`
	DataSHA256  string `json:"data_sha256"`
	KeyBlob     []byte `json:"-"`
	DataToSign  []byte `json:"-"`
	Flags       uint32 `json:"flags"`
}

func (s *sshSignSpec) clone() *sshSignSpec {
	if s == nil {
		return nil
	}
	cp := *s
	if s.KeyBlob != nil {
		cp.KeyBlob = append([]byte(nil), s.KeyBlob...)
	}
	if s.DataToSign != nil {
		cp.DataToSign = append([]byte(nil), s.DataToSign...)
	}
	return &cp
}

type execSnapshot struct {
	GPG  *gpgSignSpec
	SSH  *sshSignSpec
	Pkgs []pkgSpec
}

func (e *execSnapshot) wipe() {
	if e == nil {
		return
	}
	if e.GPG != nil && len(e.GPG.Payload) > 0 {
		clear(e.GPG.Payload)
		e.GPG.Payload = nil
	}
	if e.SSH != nil && len(e.SSH.DataToSign) > 0 {
		clear(e.SSH.DataToSign)
		e.SSH.DataToSign = nil
	}
}

type approvalReq struct {
	ID        string
	Token     string
	Kind      string
	CreatedAt time.Time
	Deadline  time.Time
	Requester string

	Packages []pkgSpec
	GPGSpec  *gpgSignSpec
	SSHSpec  *sshSignSpec

	ctx    context.Context
	cancel context.CancelFunc

	mu        sync.Mutex
	state     string
	messageID   int64
	dmMessageID int64
	attempts  int
	resultMsg string
	signature string // base64 for ssh_sign / binary detach, or UTF-8 text for armored/clearsign
	done      chan string
	finalized bool
}

func newApprovalReq(id, token, kind, requester string, deadline time.Time) *approvalReq {
	ctx, cancel := context.WithCancel(context.Background())
	return &approvalReq{
		ID:        id,
		Token:     token,
		Kind:      kind,
		CreatedAt: time.Now(),
		Deadline:  deadline,
		Requester: requester,
		ctx:       ctx,
		cancel:    cancel,
		state:     statePending,
		done:      make(chan string, 1),
	}
}

type approvalManager struct {
	mu       sync.RWMutex
	closed   bool
	requests map[string]*approvalReq
}

func newApprovalManager() *approvalManager {
	return &approvalManager{requests: make(map[string]*approvalReq)}
}

func (m *approvalManager) gcLocked(now time.Time) {
	for id, old := range m.requests {
		old.mu.Lock()
		fin := old.finalized
		old.mu.Unlock()
		if fin && now.Sub(old.CreatedAt) > retainCompletedFor {
			delete(m.requests, id)
		}
	}
}

func (m *approvalManager) gc() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gcLocked(time.Now())
}

func (m *approvalManager) add(r *approvalReq) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errShuttingDown
	}
	m.gcLocked(time.Now())

	active := 0
	for _, existing := range m.requests {
		existing.mu.Lock()
		if !existing.finalized {
			active++
		}
		existing.mu.Unlock()
	}
	if active >= maxPendingRequests {
		return errTooManyPending
	}
	m.requests[r.ID] = r
	return nil
}

func (m *approvalManager) remove(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.requests[id]; ok {
		r.finalize(stateFailed, "aborted before delivery", "")
		delete(m.requests, id)
	}
}

func (m *approvalManager) get(id string) (*approvalReq, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.requests[id]
	return r, ok
}

func (m *approvalManager) findActiveDirectRepo(sig string) (*approvalReq, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now()
	for _, r := range m.requests {
		if r.Kind != kindRepoPublish || r.Requester != "direct-web" {
			continue
		}
		r.mu.Lock()
		st := r.state
		fin := r.finalized
		r.mu.Unlock()
		if !fin && st == statePending && r.Deadline.Sub(now) > 30*time.Second && repoBatchDigest(r.Packages) == sig {
			return r, true
		}
	}
	return nil, false
}

func (m *approvalManager) hasPendingRepoSignature(sig string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.requests {
		if r.Kind != kindRepoPublish {
			continue
		}
		r.mu.Lock()
		st := r.state
		r.mu.Unlock()
		if (st == statePending || st == stateRunning) && repoBatchDigest(r.Packages) == sig {
			return true
		}
	}
	return false
}

func (m *approvalManager) pendingCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, r := range m.requests {
		r.mu.Lock()
		if !r.finalized && (r.state == statePending || r.state == stateRunning) {
			n++
		}
		r.mu.Unlock()
	}
	return n
}

func (m *approvalManager) cancelAllPending(reason string) []*approvalReq {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var cancelled []*approvalReq
	for _, r := range m.requests {
		if r.finalize(stateDenied, reason, "") {
			cancelled = append(cancelled, r)
		}
	}
	return cancelled
}

// closeAndCancelAll atomically rejects all future add() calls and cancels all active requests.
func (m *approvalManager) closeAndCancelAll(reason string) []*approvalReq {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	var cancelled []*approvalReq
	for _, r := range m.requests {
		if r.finalize(stateDenied, reason, "") {
			cancelled = append(cancelled, r)
		}
	}
	return cancelled
}

func (r *approvalReq) snapshot() (state, resultMsg, sig string, attempts int, msgID int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state, r.resultMsg, r.signature, r.attempts, r.messageID
}

func (r *approvalReq) setMessageID(id int64) (alreadyFinalized bool, state string) {
	r.mu.Lock()
	r.messageID = id
	fin := r.finalized
	st := r.state
	r.mu.Unlock()
	return fin, st
}

func (r *approvalReq) setDMMessageID(id int64) (alreadyFinalized bool, state string) {
	r.mu.Lock()
	r.dmMessageID = id
	fin := r.finalized
	st := r.state
	r.mu.Unlock()
	return fin, st
}

func (r *approvalReq) getDMMessageID() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dmMessageID
}

// beginExecution transitions pending -> running and returns an isolated deep copy
// of signing payloads so concurrent wipeSensitiveLocked() can never race with signers.
func (r *approvalReq) beginExecution() (snap *execSnapshot, expiredNow bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finalized {
		return nil, false, fmt.Errorf("request already finalized (%s)", r.state)
	}
	if time.Now().After(r.Deadline) {
		r.state = stateTimeout
		r.finalized = true
		r.resultMsg = "approval expired"
		r.wipeSensitiveLocked()
		r.cancel()
		close(r.done)
		return nil, true, fmt.Errorf("request expired")
	}
	if r.state != statePending {
		return nil, false, fmt.Errorf("request is currently %s", r.state)
	}
	r.state = stateRunning
	var pkgsCopy []pkgSpec
	if len(r.Packages) > 0 {
		pkgsCopy = append([]pkgSpec(nil), r.Packages...)
	}
	return &execSnapshot{
		GPG:  r.GPGSpec.clone(),
		SSH:  r.SSHSpec.clone(),
		Pkgs: pkgsCopy,
	}, false, nil
}

// expireIfPending transitions ONLY a still-pending request to stateTimeout so
// an approval already executing (stateRunning) is not aborted mid-publish.
func (r *approvalReq) expireIfPending(msg string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finalized || r.state != statePending {
		return false
	}
	r.state = stateTimeout
	r.resultMsg = msg
	r.finalized = true
	r.wipeSensitiveLocked()
	r.cancel()
	select {
	case r.done <- stateTimeout:
	default:
	}
	close(r.done)
	return true
}

// recordBadPassword increments failure count; never resurrects a finalized request,
// and expires immediately if Deadline elapsed while stateRunning.
func (r *approvalReq) recordBadPassword() (remaining int, locked bool, newlyLocked bool, expiredNow bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finalized || r.state != stateRunning {
		return 0, true, false, false
	}
	r.attempts++
	rem := maxPasswordAttempts - r.attempts
	if rem <= 0 {
		r.state = stateLocked
		r.resultMsg = "locked after too many invalid passphrase attempts"
		r.finalized = true
		r.wipeSensitiveLocked()
		r.cancel()
		select {
		case r.done <- stateLocked:
		default:
		}
		close(r.done)
		return 0, true, true, false
	}
	if time.Now().After(r.Deadline) {
		r.state = stateTimeout
		r.resultMsg = "approval timed out"
		r.finalized = true
		r.wipeSensitiveLocked()
		r.cancel()
		select {
		case r.done <- stateTimeout:
		default:
		}
		close(r.done)
		return 0, true, false, true
	}
	r.state = statePending
	return rem, false, false, false
}

func (r *approvalReq) finalize(toState, msg, sig string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finalized {
		return false
	}
	r.state = toState
	r.resultMsg = msg
	if sig != "" {
		r.signature = sig
	}
	r.finalized = true
	r.wipeSensitiveLocked()
	r.cancel()
	select {
	case r.done <- toState:
	default:
	}
	close(r.done)
	return true
}

func (r *approvalReq) wipeSensitiveLocked() {
	if r.GPGSpec != nil && len(r.GPGSpec.Payload) > 0 {
		clear(r.GPGSpec.Payload)
		r.GPGSpec.Payload = nil
	}
	if r.SSHSpec != nil && len(r.SSHSpec.DataToSign) > 0 {
		clear(r.SSHSpec.DataToSign)
		r.SSHSpec.DataToSign = nil
	}
}
