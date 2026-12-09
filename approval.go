package main

import (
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
	retainCompletedFor  = 30 * time.Minute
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

	mu        sync.Mutex
	state     string
	messageID int64
	attempts  int
	resultMsg string
	signature string // base64 for ssh_sign / binary detach, or UTF-8 text for armored/clearsign
	done      chan string
	finalized bool
}

type approvalManager struct {
	mu       sync.RWMutex
	requests map[string]*approvalReq
}

func newApprovalManager() *approvalManager {
	return &approvalManager{requests: make(map[string]*approvalReq)}
}

func (m *approvalManager) add(r *approvalReq) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for id, old := range m.requests {
		old.mu.Lock()
		fin := old.finalized
		old.mu.Unlock()
		if fin && now.Sub(old.CreatedAt) > retainCompletedFor {
			delete(m.requests, id)
		}
	}
	m.requests[r.ID] = r
}

func (m *approvalManager) get(id string) (*approvalReq, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.requests[id]
	return r, ok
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
		if r.state == statePending || r.state == stateRunning {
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

func (r *approvalReq) snapshot() (state, resultMsg, sig string, attempts int, msgID int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state, r.resultMsg, r.signature, r.attempts, r.messageID
}

func (r *approvalReq) setMessageID(id int64) {
	r.mu.Lock()
	r.messageID = id
	r.mu.Unlock()
}

func (r *approvalReq) beginExecution() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finalized {
		return fmt.Errorf("request already finalized (%s)", r.state)
	}
	if time.Now().After(r.Deadline) {
		r.state = stateTimeout
		r.finalized = true
		r.resultMsg = "approval expired"
		close(r.done)
		return fmt.Errorf("request expired")
	}
	if r.state != statePending {
		return fmt.Errorf("request is currently %s", r.state)
	}
	r.state = stateRunning
	return nil
}

func (r *approvalReq) recordBadPassword() (int, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.attempts++
	rem := maxPasswordAttempts - r.attempts
	if rem <= 0 {
		r.state = stateLocked
		r.resultMsg = "locked after too many invalid passphrase attempts"
		if !r.finalized {
			r.finalized = true
			r.done <- stateLocked
			close(r.done)
		}
		return 0, true
	}
	r.state = statePending
	return rem, false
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
	select {
	case r.done <- toState:
	default:
	}
	close(r.done)
	return true
}
