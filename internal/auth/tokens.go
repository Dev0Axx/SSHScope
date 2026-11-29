// Package auth manages the service's in-memory launch tokens and sessions.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

const (
	LaunchTTL   = 30 * time.Second
	SessionTTL  = 8 * time.Hour
	maxLaunch   = 32
	maxSessions = 64
	maxFailures = 10
	failureTTL  = 30 * time.Second
)

var (
	ErrInvalid = errors.New("invalid launch token")
	ErrBusy    = errors.New("authorization limit reached")
)

type digest [sha256.Size]byte

type launchEntry struct {
	expires time.Time
	finish  func(bool)
	timer   *time.Timer
}

type Tokens struct {
	mu           sync.Mutex
	now          func() time.Time
	launch       map[digest]launchEntry
	sessions     map[digest]time.Time
	failures     int
	failureUntil time.Time
	closed       bool
}

func New() *Tokens {
	return &Tokens{now: time.Now, launch: make(map[digest]launchEntry), sessions: make(map[digest]time.Time)}
}

// PrepareLaunch publishes a new launch credential through a private handoff.
// finish runs once on successful exchange, cancellation, expiry or Close.
// It must not call back into Tokens.
func (t *Tokens) PrepareLaunch(publish func(string) (finish func(bool), err error)) (cancel func(), err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLaunch(t.now())
	if t.closed || len(t.launch) >= maxLaunch {
		return nil, ErrBusy
	}
	token, key := newToken()
	finish, err := publish(token)
	if err != nil {
		return nil, err
	}
	entry := launchEntry{expires: t.now().Add(LaunchTTL), finish: finish}
	cancel = func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.finishLaunch(key, false)
	}
	if finish != nil {
		entry.timer = time.AfterFunc(LaunchTTL, cancel)
	}
	t.launch[key] = entry
	return cancel, nil
}

func (t *Tokens) finishLaunch(key digest, used bool) {
	entry, exists := t.launch[key]
	if !exists {
		return
	}
	delete(t.launch, key)
	if entry.timer != nil {
		entry.timer.Stop()
	}
	if entry.finish != nil {
		entry.finish(used)
	}
}

func (t *Tokens) pruneLaunch(now time.Time) {
	for key, entry := range t.launch {
		if !now.Before(entry.expires) {
			t.finishLaunch(key, false)
		}
	}
}

// Exchange consumes a launch token under the same lock used to create a
// session. A successful exchange can rotate the browser's previous session.
func (t *Tokens) Exchange(launch, previous string) (string, error) {
	key, syntacticallyValid := tokenDigest(launch)
	old, oldValid := tokenDigest(previous)
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if t.closed {
		return "", ErrBusy
	}
	if !now.Before(t.failureUntil) {
		t.failures = 0
		t.failureUntil = now.Add(failureTTL)
	}
	if t.failures >= maxFailures {
		return "", ErrBusy
	}
	t.pruneLaunch(now)
	if _, exists := t.launch[key]; !syntacticallyValid || !exists {
		t.failures++
		return "", ErrInvalid
	}
	prune(t.sessions, now)
	if oldValid {
		delete(t.sessions, old)
	}
	if len(t.sessions) >= maxSessions {
		t.finishLaunch(key, false)
		return "", ErrBusy
	}
	token, session := newToken()
	t.sessions[session] = now.Add(SessionTTL)
	t.finishLaunch(key, true)
	return token, nil
}

func (t *Tokens) Valid(session string) bool {
	key, ok := tokenDigest(session)
	if !ok {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if expiration, exists := t.sessions[key]; exists && t.now().Before(expiration) {
		return true
	}
	delete(t.sessions, key)
	return false
}

func (t *Tokens) Revoke(session string) {
	key, ok := tokenDigest(session)
	if ok {
		t.mu.Lock()
		delete(t.sessions, key)
		t.mu.Unlock()
	}
}

func (t *Tokens) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	for key := range t.launch {
		t.finishLaunch(key, false)
	}
	clear(t.sessions)
}

func prune(tokens map[digest]time.Time, now time.Time) {
	for key, expiry := range tokens {
		if !now.Before(expiry) {
			delete(tokens, key)
		}
	}
}

func newToken() (string, digest) {
	var raw [32]byte
	rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:]), sha256.Sum256(raw[:])
}

func tokenDigest(value string) (digest, bool) {
	var raw [32]byte
	if len(value) != base64.RawURLEncoding.EncodedLen(len(raw)) {
		return digest{}, false
	}
	n, err := base64.RawURLEncoding.Strict().Decode(raw[:], []byte(value))
	if err != nil || n != len(raw) {
		return digest{}, false
	}
	return sha256.Sum256(raw[:]), true
}
