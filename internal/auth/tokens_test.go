package auth

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestConcurrentExchangeConsumesOnce(t *testing.T) {
	tokens := New()
	launch, err := issueLaunch(tokens)
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	var accepted atomic.Int32
	for range 32 {
		workers.Go(func() {
			session, err := tokens.Exchange(launch, "")
			if err == nil {
				accepted.Add(1)
				if !tokens.Valid(session) || session == launch {
					t.Error("exchange did not create an independent session")
				}
			}
		})
	}
	workers.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("accepted %d exchanges", accepted.Load())
	}
}

func TestExpirationRevocationAndRestart(t *testing.T) {
	tokens := New()
	now := time.Unix(100, 0)
	tokens.now = func() time.Time { return now }
	expiring, _ := issueLaunch(tokens)
	now = now.Add(LaunchTTL)
	if _, err := tokens.Exchange(expiring, ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("expired launch accepted")
	}
	launch, _ := issueLaunch(tokens)
	session, err := tokens.Exchange(launch, "")
	if err != nil {
		t.Fatal(err)
	}
	if New().Valid(session) {
		t.Fatal("a distinct service accepted the old session")
	}
	now = now.Add(SessionTTL)
	if tokens.Valid(session) {
		t.Fatal("expired session accepted")
	}
	launch, _ = issueLaunch(tokens)
	session, _ = tokens.Exchange(launch, "")
	tokens.Revoke(session)
	if tokens.Valid(session) {
		t.Fatal("revoked session accepted")
	}
	launch, _ = issueLaunch(tokens)
	tokens.Close()
	if _, err := tokens.Exchange(launch, ""); err == nil || len(tokens.sessions) != 0 || len(tokens.launch) != 0 {
		t.Fatal("closing tokens retained authorization")
	}
}

func TestTokenAndFailureLimits(t *testing.T) {
	tokens := New()
	now := time.Unix(100, 0)
	tokens.now = func() time.Time { return now }
	for range maxLaunch {
		if _, err := issueLaunch(tokens); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := issueLaunch(tokens); !errors.Is(err, ErrBusy) {
		t.Fatal("launch pool exceeded its bound")
	}
	now = now.Add(LaunchTTL)
	var previous string
	for range maxSessions {
		launch, err := issueLaunch(tokens)
		if err != nil {
			t.Fatal(err)
		}
		previous, err = tokens.Exchange(launch, "")
		if err != nil {
			t.Fatal(err)
		}
	}
	launch, _ := issueLaunch(tokens)
	if _, err := tokens.Exchange(launch, ""); !errors.Is(err, ErrBusy) {
		t.Fatal("session pool exceeded its bound")
	}
	launch, _ = issueLaunch(tokens)
	replacement, err := tokens.Exchange(launch, previous)
	if err != nil || !tokens.Valid(replacement) || tokens.Valid(previous) {
		t.Fatal("exchange could not rotate an existing session at capacity")
	}
	for range maxFailures {
		if _, err := tokens.Exchange("invalid", ""); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unexpected error before rate limit: %v", err)
		}
	}
	if _, err := tokens.Exchange("invalid", ""); !errors.Is(err, ErrBusy) {
		t.Fatal("failure rate limit not applied")
	}
	now = now.Add(failureTTL)
	if _, err := tokens.Exchange("invalid", ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("rate limit did not recover")
	}
}

func issueLaunch(tokens *Tokens) (string, error) {
	var value string
	_, err := tokens.PrepareLaunch(func(token string) (func(bool), error) {
		value = token
		return nil, nil
	})
	return value, err
}

func TestLaunchCleanupOnExpiryAndCancellation(t *testing.T) {
	tokens := New()
	now := time.Now()
	tokens.now = func() time.Time { return now }
	var launch string
	finished := 0
	cancel, err := tokens.PrepareLaunch(func(value string) (func(bool), error) {
		launch = value
		return func(used bool) {
			if used {
				t.Error("expired launch marked as used")
			}
			finished++
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(LaunchTTL)
	if _, err := tokens.Exchange(launch, ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("expired launch still authorized")
	}
	cancel()
	tokens.Close()
	if finished != 1 {
		t.Fatalf("launch cleanup called %d times", finished)
	}
}
