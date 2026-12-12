package auth

import (
	"os"
	"strings"
	"testing"
	"time"
)

func setUsed(s *Server, hash string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshTokens[hash].UsedAt = at
}

func setExpiry(s *Server, hash string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshTokens[hash].ExpiresAt = at
}

func hasRefresh(s *Server, hash string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.refreshTokens[hash]
	return ok
}

// A used token is not a live credential: the agents page must count only the
// current token, or one rotation would show up as two sessions.
func TestListConnectionsIgnoresUsedTokens(t *testing.T) {
	s := newBareServer(t)
	now := time.Now()
	addClient(s, "c1", "Claude", now.Add(-time.Hour))
	addRefresh(s, "old", "c1", now.Add(-time.Hour), now.Add(-time.Minute), now.Add(time.Hour))
	addRefresh(s, "new", "c1", now.Add(-time.Hour), now, now.Add(time.Hour))
	setUsed(s, "old", now.Add(-time.Minute))

	c := connByID(t, s.ListConnections(), "c1")
	if c.ActiveTokens != 1 {
		t.Fatalf("ActiveTokens = %d, want 1 (a used token must not count)", c.ActiveTokens)
	}
	if c.Status != StatusActive {
		t.Fatalf("Status = %s, want active", c.Status)
	}
}

// Listing is a read path: it must not purge or otherwise change state.
func TestListConnectionsDoesNotPurge(t *testing.T) {
	s := newBareServer(t)
	now := time.Now()
	addClient(s, "c1", "Claude", now)
	addRefresh(s, "old", "c1", now, now, now.Add(-time.Minute))

	s.ListConnections()
	if !hasRefresh(s, "old") {
		t.Fatal("ListConnections purged a token; load, persist and prune may")
	}
}

// Persisting drops expired tokens but keeps current ones and used ones that
// have not expired, however long ago they were used -- even with no token file.
func TestPersistPurgesOnlyExpiredTokens(t *testing.T) {
	s := newBareServer(t)
	now := time.Now()
	addClient(s, "c1", "Claude", now)
	addRefresh(s, "current", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "used", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "expired", "c1", now, now, now.Add(-time.Minute))
	addRefresh(s, "expired-used", "c1", now, now, now.Add(-time.Minute))
	setUsed(s, "used", now.Add(-30*24*time.Hour))
	setUsed(s, "expired-used", now.Add(-time.Hour))

	s.mu.Lock()
	err := s.persistRefreshTokensLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if !hasRefresh(s, "current") || !hasRefresh(s, "used") {
		t.Fatal("persist purged a token that is current or used but not expired")
	}
	if hasRefresh(s, "expired") || hasRefresh(s, "expired-used") {
		t.Fatal("persist kept an expired token")
	}
}

// Across a restart: the used flag round-trips however old it is, and expired
// tokens are not loaded. Persisting purges expired tokens itself, so the file
// is written with writeRefreshTokensLocked, which does not.
func TestLoadKeepsUsedUntilExpiryAndDropsExpired(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	s := newTestServer(t, cfg)
	now := time.Now()
	addClient(s, "c1", "Claude", now)
	addRefresh(s, "used", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "expired", "c1", now, now, now.Add(-time.Minute))
	setUsed(s, "used", now.Add(-30*24*time.Hour))
	setUsed(s, "expired", now.Add(-time.Hour))
	s.mu.Lock()
	err := s.writeRefreshTokensLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	restarted := newTestServer(t, cfg)
	restarted.mu.Lock()
	rt, ok := restarted.refreshTokens["used"]
	used := ok && rt.used()
	restarted.mu.Unlock()
	if !used {
		t.Fatalf("used token not loaded with its flag: ok=%v", ok)
	}
	if hasRefresh(restarted, "expired") {
		t.Fatal("expired token was loaded")
	}
}

// PruneStale drops expired tokens on an otherwise idle server and saves that
// even when no client is pruned; current and used tokens stay.
func TestPruneStalePurgesExpiredTokens(t *testing.T) {
	s := newBareServer(t)
	now := time.Now()
	addClient(s, "c1", "Claude", now)
	addRefresh(s, "current", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "used", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "expired", "c1", now, now, now.Add(-time.Minute))
	setUsed(s, "used", now.Add(-time.Hour))

	n, err := s.PruneStale()
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("pruned %d clients, want 0", n)
	}
	if hasRefresh(s, "expired") {
		t.Fatal("PruneStale kept an expired token")
	}
	if !hasRefresh(s, "current") || !hasRefresh(s, "used") {
		t.Fatal("PruneStale purged a current token or a used one that has not expired")
	}
}

// With a token file, a purge-only PruneStale reaches the disk: a restart does
// not bring the expired token back.
func TestPruneStalePersistsPurgeOnly(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	s := NewServer(cfg)
	now := time.Now()
	addClient(s, "c1", "Claude", now)
	addRefresh(s, "current", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "expiring", "c1", now, now, now.Add(time.Hour))
	// Write both to disk while neither is expired yet.
	if err := s.persistRefreshTokens(); err != nil {
		t.Fatal(err)
	}
	setExpiry(s, "expiring", now.Add(-time.Minute))
	if _, err := s.PruneStale(); err != nil {
		t.Fatal(err)
	}
	restarted := NewServer(cfg)
	if hasRefresh(restarted, "expiring") || !hasRefresh(restarted, "current") {
		t.Fatal("restart did not reflect the purge-only prune")
	}
	if _, err := os.Stat(cfg.ClientsFile); !os.IsNotExist(err) {
		t.Fatalf("purge-only prune rewrote the client registry (stat err = %v)", err)
	}
}

// If saving after a purge-only prune fails, the prune still succeeds: the
// expired token is gone from memory, the failure is logged, and the page does
// not report an error for something harmless.
func TestPruneStaleSwallowsPurgeOnlySaveFailure(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	s := NewServer(cfg)
	s.encKey = nil // makes every token save fail with errNoEncryptionKey
	now := time.Now()
	addClient(s, "c1", "Claude", now)
	addRefresh(s, "current", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "expired", "c1", now, now, now.Add(-time.Minute))
	buf := captureLog(t)

	n, err := s.PruneStale()
	if n != 0 || err != nil {
		t.Fatalf("PruneStale = (%d, %v), want (0, nil)", n, err)
	}
	if hasRefresh(s, "expired") {
		t.Fatal("expired token still present")
	}
	if !strings.Contains(buf.String(), "prune:") {
		t.Fatalf("save failure not logged: %q", buf.String())
	}
}
