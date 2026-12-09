package auth

import (
	"testing"
	"time"
)

func setSuperseded(s *Server, hash string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshTokens[hash].SupersededAt = at
}

func hasRefresh(s *Server, hash string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.refreshTokens[hash]
	return ok
}

func TestRetired(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name string
		at   time.Time
		want bool
	}{
		{"current token", time.Time{}, false},
		{"just superseded", now, false},
		{"inside the window", now.Add(-replayGrace + time.Second), false},
		{"past the window", now.Add(-replayGrace - time.Second), true},
	}
	for _, c := range cases {
		rt := &refreshToken{SupersededAt: c.at}
		if got := rt.retired(now); got != c.want {
			t.Errorf("%s: retired = %v, want %v", c.name, got, c.want)
		}
	}
}

// A superseded token is not a live credential: the agents page must count only
// the current token, or one rotation would show up as two sessions.
func TestListConnectionsIgnoresSupersededTokens(t *testing.T) {
	s := newBareServer(t)
	now := time.Now()
	addClient(s, "c1", "Claude", now.Add(-time.Hour))
	addRefresh(s, "old", "c1", now.Add(-time.Hour), now.Add(-time.Minute), now.Add(time.Hour))
	addRefresh(s, "new", "c1", now.Add(-time.Hour), now, now.Add(time.Hour))
	setSuperseded(s, "old", now.Add(-time.Minute))

	c := connByID(t, s.ListConnections(), "c1")
	if c.ActiveTokens != 1 {
		t.Fatalf("ActiveTokens = %d, want 1 (superseded token must not count)", c.ActiveTokens)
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
	addRefresh(s, "old", "c1", now, now, now.Add(time.Hour))
	setSuperseded(s, "old", now.Add(-2*replayGrace))

	s.ListConnections()
	if !hasRefresh(s, "old") {
		t.Fatal("ListConnections purged a token; only load and persist may")
	}
}

// Persisting drops retired tokens but keeps current ones and ones still inside
// their replay window -- even with no token file configured.
func TestPersistPurgesRetiredTokens(t *testing.T) {
	s := newBareServer(t)
	now := time.Now()
	addClient(s, "c1", "Claude", now)
	addRefresh(s, "current", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "recent", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "retired", "c1", now, now, now.Add(time.Hour))
	setSuperseded(s, "recent", now.Add(-time.Minute))
	setSuperseded(s, "retired", now.Add(-2*replayGrace))

	s.mu.Lock()
	err := s.persistRefreshTokensLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if !hasRefresh(s, "current") || !hasRefresh(s, "recent") {
		t.Fatal("persist purged a token that is still current or inside its window")
	}
	if hasRefresh(s, "retired") {
		t.Fatal("persist kept a token whose replay window is over")
	}
}

// Across a restart: the superseded flag round-trips, and retired tokens are
// not loaded. Persisting purges retired tokens itself, so the file is written
// with writeRefreshTokensLocked, which does not.
func TestLoadKeepsSupersededInsideWindowAndDropsRetired(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	s := newTestServer(t, cfg)
	now := time.Now()
	addClient(s, "c1", "Claude", now)
	addRefresh(s, "recent", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "retired", "c1", now, now, now.Add(time.Hour))
	setSuperseded(s, "recent", now.Add(-time.Minute))
	setSuperseded(s, "retired", now.Add(-2*replayGrace))
	s.mu.Lock()
	err := s.writeRefreshTokensLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	restarted := newTestServer(t, cfg)
	restarted.mu.Lock()
	rt, ok := restarted.refreshTokens["recent"]
	superseded := ok && rt.superseded()
	restarted.mu.Unlock()
	if !superseded {
		t.Fatalf("recent superseded token not loaded with its flag: ok=%v", ok)
	}
	if hasRefresh(restarted, "retired") {
		t.Fatal("retired token was loaded")
	}
}

// PruneStale drops retired tokens on an otherwise idle server and saves that
// even when no client is pruned; tokens inside their window stay.
func TestPruneStalePurgesRetiredTokens(t *testing.T) {
	s := newBareServer(t)
	now := time.Now()
	addClient(s, "c1", "Claude", now)
	addRefresh(s, "current", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "recent", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "retired", "c1", now, now, now.Add(time.Hour))
	setSuperseded(s, "recent", now.Add(-time.Minute))
	setSuperseded(s, "retired", now.Add(-2*replayGrace))

	n, err := s.PruneStale()
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("pruned %d clients, want 0", n)
	}
	if hasRefresh(s, "retired") {
		t.Fatal("PruneStale kept a token whose replay window is over")
	}
	if !hasRefresh(s, "current") || !hasRefresh(s, "recent") {
		t.Fatal("PruneStale purged a current token or one inside its window")
	}
}

// With a token file, a purge-only PruneStale reaches the disk: a restart does
// not bring the retired token back.
func TestPruneStalePersistsPurgeOnly(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	s := NewServer(cfg)
	now := time.Now()
	addClient(s, "c1", "Claude", now)
	addRefresh(s, "current", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "retired", "c1", now, now, now.Add(time.Hour))
	// Write both to disk while neither is retired yet.
	if err := s.persistRefreshTokens(); err != nil {
		t.Fatal(err)
	}
	setSuperseded(s, "retired", now.Add(-2*replayGrace))
	if _, err := s.PruneStale(); err != nil {
		t.Fatal(err)
	}
	restarted := NewServer(cfg)
	if hasRefresh(restarted, "retired") || !hasRefresh(restarted, "current") {
		t.Fatal("restart did not reflect the purge-only prune")
	}
}
