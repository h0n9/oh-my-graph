package auth

import (
	"os"
	"strings"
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
		{"inside the window", now.Add(-DefaultReplayGrace + time.Second), false},
		{"at the boundary", now.Add(-DefaultReplayGrace), false},
		{"past the window", now.Add(-DefaultReplayGrace - time.Second), true},
	}
	for _, c := range cases {
		rt := &refreshToken{SupersededAt: c.at}
		if got := rt.retired(now, DefaultReplayGrace); got != c.want {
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
	setSuperseded(s, "old", now.Add(-2*DefaultReplayGrace))

	s.ListConnections()
	if !hasRefresh(s, "old") {
		t.Fatal("ListConnections purged a token; load, persist and prune may")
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
	setSuperseded(s, "retired", now.Add(-2*DefaultReplayGrace))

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
	setSuperseded(s, "retired", now.Add(-2*DefaultReplayGrace))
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
	setSuperseded(s, "retired", now.Add(-2*DefaultReplayGrace))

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
	setSuperseded(s, "retired", now.Add(-2*DefaultReplayGrace))
	if _, err := s.PruneStale(); err != nil {
		t.Fatal(err)
	}
	restarted := NewServer(cfg)
	if hasRefresh(restarted, "retired") || !hasRefresh(restarted, "current") {
		t.Fatal("restart did not reflect the purge-only prune")
	}
	if _, err := os.Stat(cfg.ClientsFile); !os.IsNotExist(err) {
		t.Fatalf("purge-only prune rewrote the client registry (stat err = %v)", err)
	}
}

// If saving after a purge-only prune fails, the prune still succeeds: the
// retired token is gone from memory, the failure is logged, and the page does
// not report an error for something harmless.
func TestPruneStaleSwallowsPurgeOnlySaveFailure(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	s := NewServer(cfg)
	s.encKey = nil // makes every token save fail with errNoEncryptionKey
	now := time.Now()
	addClient(s, "c1", "Claude", now)
	addRefresh(s, "current", "c1", now, now, now.Add(time.Hour))
	addRefresh(s, "retired", "c1", now, now, now.Add(time.Hour))
	setSuperseded(s, "retired", now.Add(-2*DefaultReplayGrace))
	buf := captureLog(t)

	n, err := s.PruneStale()
	if n != 0 || err != nil {
		t.Fatalf("PruneStale = (%d, %v), want (0, nil)", n, err)
	}
	if hasRefresh(s, "retired") {
		t.Fatal("retired token still present")
	}
	if !strings.Contains(buf.String(), "prune:") {
		t.Fatalf("save failure not logged: %q", buf.String())
	}
}

func TestReplayGraceFor(t *testing.T) {
	for name, c := range map[string]struct{ in, want time.Duration }{
		"zero is the default":      {0, DefaultReplayGrace},
		"negative turns it off":    {-time.Second, 0},
		"in range is kept":         {90 * time.Second, 90 * time.Second},
		"the maximum is kept":      {MaxReplayGrace, MaxReplayGrace},
		"above the maximum capped": {MaxReplayGrace + time.Second, MaxReplayGrace},
	} {
		if got := replayGraceFor(c.in); got != c.want {
			t.Errorf("%s: replayGraceFor(%v) = %v, want %v", name, c.in, got, c.want)
		}
	}
}

func TestReplayGraceFromUser(t *testing.T) {
	for name, c := range map[string]struct {
		in      time.Duration
		want    time.Duration
		wantErr bool
	}{
		"zero means off":    {0, -1, false},
		"in range is kept":  {90 * time.Second, 90 * time.Second, false},
		"default":           {DefaultReplayGrace, DefaultReplayGrace, false},
		"maximum":           {MaxReplayGrace, MaxReplayGrace, false},
		"negative":          {-time.Second, 0, true},
		"above the maximum": {MaxReplayGrace + time.Second, 0, true},
	} {
		got, err := ReplayGraceFromUser(c.in)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%s: ReplayGraceFromUser(%v) = (%v, %v), want (%v, err=%v)", name, c.in, got, err, c.want, c.wantErr)
		}
		if err == nil && c.want < 0 && replayGraceFor(got) != 0 {
			t.Errorf("%s: the Config value %v does not turn retries off", name, got)
		}
	}
}

// With a shorter configured window, loading the token file drops entries that
// are past it even though they would be inside the default window.
func TestLoadUsesConfiguredWindow(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	first := NewServer(cfg)
	now := time.Now()
	addClient(first, "c1", "Claude", now)
	addRefresh(first, "current", "c1", now, now, now.Add(time.Hour))
	addRefresh(first, "older", "c1", now, now, now.Add(time.Hour))
	setSuperseded(first, "older", now.Add(-2*time.Minute))
	if err := first.persistRefreshTokens(); err != nil { // default window: kept
		t.Fatal(err)
	}

	cfg.ReplayGrace = time.Minute
	short := NewServer(cfg)
	if hasRefresh(short, "older") || !hasRefresh(short, "current") {
		t.Fatal("a 1 minute window kept a token superseded 2 minutes ago, or lost the current one")
	}
	cfg.ReplayGrace = 0 // the default, 3 minutes
	long := NewServer(cfg)
	if !hasRefresh(long, "older") {
		t.Fatal("the default window dropped a token superseded 2 minutes ago")
	}
}

// With no window at all a superseded token is retired immediately, even when
// the clock has not ticked since it was marked.
func TestRetiredWithNoWindow(t *testing.T) {
	now := time.Now()
	rt := &refreshToken{SupersededAt: now}
	if !rt.retired(now, 0) {
		t.Fatal("a token superseded at the same instant is not retired with no window")
	}
	if (&refreshToken{}).retired(now, 0) {
		t.Fatal("a current token must never be retired")
	}
}
