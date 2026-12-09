package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func tokenField(t *testing.T, body map[string]any, k string) string {
	t.Helper()
	v, _ := body[k].(string)
	if v == "" {
		t.Fatalf("response has no %s: %v", k, body)
	}
	return v
}

// accessTokenWorks reports whether RequireBearer accepts access.
func accessTokenWorks(srv *Server, access string) bool {
	h := srv.RequireBearer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code == http.StatusOK
}

func supersedeAt(srv *Server, raw string, at time.Time) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	srv.refreshTokens[hashToken(raw)].SupersededAt = at
}

// The core fix: a client that never saw the first response retries with the
// token it already used and gets the same successor plus a working, fresh
// access token.
func TestReplayReturnsSameRefreshAndFreshAccess(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)

	_, first := refreshRequest(t, srv, owner, refresh)
	status, second := refreshRequest(t, srv, owner, refresh)
	if status != http.StatusOK {
		t.Fatalf("replay: status %d %v", status, second)
	}
	if tokenField(t, first, "refresh_token") != tokenField(t, second, "refresh_token") {
		t.Fatal("replay returned a different refresh token")
	}
	a1, a2 := tokenField(t, first, "access_token"), tokenField(t, second, "access_token")
	if a1 == a2 {
		t.Fatal("replay reused the access token; want a fresh one")
	}
	if !accessTokenWorks(srv, a1) || !accessTokenWorks(srv, a2) {
		t.Fatal("an access token from the original or the replayed response is rejected")
	}
}

// The successor must differ from the predecessor and look like any other token.
func TestSuccessorIsDerivedNotEchoed(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	_, body := refreshRequest(t, srv, owner, refresh)
	next := tokenField(t, body, "refresh_token")
	if next == refresh {
		t.Fatal("successor equals predecessor")
	}
	if len(next) != len(refresh) {
		t.Fatalf("successor length %d, want %d like other refresh tokens", len(next), len(refresh))
	}
}

// Past the window the old token is just invalid.
func TestReplayAfterWindowIsRejected(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	refreshRequest(t, srv, owner, refresh)

	supersedeAt(srv, refresh, time.Now().Add(-replayGrace-time.Second))
	status, body := refreshRequest(t, srv, owner, refresh)
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("replay after window: %d %v, want 400 invalid_grant", status, body)
	}
}

// A different client cannot use someone else's superseded token.
func TestReplayByWrongClientIsRejected(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	intruder, _ := registerClient(t, ts.URL)
	refreshRequest(t, srv, owner, refresh)

	status, body := refreshRequest(t, srv, intruder, refresh)
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("wrong client replay: %d %v", status, body)
	}
}

// If the successor is gone (client revoked), the old token must not resurrect
// a session.
func TestReplayAfterSuccessorRemovedIsRejected(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	_, body := refreshRequest(t, srv, owner, refresh)
	next := tokenField(t, body, "refresh_token")

	srv.mu.Lock()
	delete(srv.refreshTokens, hashToken(next))
	srv.mu.Unlock()

	if status, _ := refreshRequest(t, srv, owner, refresh); status != http.StatusBadRequest {
		t.Fatalf("replay with no successor: status %d, want 400", status)
	}
}

func TestReplayAfterRevokeIsRejected(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	refreshRequest(t, srv, owner, refresh)
	if err := srv.RevokeClient(owner); err != nil {
		t.Fatal(err)
	}
	if status, _ := refreshRequest(t, srv, owner, refresh); status == http.StatusOK {
		t.Fatal("replay succeeded for a revoked client")
	}
}

// A -> B, then B -> C. While B is current a retry of A still returns B; once
// B has been redeemed, a retry of A is refused (the client holds C), but B
// itself still replays to C. A copied old token cannot walk the chain.
func TestReplayChainStopsOnceSuccessorAdvanced(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, a := connectedClient(t, srv, ts)

	_, r1 := refreshRequest(t, srv, owner, a)
	b := tokenField(t, r1, "refresh_token")

	status, again := refreshRequest(t, srv, owner, a)
	if status != http.StatusOK || tokenField(t, again, "refresh_token") != b {
		t.Fatalf("replay of A while B is current: %d %v, want 200 and B", status, again)
	}

	_, r2 := refreshRequest(t, srv, owner, b)
	c := tokenField(t, r2, "refresh_token")

	if status, _ := refreshRequest(t, srv, owner, a); status != http.StatusBadRequest {
		t.Fatalf("replay of A after B advanced: status %d, want 400", status)
	}
	status, again = refreshRequest(t, srv, owner, b)
	if status != http.StatusOK || tokenField(t, again, "refresh_token") != c {
		t.Fatalf("replay of B: %d %v, want 200 and C", status, again)
	}
	if status, _ := refreshRequest(t, srv, owner, c); status != http.StatusOK {
		t.Fatalf("current token C rejected: %d", status)
	}
}

// Replay keeps the original connection time and counts only one live token.
func TestReplayKeepsConnectionMetadata(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	_, before := onlyRefreshToken(t, srv)
	refreshRequest(t, srv, owner, refresh)
	refreshRequest(t, srv, owner, refresh)

	_, current := onlyRefreshToken(t, srv)
	if !current.ConnectedAt.Equal(before.ConnectedAt) {
		t.Fatalf("ConnectedAt changed: %v -> %v", before.ConnectedAt, current.ConnectedAt)
	}
	if got := connByID(t, srv.ListConnections(), owner).ActiveTokens; got != 1 {
		t.Fatalf("ActiveTokens = %d, want 1", got)
	}
}

// A memory-only server (no token file) can still answer a retry.
func TestReplayWithoutTokenFile(t *testing.T) {
	srv, ts := newTestHTTPServerWithConfig(t, Config{Issuer: "http://test.local", OwnerPassphrase: "pw"})
	owner, refresh := connectedClient(t, srv, ts)
	_, first := refreshRequest(t, srv, owner, refresh)
	status, second := refreshRequest(t, srv, owner, refresh)
	if status != http.StatusOK || tokenField(t, first, "refresh_token") != tokenField(t, second, "refresh_token") {
		t.Fatalf("memory-only replay: %d %v", status, second)
	}
}

func TestDeriveSuccessorStability(t *testing.T) {
	k1, err := deriveSuccessorKey([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	k2, err := deriveSuccessorKey([]byte("fedcba9876543210fedcba9876543210"))
	if err != nil {
		t.Fatal(err)
	}
	if deriveSuccessor(k1, "tok", "n") != deriveSuccessor(k1, "tok", "n") {
		t.Fatal("deriveSuccessor is not deterministic")
	}
	if deriveSuccessor(k1, "tok", "n") == deriveSuccessor(k2, "tok", "n") {
		t.Fatal("different keys produced the same successor")
	}
	if deriveSuccessor(k1, "a", "n") == deriveSuccessor(k1, "b", "n") {
		t.Fatal("different predecessors produced the same successor")
	}
	if deriveSuccessor(k1, "tok", "n1") == deriveSuccessor(k1, "tok", "n2") {
		t.Fatal("different nonces produced the same successor")
	}
	if deriveSuccessor(k1, "ab", "c") == deriveSuccessor(k1, "a", "bc") {
		t.Fatal("predecessor/nonce boundary is ambiguous")
	}
}

// Holding the key and an old raw token must not be enough to compute the
// current token: the successor also depends on the old entry's stored nonce.
func TestSuccessorNeedsStoredNonce(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	_, body := refreshRequest(t, srv, owner, refresh)
	next := tokenField(t, body, "refresh_token")

	if got := deriveSuccessor(srv.successorKey, refresh, ""); got == next {
		t.Fatal("successor is computable from the raw token and key alone")
	}
	srv.mu.Lock()
	nonce := srv.refreshTokens[hashToken(refresh)].Nonce
	srv.mu.Unlock()
	if nonce == "" {
		t.Fatal("refresh token has no nonce")
	}
	if got := deriveSuccessor(srv.successorKey, refresh, nonce); got != next {
		t.Fatal("successor does not match the derivation with the stored nonce")
	}
}

// A token from an older file has no nonce; it must still refresh and replay.
func TestLegacyTokenWithoutNonceStillRotatesAndReplays(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	srv.mu.Lock()
	srv.refreshTokens[hashToken(refresh)].Nonce = ""
	srv.mu.Unlock()

	_, first := refreshRequest(t, srv, owner, refresh)
	status, second := refreshRequest(t, srv, owner, refresh)
	if status != http.StatusOK || tokenField(t, first, "refresh_token") != tokenField(t, second, "refresh_token") {
		t.Fatalf("legacy token replay: %d %v", status, second)
	}
}

// Without a successor key refresh keeps working with a random successor, and a
// retry cannot be answered.
func TestNoSuccessorKeyRefreshWorksReplayRejected(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	srv.mu.Lock()
	srv.successorKey = nil
	srv.mu.Unlock()

	status, body := refreshRequest(t, srv, owner, refresh)
	if status != http.StatusOK {
		t.Fatalf("refresh without key: %d %v", status, body)
	}
	if status, _ := refreshRequest(t, srv, owner, refresh); status != http.StatusBadRequest {
		t.Fatalf("replay without key: status %d, want 400", status)
	}
	if status, _ := refreshRequest(t, srv, owner, tokenField(t, body, "refresh_token")); status != http.StatusOK {
		t.Fatalf("successor without key rejected: %d", status)
	}
}

func TestReplayRejectedWhenSuccessorExpired(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	_, body := refreshRequest(t, srv, owner, refresh)
	srv.mu.Lock()
	srv.refreshTokens[hashToken(tokenField(t, body, "refresh_token"))].ExpiresAt = time.Now().Add(-time.Minute)
	srv.mu.Unlock()

	if status, _ := refreshRequest(t, srv, owner, refresh); status != http.StatusBadRequest {
		t.Fatalf("replay with an expired successor: status %d, want 400", status)
	}
}

// A replay is a use: it persists the successor's LastUsedAt, so a restart
// does not see an older time.
func TestReplayPersistsLastUsed(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	srv, ts := newTestHTTPServerWithConfig(t, cfg)
	owner, refresh := connectedClient(t, srv, ts)
	refreshRequest(t, srv, owner, refresh)

	// Pretend the successor was last used long ago, then replay.
	old := time.Now().Add(-time.Hour)
	srv.mu.Lock()
	for _, rt := range srv.refreshTokens {
		if !rt.superseded() {
			rt.LastUsedAt = old
		}
	}
	srv.mu.Unlock()
	// Put the old time on disk too, so only the replay's own save can fix it.
	if err := srv.persistRefreshTokens(); err != nil {
		t.Fatal(err)
	}

	if status, _ := refreshRequest(t, srv, owner, refresh); status != http.StatusOK {
		t.Fatalf("replay: status %d", status)
	}

	restarted := NewServer(cfg)
	restarted.mu.Lock()
	defer restarted.mu.Unlock()
	var found bool
	for _, rt := range restarted.refreshTokens {
		if rt.superseded() {
			continue
		}
		found = true
		if !rt.LastUsedAt.After(old.Add(time.Minute)) {
			t.Fatalf("LastUsedAt after restart = %v, want the replay time", rt.LastUsedAt)
		}
	}
	if !found {
		t.Fatal("no current token after restart")
	}
}
