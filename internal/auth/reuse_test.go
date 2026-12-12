package auth

import (
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"
)

func wantInvalidGrant(t *testing.T, status int, body map[string]any, what string) {
	t.Helper()
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("%s: %d %v, want 400 invalid_grant", what, status, body)
	}
}

// rotate redeems refresh and returns the new access and refresh tokens.
func rotate(t *testing.T, srv *Server, clientID, refresh string) (access, next string) {
	t.Helper()
	status, body := refreshRequest(t, srv, clientID, refresh)
	if status != http.StatusOK {
		t.Fatalf("refresh: %d %v", status, body)
	}
	return tokenField(t, body, "access_token"), tokenField(t, body, "refresh_token")
}

// A used token is refused, and the refusal revokes the chain's active refresh
// token (the one that replaced it). Access tokens are not revoked: they stay
// valid until they expire.
func TestReuseRevokesActiveRefreshTokensOnly(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, r0 := connectedClient(t, srv, ts)
	a1, r1 := rotate(t, srv, owner, r0)
	a2, r2 := rotate(t, srv, owner, r1)
	if !accessTokenWorks(srv, a1) || !accessTokenWorks(srv, a2) {
		t.Fatal("access tokens should work before reuse")
	}

	status, body := refreshRequest(t, srv, owner, r0)
	wantInvalidGrant(t, status, body, "reuse of the first token")

	status, body = refreshRequest(t, srv, owner, r2)
	wantInvalidGrant(t, status, body, "the chain's newest token after reuse")
	if !accessTokenWorks(srv, a1) || !accessTokenWorks(srv, a2) {
		t.Fatal("reuse revoked an access token; only refresh tokens may be revoked")
	}
}

// The state the first redemption writes is exactly one used token and one
// current one; reuse removes the current one and keeps the used marker.
func TestReuseKeepsUsedMarkersAndDropsLiveTokens(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, r0 := connectedClient(t, srv, ts)
	_, r1 := rotate(t, srv, owner, r0)
	if got := refreshTokenCount(srv); got != 2 {
		t.Fatalf("refresh token count = %d, want 2 (used + current)", got)
	}
	refreshRequest(t, srv, owner, r0)
	if got := refreshTokenCount(srv); got != 1 {
		t.Fatalf("refresh token count after reuse = %d, want 1 (the used marker)", got)
	}
	if !hasRefresh(srv, hashToken(r0)) || hasRefresh(srv, hashToken(r1)) {
		t.Fatal("reuse must keep the used token and drop the live successor")
	}
	// Presenting it again is still reuse, not an unknown token.
	buf := captureLog(t)
	refreshRequest(t, srv, owner, r0)
	l := onlyLine(t, buf, "refresh: client_id")
	wantField(t, l, "outcome", "reuse_detected")
	wantField(t, l, "revoked_refresh", "0")
	if _, has := l["revoked_access"]; has {
		t.Errorf("revoked_access is no longer logged: %v", l)
	}
}

// The old retry behaviour is gone: presenting a used token never succeeds, not
// even the instant after it was used.
func TestUsedTokenIsNeverAnsweredAgain(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, r0 := connectedClient(t, srv, ts)
	_, r1 := rotate(t, srv, owner, r0)
	status, body := refreshRequest(t, srv, owner, r0)
	wantInvalidGrant(t, status, body, "immediate retry")
	if _, ok := body["refresh_token"]; ok {
		t.Fatalf("a refresh token was returned for a used one: %v", body)
	}
	_ = r1
}

// Other chains of the same client, and other clients, keep working.
func TestReuseLeavesOtherChainsAndClientsAlone(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, r0 := connectedClient(t, srv, ts)

	// A second chain of the same client: authorizing again starts a new chain.
	redirectURI := srv.clients[owner].RedirectURIs[0]
	otherAccess, otherRefresh := authorizeAndExchange(t, noRedirectClient(), ts.URL, owner, redirectURI, "pw")
	// A different client with its own chain.
	stranger, strangerRefresh := connectedClient(t, srv, ts)

	rotate(t, srv, owner, r0)
	status, body := refreshRequest(t, srv, owner, r0)
	wantInvalidGrant(t, status, body, "reuse")

	if !accessTokenWorks(srv, otherAccess) {
		t.Fatal("the same client's other chain lost its access token")
	}
	if _, next := rotate(t, srv, owner, otherRefresh); next == "" {
		t.Fatal("the same client's other chain cannot refresh")
	}
	if _, next := rotate(t, srv, stranger, strangerRefresh); next == "" {
		t.Fatal("another client cannot refresh")
	}
}

// A used token presented by a client it was not issued to is a mismatch, not
// reuse: it must not let one client revoke another's chain.
func TestUsedTokenFromWrongClientRevokesNothing(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, r0 := connectedClient(t, srv, ts)
	intruder, _ := registerClient(t, ts.URL)
	a1, r1 := rotate(t, srv, owner, r0)

	status, body := refreshRequest(t, srv, intruder, r0)
	wantInvalidGrant(t, status, body, "wrong client")
	if !accessTokenWorks(srv, a1) {
		t.Fatal("a wrong-client request revoked the owner's access token")
	}
	if _, next := rotate(t, srv, owner, r1); next == "" {
		t.Fatal("a wrong-client request revoked the owner's refresh token")
	}
}

// A used token that has expired is just expired: nothing to revoke.
func TestExpiredUsedTokenRevokesNothing(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, r0 := connectedClient(t, srv, ts)
	a1, _ := rotate(t, srv, owner, r0)
	setExpiry(srv, hashToken(r0), time.Now().Add(-time.Minute))

	buf := captureLog(t)
	status, body := refreshRequest(t, srv, owner, r0)
	wantInvalidGrant(t, status, body, "expired used token")
	wantField(t, onlyLine(t, buf, "refresh: client_id"), "outcome", "expired")
	if !accessTokenWorks(srv, a1) {
		t.Fatal("an expired token's refusal revoked a live access token")
	}
}

// Parallel refreshes with one token: exactly one rotates, every other one is
// reuse, and reuse revokes the winner's new token too.
func TestParallelRefreshFirstWinsRestAreReuse(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, r0 := connectedClient(t, srv, ts)

	const n = 20
	var wg sync.WaitGroup
	var mu sync.Mutex
	var winners []string
	failures := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// refreshRequest never calls t.Fatal, so it is safe off the test goroutine.
			status, body := refreshRequest(t, srv, owner, r0)
			mu.Lock()
			defer mu.Unlock()
			if status == http.StatusOK {
				next, _ := body["refresh_token"].(string)
				winners = append(winners, next)
			} else if status == http.StatusBadRequest && body["error"] == "invalid_grant" {
				failures++
			}
		}()
	}
	wg.Wait()
	if len(winners) != 1 || failures != n-1 {
		t.Fatalf("winners=%d failures=%d, want 1 and %d", len(winners), failures, n-1)
	}
	status, body := refreshRequest(t, srv, owner, winners[0])
	wantInvalidGrant(t, status, body, "the winner's token after the others were reuse")
}

// The used marker, and the revocation, survive a restart.
func TestReuseSurvivesRestart(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	srv, ts := newTestHTTPServerWithConfig(t, cfg)
	owner, r0 := connectedClient(t, srv, ts)
	_, r1 := rotate(t, srv, owner, r0)

	restarted := newTestServer(t, cfg)
	status, body := refreshRequest(t, restarted, owner, r0)
	wantInvalidGrant(t, status, body, "reuse after a restart")

	again := newTestServer(t, cfg)
	status, body = refreshRequest(t, again, owner, r1)
	wantInvalidGrant(t, status, body, "the revoked successor after another restart")
	status, body = refreshRequest(t, again, owner, r0)
	wantInvalidGrant(t, status, body, "reuse after another restart")
}

// A normal restart between two refreshes loses nothing: the chain continues.
func TestRotationContinuesAcrossRestart(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	srv, ts := newTestHTTPServerWithConfig(t, cfg)
	owner, r0 := connectedClient(t, srv, ts)
	_, r1 := rotate(t, srv, owner, r0)

	restarted := newTestServer(t, cfg)
	if _, r2 := rotate(t, restarted, owner, r1); r2 == "" {
		t.Fatal("new token lost across restart")
	}
}

// Used entries are written under the SupersededAt key, as files from v0.20 and
// v0.21 have them, so such a file keeps its meaning after an upgrade.
func TestUsedAtKeepsLegacyJSONKey(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	data, err := json.Marshal(&refreshToken{ClientID: "c", UsedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["SupersededAt"]; !ok {
		t.Fatalf("UsedAt not stored under SupersededAt: %s", data)
	}
	var rt refreshToken
	if err := json.Unmarshal([]byte(`{"ClientID":"c","Nonce":"gone","SupersededAt":"`+now.Format(time.RFC3339)+`"}`), &rt); err != nil {
		t.Fatal(err)
	}
	if !rt.used() || !rt.UsedAt.Equal(now) {
		t.Fatalf("legacy entry not read as used: %+v", rt)
	}
}
