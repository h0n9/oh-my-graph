package auth

import (
	"encoding/json"
	"net/http"
	"strings"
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

// A used token is refused, and the refusal revokes the chain: its active
// refresh token (the one that replaced it) and the access tokens issued from it.
func TestReuseRevokesRefreshAndAccessTokensOfChain(t *testing.T) {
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
	if accessTokenWorks(srv, a1) || accessTokenWorks(srv, a2) {
		t.Fatal("an access token of the revoked chain still works")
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
	wantField(t, l, "revoked_access", "0")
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

	buf := captureLog(t)
	status, body := refreshRequest(t, srv, intruder, r0)
	wantInvalidGrant(t, status, body, "wrong client")
	l := onlyLine(t, buf, "refresh: client_id")
	wantField(t, l, "outcome", "client_mismatch")
	wantField(t, l, "token_client", owner)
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
	a1, r1 := rotate(t, srv, owner, r0)
	setExpiry(srv, hashToken(r0), time.Now().Add(-time.Minute))

	buf := captureLog(t)
	status, body := refreshRequest(t, srv, owner, r0)
	wantInvalidGrant(t, status, body, "expired used token")
	wantField(t, onlyLine(t, buf, "refresh: client_id"), "outcome", "expired")
	if !accessTokenWorks(srv, a1) {
		t.Fatal("an expired token's refusal revoked a live access token")
	}
	if _, next := rotate(t, srv, owner, r1); next == "" {
		t.Fatal("an expired token's refusal revoked the chain's active refresh token")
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
	buf := captureLog(t)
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
	// The first reuse revoked the winner's token; the later ones found nothing.
	revoked := map[string]int{}
	for _, l := range parseLog(buf.String(), "outcome=reuse_detected") {
		revoked[l["revoked_refresh"]]++
	}
	if revoked["1"] != 1 || revoked["0"] != n-2 {
		t.Fatalf("revoked_refresh counts = %v, want one 1 and %d zeros", revoked, n-2)
	}
	access := map[string]int{}
	for _, l := range parseLog(buf.String(), "outcome=reuse_detected") {
		access[l["revoked_access"]]++
	}
	if access["2"] != 1 || access["0"] != n-2 { // the connect's and the winner's
		t.Fatalf("revoked_access counts = %v, want one 2 and %d zeros", access, n-2)
	}
	if got := refreshTokenCount(srv); got != 1 {
		t.Fatalf("refresh token count = %d, want 1 (the used marker)", got)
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

// Chains from before ConnectedAt was recorded all fall back to the client's
// registration time, so they share one family: reuse of one revokes the
// client's other such chains, and a chain with a real ConnectedAt is untouched.
func TestReuseRevokesLegacyChainsTogether(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, a0 := connectedClient(t, srv, ts)
	redirectURI := srv.clients[owner].RedirectURIs[0]
	_, b0 := authorizeAndExchange(t, noRedirectClient(), ts.URL, owner, redirectURI, "pw")
	_, c0 := authorizeAndExchange(t, noRedirectClient(), ts.URL, owner, redirectURI, "pw")

	_, a1 := rotate(t, srv, owner, a0)
	_, b1 := rotate(t, srv, owner, b0)
	_, c1 := rotate(t, srv, owner, c0)
	// a and b are legacy chains (no ConnectedAt, as in an old token file); c is not.
	srv.mu.Lock()
	for _, raw := range []string{a0, a1, b0, b1} {
		srv.refreshTokens[hashToken(raw)].ConnectedAt = time.Time{}
	}
	// Their access tokens were minted with the real family. Give them the
	// fallback one, as a refresh of a legacy token mints them.
	legacy := familyID(owner, srv.clients[owner].CreatedAt)
	for _, at := range srv.tokens {
		for _, raw := range []string{a0, a1, b0, b1} {
			if at.RefreshHash == hashToken(raw) {
				at.Family = legacy
			}
		}
	}
	srv.mu.Unlock()

	buf := captureLog(t)
	status, body := refreshRequest(t, srv, owner, a0)
	wantInvalidGrant(t, status, body, "reuse of a legacy chain")
	l := onlyLine(t, buf, "refresh: client_id")
	wantField(t, l, "revoked_refresh", "2")
	wantField(t, l, "revoked_access", "4") // the connect and the first refresh of chains a and b

	if status, body := refreshRequest(t, srv, owner, b1); status != http.StatusBadRequest {
		t.Fatalf("the client's other legacy chain survived: %d %v", status, body)
	}
	if _, next := rotate(t, srv, owner, c1); next == "" {
		t.Fatal("a chain with its own ConnectedAt was revoked")
	}
}

// If saving the token file fails, reuse is still refused with invalid_grant and
// the revocation still holds in memory (it is only lost on restart).
func TestReuseWithFailingPersistStillRevokes(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	srv, ts := newTestHTTPServerWithConfig(t, cfg)
	owner, r0 := connectedClient(t, srv, ts)
	_, r1 := rotate(t, srv, owner, r0)

	srv.mu.Lock()
	srv.encKey = nil // makes every token save fail with errNoEncryptionKey
	srv.mu.Unlock()
	buf := captureLog(t)
	status, body := refreshRequest(t, srv, owner, r0)
	wantInvalidGrant(t, status, body, "reuse with a failing save")
	if !strings.Contains(buf.String(), errNoEncryptionKey.Error()) {
		t.Fatalf("save failure not logged: %q", buf.String())
	}
	status, body = refreshRequest(t, srv, owner, r1)
	wantInvalidGrant(t, status, body, "the revoked token after a failed save")
}

// Reuse of a token of an older chain leaves a newer chain of the same client
// (with its own ConnectedAt) alone, access tokens included.
func TestReuseOfOlderChainLeavesNewerChainOfSameClient(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, old0 := connectedClient(t, srv, ts)
	_, old1 := rotate(t, srv, owner, old0)
	redirectURI := srv.clients[owner].RedirectURIs[0]
	_, new0 := authorizeAndExchange(t, noRedirectClient(), ts.URL, owner, redirectURI, "pw")
	newAccess, newRefresh := rotate(t, srv, owner, new0)

	status, body := refreshRequest(t, srv, owner, old0)
	wantInvalidGrant(t, status, body, "reuse of the older chain")
	if status, body := refreshRequest(t, srv, owner, old1); status != http.StatusBadRequest {
		t.Fatalf("older chain's token survived: %d %v", status, body)
	}
	if !accessTokenWorks(srv, newAccess) {
		t.Fatal("the newer chain lost its access token")
	}
	if _, next := rotate(t, srv, owner, newRefresh); next == "" {
		t.Fatal("the newer chain cannot refresh")
	}
}

// With no token file the server keeps everything in memory; reuse is detected
// and revoked all the same.
func TestReuseWithoutTokenFile(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	cfg.RefreshTokensFile = ""
	srv, ts := newTestHTTPServerWithConfig(t, cfg)
	owner, r0 := connectedClient(t, srv, ts)
	a1, r1 := rotate(t, srv, owner, r0)

	status, body := refreshRequest(t, srv, owner, r0)
	wantInvalidGrant(t, status, body, "reuse without a token file")
	if accessTokenWorks(srv, a1) {
		t.Fatal("access token of the revoked chain still works")
	}
	status, body = refreshRequest(t, srv, owner, r1)
	wantInvalidGrant(t, status, body, "the revoked successor")
}
