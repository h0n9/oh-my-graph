package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// refreshRequest posts a refresh_token grant straight to the handler and
// returns the status and decoded body.
func refreshRequest(t *testing.T, srv *Server, clientID, refresh string) (int, map[string]any) {
	t.Helper()
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refresh},
	}
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.handleToken(rec, req)
	var body map[string]any
	// Non-JSON bodies (plain-text 500s) leave body nil; callers check the status.
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

// connectedClient registers a public client and gives it a refresh token via a
// real authorization-code flow.
func connectedClient(t *testing.T, srv *Server, ts *httptest.Server) (clientID, refresh string) {
	t.Helper()
	id, redirectURI := registerClient(t, ts.URL)
	_, r := authorizeAndExchange(t, noRedirectClient(), ts.URL, id, redirectURI, "pw")
	return id, r
}

func refreshTokenCount(srv *Server) int {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	return len(srv.refreshTokens)
}

// A refresh token presented by the wrong client must be rejected without being
// consumed: the rightful owner can still redeem it.
func TestRefreshByWrongClientLeavesTokenUsable(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	intruder, _ := registerClient(t, ts.URL)

	status, body := refreshRequest(t, srv, intruder, refresh)
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("wrong client: got %d %v, want 400 invalid_grant", status, body)
	}

	status, body = refreshRequest(t, srv, owner, refresh)
	if status != http.StatusOK {
		t.Fatalf("owner could not redeem its token after a wrong-client attempt: %d %v", status, body)
	}
}

// If generating the new pair fails, the presented token must survive so the
// client can retry.
func TestRefreshRandomFailureLeavesTokenIntact(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)

	orig := readRandom
	t.Cleanup(func() { readRandom = orig })
	readRandom = func([]byte) (int, error) { return 0, errors.New("entropy unavailable") }
	status, _ := refreshRequest(t, srv, owner, refresh)
	readRandom = orig
	if status != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 when entropy fails", status)
	}

	if status, body := refreshRequest(t, srv, owner, refresh); status != http.StatusOK {
		t.Fatalf("token was consumed by a failed refresh: %d %v", status, body)
	}
}

// A rejected refresh (unknown token) must not change the stored tokens.
func TestRefreshUnknownTokenChangesNothing(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, _ := connectedClient(t, srv, ts)
	before := refreshTokenCount(srv)

	status, body := refreshRequest(t, srv, owner, "no-such-token")
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("got %d %v, want 400 invalid_grant", status, body)
	}
	if got := refreshTokenCount(srv); got != before {
		t.Fatalf("refresh token count changed %d -> %d", before, got)
	}
}

// After a restart right behind a refresh, the new token works and a retry of
// the old one is still answered with the same successor (replay survives).
func TestRefreshRotationAndReplaySurviveRestart(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(dir, "pw")
	srv, ts := newTestHTTPServerWithConfig(t, cfg)
	owner, refresh := connectedClient(t, srv, ts)

	status, body := refreshRequest(t, srv, owner, refresh)
	if status != http.StatusOK {
		t.Fatalf("refresh: %d %v", status, body)
	}
	newRefresh, _ := body["refresh_token"].(string)

	restarted := newTestServer(t, cfg)
	status, body = refreshRequest(t, restarted, owner, refresh)
	if status != http.StatusOK || body["refresh_token"] != newRefresh {
		t.Fatalf("replay after restart: %d %v, want 200 with the same successor", status, body)
	}
	if status, body := refreshRequest(t, restarted, owner, newRefresh); status != http.StatusOK {
		t.Fatalf("new token lost across restart: %d %v", status, body)
	}
}

// Many concurrent refreshes with the same token: the first rotates, the rest
// are replays, and every caller gets the same successor.
func TestConcurrentRefreshWithSameTokenAllGetSameSuccessor(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)

	const n = 20
	var wg sync.WaitGroup
	var mu sync.Mutex
	successors := map[string]int{}
	failures := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// refreshRequest never calls t.Fatal, so it is safe off the test goroutine.
			status, body := refreshRequest(t, srv, owner, refresh)
			mu.Lock()
			defer mu.Unlock()
			if status != http.StatusOK {
				failures++
				return
			}
			next, _ := body["refresh_token"].(string)
			successors[next]++
		}()
	}
	wg.Wait()
	if failures != 0 || len(successors) != 1 {
		t.Fatalf("failures=%d distinct successors=%d, want 0 and 1", failures, len(successors))
	}
	if got := refreshTokenCount(srv); got != 2 {
		t.Fatalf("refresh token count = %d, want 2 (superseded + successor)", got)
	}
}
