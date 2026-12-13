package auth

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// readTokenFile returns the decrypted plaintext of srv's token file.
func readTokenFile(t *testing.T, srv *Server) []byte {
	t.Helper()
	data, err := os.ReadFile(srv.refreshTokensFile)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := decryptBlob(srv.encKey, refreshTokensAAD, data[saltSize:])
	if err != nil {
		t.Fatal(err)
	}
	return plaintext
}

// writeTokenFile replaces srv's token file with v, encrypted the same way.
func writeTokenFile(t *testing.T, srv *Server, v any) {
	t.Helper()
	plaintext, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := encryptBlob(srv.encKey, refreshTokensAAD, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	data := append(append([]byte(nil), srv.encSalt...), ciphertext...)
	if err := writeFileAtomic(srv.refreshTokensFile, data); err != nil {
		t.Fatal(err)
	}
}

// connectedServer returns a server with one authorized client and the config to
// restart it from.
func connectedServer(t *testing.T) (cfg Config, srv *Server, clientID, refresh string) {
	t.Helper()
	cfg = testConfig(t.TempDir(), "pw")
	srv = newTestServer(t, cfg)
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	clientID, refresh = connectedClient(t, srv, ts)
	return cfg, srv, clientID, refresh
}

func TestAccessTokenSurvivesRestart(t *testing.T) {
	cfg, srv, clientID, refresh := connectedServer(t)
	access, next := rotate(t, srv, clientID, refresh)

	restarted := newTestServer(t, cfg)
	if !accessTokenWorks(restarted, access) {
		t.Fatal("access token rejected after restart")
	}

	plaintext := string(readTokenFile(t, restarted))
	for _, raw := range []string{access, refresh, next} {
		if strings.Contains(plaintext, raw) {
			t.Fatal("token file holds a raw token")
		}
	}
}

// savedAccess returns the record the token file holds for a raw access token.
func savedAccess(t *testing.T, srv *Server, access string) (persistedAccess, bool) {
	t.Helper()
	var entries map[string]persistedEntry
	if err := json.Unmarshal(readTokenFile(t, srv), &entries); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		for _, at := range e.AccessTokens {
			if at.Hash == hashToken(access) {
				return at, true
			}
		}
	}
	return persistedAccess{}, false
}

// A loaded access token must be written back unchanged by the next save, so it
// also survives a second restart.
func TestLoadedAccessTokenSurvivesSecondRestart(t *testing.T) {
	cfg, srv, clientID, refresh := connectedServer(t)
	access, next := rotate(t, srv, clientID, refresh)

	// The test flow grants no scope; set one so that losing it shows up.
	var entries map[string]persistedEntry
	if err := json.Unmarshal(readTokenFile(t, srv), &entries); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		for i := range e.AccessTokens {
			e.AccessTokens[i].Scope = "mcp"
		}
	}
	writeTokenFile(t, srv, entries)
	before, ok := savedAccess(t, srv, access)
	if !ok {
		t.Fatal("access token not saved")
	}

	restarted := newTestServer(t, cfg)
	rotate(t, restarted, clientID, next) // saves the loaded token again

	after, ok := savedAccess(t, restarted, access)
	if !ok {
		t.Fatal("loaded access token dropped by the next save")
	}
	if !after.IssuedAt.Equal(before.IssuedAt) || !after.ExpiresAt.Equal(before.ExpiresAt) ||
		after.Scope != before.Scope || after.Family != before.Family {
		t.Fatalf("access token changed by the next save: %+v, want %+v", after, before)
	}
	if !accessTokenWorks(newTestServer(t, cfg), access) {
		t.Fatal("access token rejected after second restart")
	}
}

func TestExpiredAccessTokenDroppedOnLoad(t *testing.T) {
	cfg, srv, clientID, refresh := connectedServer(t)
	access, _ := rotate(t, srv, clientID, refresh)

	// Write an already expired access token to disk, bypassing the filter the
	// save applies.
	var entries map[string]persistedEntry
	if err := json.Unmarshal(readTokenFile(t, srv), &entries); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		for i := range e.AccessTokens {
			if e.AccessTokens[i].Hash == hashToken(access) {
				e.AccessTokens[i].ExpiresAt = time.Now().Add(-time.Second)
			}
		}
	}
	writeTokenFile(t, srv, entries)

	restarted := newTestServer(t, cfg)
	if _, ok := restarted.tokens[hashToken(access)]; ok {
		t.Fatal("expired access token was loaded")
	}
	if len(restarted.tokens) != 1 { // the one from the authorization code grant
		t.Fatalf("loaded %d access tokens, want 1", len(restarted.tokens))
	}
}

func TestExpiredAccessTokenNotSaved(t *testing.T) {
	_, srv, _, _ := connectedServer(t)
	for _, at := range srv.tokens {
		at.ExpiresAt = time.Now().Add(-time.Second)
	}
	if err := srv.persistRefreshTokens(); err != nil {
		t.Fatal(err)
	}
	if got := string(readTokenFile(t, srv)); strings.Contains(got, "AccessTokens") {
		t.Fatalf("expired access token written to disk: %s", got)
	}
}

func TestReuseRevokesPersistedAccessTokens(t *testing.T) {
	cfg, srv, clientID, refresh := connectedServer(t)
	access, next := rotate(t, srv, clientID, refresh)

	// Reuse after a restart must reach the access token loaded from disk.
	restarted := newTestServer(t, cfg)
	status, body := refreshRequest(t, restarted, clientID, refresh)
	wantInvalidGrant(t, status, body, "reused token")
	if accessTokenWorks(restarted, access) {
		t.Fatal("access token works after reuse was detected")
	}

	again := newTestServer(t, cfg)
	if accessTokenWorks(again, access) || len(again.tokens) != 0 {
		t.Fatalf("revoked access tokens came back after a restart: %d", len(again.tokens))
	}
	status, body = refreshRequest(t, again, clientID, next)
	wantInvalidGrant(t, status, body, "revoked token")
}

func TestReuseDoesNotCountExpiredAccessTokens(t *testing.T) {
	_, srv, clientID, refresh := connectedServer(t)
	access, _ := rotate(t, srv, clientID, refresh)
	srv.mu.Lock()
	srv.tokens[hashToken(access)].ExpiresAt = time.Now().Add(-time.Second)
	srv.mu.Unlock()

	buf := captureLog(t)
	status, body := refreshRequest(t, srv, clientID, refresh)
	wantInvalidGrant(t, status, body, "reused token")
	// The unexpired one from the authorization code grant.
	wantField(t, onlyLine(t, buf, "refresh: client_id"), "revoked_access", "1")
	if len(srv.tokens) != 0 {
		t.Fatalf("%d access tokens left, the expired one must go too", len(srv.tokens))
	}
}

func TestRevokeClientRemovesPersistedAccessTokens(t *testing.T) {
	cfg, srv, clientID, _ := connectedServer(t)
	if err := srv.RevokeClient(clientID); err != nil {
		t.Fatal(err)
	}
	if got := len(newTestServer(t, cfg).tokens); got != 0 {
		t.Fatalf("loaded %d access tokens after disconnect", got)
	}
}

func TestPruneStaleRewritesTokenFile(t *testing.T) {
	cfg, srv, clientID, _ := connectedServer(t)
	past := time.Now().Add(-2 * pruneGrace)
	srv.mu.Lock()
	srv.clients[clientID].CreatedAt = past
	srv.clients[clientID].LastAuthorizeAt = past
	for _, at := range srv.tokens {
		at.ExpiresAt = past
	}
	for _, rt := range srv.refreshTokens {
		rt.ExpiresAt = past
	}
	srv.mu.Unlock()

	if n, err := srv.PruneStale(); err != nil || n != 1 {
		t.Fatalf("PruneStale = %d, %v, want 1 client", n, err)
	}
	if got := string(readTokenFile(t, srv)); got != "{}" {
		t.Fatalf("token file after prune: %s", got)
	}
	if got := len(newTestServer(t, cfg).tokens); got != 0 {
		t.Fatalf("loaded %d access tokens after prune", got)
	}
}

// Loaded access tokens are used by many requests at once; run with -race.
func TestLoadedAccessTokenConcurrentUse(t *testing.T) {
	cfg, srv, clientID, refresh := connectedServer(t)
	access, _ := rotate(t, srv, clientID, refresh)
	restarted := newTestServer(t, cfg)

	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !accessTokenWorks(restarted, access) {
				t.Error("access token rejected after restart")
			}
		}()
	}
	wg.Wait()
}

// A file written by v0.22.0 holds plain refresh tokens, built here without the
// current writer. Its used entries must still count as used.
func TestTokenFileWithoutAccessTokensLoads(t *testing.T) {
	cfg, srv, clientID, refresh := connectedServer(t)
	_, next := rotate(t, srv, clientID, refresh)

	var old map[string]*refreshToken
	if err := json.Unmarshal(readTokenFile(t, srv), &old); err != nil {
		t.Fatal(err)
	}
	writeTokenFile(t, srv, old)
	if got := string(readTokenFile(t, srv)); strings.Contains(got, "AccessTokens") {
		t.Fatalf("unexpected access tokens in file: %s", got)
	}

	restarted := newTestServer(t, cfg)
	if len(restarted.tokens) != 0 {
		t.Fatalf("loaded %d access tokens, want 0", len(restarted.tokens))
	}
	rotate(t, restarted, clientID, next)
	status, body := refreshRequest(t, restarted, clientID, refresh)
	wantInvalidGrant(t, status, body, "used token from an old file")
}

// A disconnect whose token file write failed, while the client file write
// succeeded, must not bring the access tokens back.
func TestAccessTokensOfUnregisteredClientNotLoaded(t *testing.T) {
	cfg, srv, clientID, refresh := connectedServer(t)
	access, _ := rotate(t, srv, clientID, refresh)
	before, err := os.ReadFile(cfg.RefreshTokensFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.RevokeClient(clientID); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.RefreshTokensFile, before, 0o600); err != nil {
		t.Fatal(err)
	}

	restarted := newTestServer(t, cfg)
	if accessTokenWorks(restarted, access) || len(restarted.tokens) != 0 {
		t.Fatalf("access tokens of a disconnected client were loaded: %d", len(restarted.tokens))
	}
}

func TestStartupLogCountsAccessTokens(t *testing.T) {
	cfg, srv, clientID, refresh := connectedServer(t)
	rotate(t, srv, clientID, refresh)

	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)
	newTestServer(t, cfg)

	want := "loaded 2 refresh token(s) from " + cfg.RefreshTokensFile + ", 2 access token(s)"
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("startup log lacks %q:\n%s", want, buf.String())
	}
}

// v0.22.0 decodes the file as plain refresh tokens. It must still read ours.
func TestTokenFileReadableAsPlainRefreshTokens(t *testing.T) {
	_, srv, clientID, refresh := connectedServer(t)
	var old map[string]*refreshToken
	if err := json.Unmarshal(readTokenFile(t, srv), &old); err != nil {
		t.Fatal(err)
	}
	rt := old[hashToken(refresh)]
	if len(old) != 1 || rt == nil || rt.ClientID != clientID || rt.ExpiresAt.IsZero() {
		t.Fatalf("older builds would not read the file: %+v", old)
	}
}
