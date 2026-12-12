package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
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
	plaintext, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := encryptBlob(srv.encKey, refreshTokensAAD, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(cfg.RefreshTokensFile, append(append([]byte(nil), srv.encSalt...), ciphertext...)); err != nil {
		t.Fatal(err)
	}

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

func TestRevokeClientRemovesPersistedAccessTokens(t *testing.T) {
	cfg, srv, clientID, _ := connectedServer(t)
	if err := srv.RevokeClient(clientID); err != nil {
		t.Fatal(err)
	}
	if got := len(newTestServer(t, cfg).tokens); got != 0 {
		t.Fatalf("loaded %d access tokens after disconnect", got)
	}
}

// A file written before access tokens were stored has plain refresh-token
// entries.
func TestTokenFileWithoutAccessTokensLoads(t *testing.T) {
	cfg, srv, clientID, refresh := connectedServer(t)
	srv.mu.Lock()
	clear(srv.tokens)
	err := srv.persistRefreshTokensLocked()
	srv.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if got := string(readTokenFile(t, srv)); strings.Contains(got, "AccessTokens") {
		t.Fatalf("unexpected access tokens in file: %s", got)
	}

	restarted := newTestServer(t, cfg)
	if len(restarted.tokens) != 0 {
		t.Fatalf("loaded %d access tokens, want 0", len(restarted.tokens))
	}
	rotate(t, restarted, clientID, refresh)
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
