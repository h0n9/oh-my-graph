package auth

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// captureLog redirects the standard logger for the test. Tests here are not
// parallel, so swapping the global logger is safe.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
}

func TestRefreshOutcomesAreLogged(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	intruder, _ := registerClient(t, ts.URL)
	buf := captureLog(t)

	// Order matters: "retry" needs "first use" to have happened, and "window
	// over" ages the token the earlier cases already redeemed. It goes last
	// because it moves the token past its window; later cases would see
	// replay_window_over instead of their own outcome.
	key := srv.successorKey
	cases := []struct {
		name    string
		client  string
		token   string
		prepare func()
		outcome string
	}{
		{"first use", owner, refresh, nil, "outcome=ok"},
		{"retry", owner, refresh, nil, "outcome=replayed"},
		{"unknown", owner, "no-such-token", nil, "outcome=unknown_token"},
		{"wrong client", intruder, refresh, nil, "outcome=client_mismatch"},
		{"unknown client", "nobody", refresh, nil, "outcome=client_auth_failed"},
		{"successor gone", owner, refresh, func() {
			supersedeAt(srv, refresh, time.Now())
			srv.mu.Lock()
			for h, rt := range srv.refreshTokens {
				if !rt.superseded() {
					delete(srv.refreshTokens, h)
				}
			}
			srv.mu.Unlock()
		}, "outcome=replay_no_successor"},
		{"no successor key", owner, refresh, func() {
			srv.mu.Lock()
			srv.successorKey = nil
			srv.mu.Unlock()
		}, "outcome=replay_unavailable"},
		{"window over", owner, refresh, func() {
			srv.mu.Lock()
			srv.successorKey = key
			srv.mu.Unlock()
			supersedeAt(srv, refresh, time.Now().Add(-DefaultReplayGrace-time.Second))
		}, "outcome=replay_window_over"},
	}
	for _, c := range cases {
		if c.prepare != nil {
			c.prepare()
		}
		buf.Reset()
		refreshRequest(t, srv, c.client, c.token)
		if out := buf.String(); !strings.Contains(out, c.outcome) {
			t.Errorf("%s: log %q does not contain %q", c.name, out, c.outcome)
		}
	}
}

func TestRefreshExpiredIsLogged(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	srv.mu.Lock()
	srv.refreshTokens[hashToken(refresh)].ExpiresAt = time.Now().Add(-time.Minute)
	srv.mu.Unlock()
	buf := captureLog(t)
	refreshRequest(t, srv, owner, refresh)
	if !strings.Contains(buf.String(), "outcome=expired") {
		t.Fatalf("log %q lacks outcome=expired", buf.String())
	}
}

// Logs carry a short digest prefix and a duration, never a raw token.
func TestRefreshLogHasNoRawTokenAndShowsDuration(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	buf := captureLog(t)
	_, body := refreshRequest(t, srv, owner, refresh)
	next := tokenField(t, body, "refresh_token")
	refreshRequest(t, srv, owner, refresh)

	out := buf.String()
	for _, secret := range []string{refresh, next, tokenField(t, body, "access_token")} {
		if strings.Contains(out, secret) {
			t.Fatal("a raw token appeared in the log")
		}
	}
	if !strings.Contains(out, "token="+hashToken(refresh)[:8]+" ") || !strings.Contains(out, "duration=") {
		t.Fatalf("log lacks token digest prefix or duration: %q", out)
	}
}

// A malformed Authorization header must never be echoed: it can be a bare or
// mis-cased token.
func TestRequireBearerDoesNotLogMalformedHeader(t *testing.T) {
	srv := newBareServer(t)
	h := srv.RequireBearer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	buf := captureLog(t)

	for _, hdr := range []string{"bearer sekret-token-value", "sekret-token-value", "Token sekret-token-value"} {
		buf.Reset()
		req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
		req.Header.Set("Authorization", hdr)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%q: status %d, want 401", hdr, rec.Code)
		}
		if strings.Contains(buf.String(), "sekret") {
			t.Fatalf("%q: header value leaked into the log: %q", hdr, buf.String())
		}
		if !strings.Contains(buf.String(), `rejected GET "/mcp"`) {
			t.Fatalf("%q: rejection not logged: %q", hdr, buf.String())
		}
	}
}

func TestDescribeAuthz(t *testing.T) {
	for in, want := range map[string]string{
		"":              "absent",
		"Basic abc":     "Basic scheme",
		"bearer x":      `scheme bearer, only "Bearer" is accepted`,
		"Bearer":        "Bearer scheme without a token",
		"opaque-secret": "unrecognised scheme, 13 bytes",
	} {
		if got := describeAuthz(in); got != want {
			t.Errorf("describeAuthz(%q) = %q, want %q", in, got, want)
		}
	}
}

// Registered clients but no tokens is the signature of a wiped or unreadable
// token file and must be called out at startup.
func TestStartupWarnsWhenClientsHaveNoTokens(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	first := newTestServer(t, cfg)
	addClient(first, "c1", "Claude", time.Now())
	if err := first.persistClients(); err != nil {
		t.Fatal(err)
	}

	buf := captureLog(t)
	newTestServer(t, cfg)
	out := buf.String()
	if !strings.Contains(out, "no token file") || !strings.Contains(out, "WARNING: 1 client registration(s) but no refresh tokens") {
		t.Fatalf("startup log lacks the warning: %q", out)
	}
}

func TestStartupWarnsWhenTokenFileCannotBeDecrypted(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	srv, ts := newTestHTTPServerWithConfig(t, cfg)
	connectedClient(t, srv, ts)

	cfg.OwnerPassphrase = "a different passphrase"
	buf := captureLog(t)
	newTestServer(t, cfg)
	out := buf.String()
	if !strings.Contains(out, "loadRefreshTokens: WARNING") || !strings.Contains(out, "could not decrypt") {
		t.Fatalf("no decrypt warning: %q", out)
	}
	if n := strings.Count(out, "WARNING"); n != 1 {
		t.Fatalf("%d warnings for one decrypt failure, want 1: %q", n, out)
	}
}

// A healthy restart, with clients that hold tokens, must not warn.
func TestStartupIsQuietWhenTokensLoad(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	srv, ts := newTestHTTPServerWithConfig(t, cfg)
	connectedClient(t, srv, ts)

	buf := captureLog(t)
	newTestServer(t, cfg)
	if strings.Contains(buf.String(), "WARNING") {
		t.Fatalf("unexpected warning on a healthy restart: %q", buf.String())
	}
	if !strings.Contains(buf.String(), "refresh retry window: "+DefaultReplayGrace.String()) {
		t.Fatalf("startup log does not state the retry window: %q", buf.String())
	}
}

func TestRefreshLogMarksAMissingToken(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, _ := connectedClient(t, srv, ts)
	buf := captureLog(t)
	refreshRequest(t, srv, owner, "")
	if !strings.Contains(buf.String(), "token=none") {
		t.Fatalf("log %q lacks token=none", buf.String())
	}
}

// Cases the main table does not cover: chain advanced, the Basic-auth client
// id, and internal_error.
func TestRefreshOutcomesChainAdvancedBasicAuthAndInternalError(t *testing.T) {
	t.Run("chain advanced", func(t *testing.T) {
		srv, ts := newTestHTTPServer(t, "pw")
		owner, a := connectedClient(t, srv, ts)
		_, r1 := refreshRequest(t, srv, owner, a)
		refreshRequest(t, srv, owner, tokenField(t, r1, "refresh_token"))
		buf := captureLog(t)
		refreshRequest(t, srv, owner, a)
		if !strings.Contains(buf.String(), "outcome=replay_chain_advanced") {
			t.Fatalf("log %q lacks replay_chain_advanced", buf.String())
		}
	})
	t.Run("basic auth failure names the claimed client", func(t *testing.T) {
		srv, ts := newTestHTTPServer(t, "pw")
		_, refresh := connectedClient(t, srv, ts)
		buf := captureLog(t)
		refreshBasic(t, srv, "nobody", "x", refresh)
		if out := buf.String(); !strings.Contains(out, `client_id="nobody"`) || !strings.Contains(out, "outcome=client_auth_failed") {
			t.Fatalf("log %q lacks the Basic client id or outcome", out)
		}
	})
	t.Run("internal error", func(t *testing.T) {
		srv, ts := newTestHTTPServer(t, "pw")
		owner, refresh := connectedClient(t, srv, ts)
		buf := captureLog(t)
		orig := readRandom
		readRandom = func([]byte) (int, error) { return 0, errors.New("no entropy") }
		t.Cleanup(func() { readRandom = orig })
		status, _ := refreshRequest(t, srv, owner, refresh)
		if status != http.StatusInternalServerError || !strings.Contains(buf.String(), "outcome=internal_error") {
			t.Fatalf("status %d, log %q", status, buf.String())
		}
	})
}

// Clients exist and the token file decrypts, but every token in it has
// expired: the generic "no refresh tokens" warning must fire, once.
func TestStartupWarnsWhenEveryTokenExpired(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	first := newTestServer(t, cfg)
	now := time.Now()
	addClient(first, "c1", "Claude", now)
	addRefresh(first, "old", "c1", now, now, now.Add(-time.Minute))
	if err := first.persistClients(); err != nil {
		t.Fatal(err)
	}
	if err := first.persistRefreshTokens(); err != nil {
		t.Fatal(err)
	}

	buf := captureLog(t)
	newTestServer(t, cfg)
	out := buf.String()
	if n := strings.Count(out, "WARNING"); n != 1 || !strings.Contains(out, "no refresh tokens loaded") {
		t.Fatalf("want exactly one no-refresh-tokens warning, got %d: %q", n, out)
	}
}
