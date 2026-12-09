package auth

import (
	"bytes"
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
	// because rejecting a retired token also purges it (a later request would
	// log unknown_token).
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
			supersedeAt(srv, refresh, time.Now().Add(-replayGrace-time.Second))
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
	if !strings.Contains(out, "token="+hashToken(refresh)[:8]) || !strings.Contains(out, "duration=") {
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
	if !strings.Contains(buf.String(), "WARNING") || !strings.Contains(buf.String(), "could not decrypt") {
		t.Fatalf("no decrypt warning: %q", buf.String())
	}
}
