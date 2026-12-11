package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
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

// --- chain fields ---

var kvPattern = regexp.MustCompile(`(\w+)=("(?:[^"\\]|\\.)*"|\S+)`)

// parseLog splits captured log output into lines that contain kind, each as a
// field map. Quoted values are returned unquoted-by-one-level only (the quotes
// are stripped, escapes kept), which is enough for equality checks here.
func parseLog(out, kind string) []map[string]string {
	var lines []map[string]string
	for _, l := range strings.Split(out, "\n") {
		if !strings.Contains(l, kind) {
			continue
		}
		f := map[string]string{}
		for _, m := range kvPattern.FindAllStringSubmatch(l, -1) {
			f[m[1]] = strings.Trim(m[2], `"`)
		}
		lines = append(lines, f)
	}
	return lines
}

// onlyLine parses the single log line containing kind.
func onlyLine(t *testing.T, buf *bytes.Buffer, kind string) map[string]string {
	t.Helper()
	lines := parseLog(buf.String(), kind)
	if len(lines) != 1 {
		t.Fatalf("want exactly one %q line, got %d in %q", kind, len(lines), buf.String())
	}
	return lines[0]
}

// refreshRequestFrom is refreshRequest with a caller's User-Agent and
// X-Forwarded-For header.
func refreshRequestFrom(t *testing.T, srv *Server, clientID, refresh, ua, xff string) (int, map[string]any) {
	t.Helper()
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refresh},
	}
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", ua)
	req.Header.Set("X-Forwarded-For", xff)
	rec := httptest.NewRecorder()
	srv.handleToken(rec, req)
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

// familyOf is the chain id the server should log for a stored refresh token.
func familyOf(srv *Server, raw string) string {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	rt := srv.refreshTokens[hashToken(raw)]
	return familyID(rt.ClientID, connectedAtOf(rt, srv.clients[rt.ClientID]))
}

func wantField(t *testing.T, line map[string]string, key, want string) {
	t.Helper()
	if got := line[key]; got != want {
		t.Errorf("%s = %q, want %q (line %v)", key, got, want, line)
	}
}

func TestRefreshLogFieldsPerOutcome(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	intruder, _ := registerClient(t, ts.URL)
	fam := familyOf(srv, refresh)
	buf := captureLog(t)

	// First use: new successor, new access token, the caller's details.
	_, first := refreshRequestFrom(t, srv, owner, refresh, "claude-code/1.0", "203.0.113.7")
	next, access := tokenField(t, first, "refresh_token"), tokenField(t, first, "access_token")
	l := onlyLine(t, buf, "refresh: client_id")
	wantField(t, l, "outcome", "ok")
	wantField(t, l, "family", fam)
	wantField(t, l, "successor", digest(next))
	wantField(t, l, "successor_state", "new")
	wantField(t, l, "at", digest(access))
	wantField(t, l, "since_rotated_ms", "-")
	wantField(t, l, "status", "200")
	wantField(t, l, "xff", "203.0.113.7")
	wantField(t, l, "ua", "claude-code/1.0")
	if l["token_age_ms"] == "-" || l["token_age_ms"] == "" {
		t.Errorf("token_age_ms missing: %v", l)
	}

	// The successor's own refresh continues the same chain: its token is the
	// previous line's successor and the family is unchanged.
	buf.Reset()
	_, second := refreshRequestFrom(t, srv, owner, next, "claude-code/1.0", "203.0.113.7")
	l = onlyLine(t, buf, "refresh: client_id")
	wantField(t, l, "token", digest(next))
	wantField(t, l, "family", fam)
	wantField(t, l, "successor", digest(tokenField(t, second, "refresh_token")))

	// Retry of the first token: the same successor as before, now already used.
	buf.Reset()
	status, retry := refreshRequestFrom(t, srv, owner, refresh, "claude.ai/web", "198.51.100.9")
	l = onlyLine(t, buf, "refresh: client_id")
	if status != http.StatusBadRequest {
		t.Fatalf("retry after the chain advanced: status %d %v", status, retry)
	}
	wantField(t, l, "outcome", "replay_chain_advanced")
	wantField(t, l, "family", fam)
	wantField(t, l, "successor", digest(next))
	wantField(t, l, "successor_state", "redeemed")
	wantField(t, l, "status", "400")
	wantField(t, l, "xff", "198.51.100.9")
	wantField(t, l, "ua", "claude.ai/web")
	if l["since_rotated_ms"] == "-" || l["since_rotated_ms"] == "" {
		t.Errorf("a retry of a rotated token must say how long ago it rotated: %v", l)
	}

	// Wrong client: described by the token's own chain, with its real owner.
	buf.Reset()
	refreshRequest(t, srv, intruder, refresh)
	l = onlyLine(t, buf, "refresh: client_id")
	wantField(t, l, "outcome", "client_mismatch")
	wantField(t, l, "family", fam)
	wantField(t, l, "token_client", owner)

	// Unknown token and unknown client carry no chain.
	buf.Reset()
	refreshRequest(t, srv, owner, "no-such-token")
	l = onlyLine(t, buf, "refresh: client_id")
	wantField(t, l, "outcome", "unknown_token")
	wantField(t, l, "family", "-")
	wantField(t, l, "successor_state", "-")
	wantField(t, l, "status", "400")

	buf.Reset()
	refreshRequest(t, srv, "nobody", refresh)
	l = onlyLine(t, buf, "refresh: client_id")
	wantField(t, l, "outcome", "client_auth_failed")
	wantField(t, l, "status", "401")
}

func TestRefreshRetryLogsSameSuccessorAndFamily(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	buf := captureLog(t)

	_, first := refreshRequest(t, srv, owner, refresh)
	buf.Reset()
	status, again := refreshRequest(t, srv, owner, refresh)
	if status != http.StatusOK {
		t.Fatalf("retry: %d %v", status, again)
	}
	l := onlyLine(t, buf, "refresh: client_id")
	wantField(t, l, "outcome", "replayed")
	wantField(t, l, "family", familyOf(srv, refresh))
	wantField(t, l, "successor", digest(tokenField(t, first, "refresh_token")))
	wantField(t, l, "successor_state", "current")
	wantField(t, l, "at", digest(tokenField(t, again, "access_token")))
	wantField(t, l, "status", "200")
}

func TestRefreshSuccessorStateMissing(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	refreshRequest(t, srv, owner, refresh)
	srv.mu.Lock()
	for h, rt := range srv.refreshTokens {
		if !rt.superseded() {
			delete(srv.refreshTokens, h)
		}
	}
	srv.mu.Unlock()
	buf := captureLog(t)
	refreshRequest(t, srv, owner, refresh)
	l := onlyLine(t, buf, "refresh: client_id")
	wantField(t, l, "outcome", "replay_no_successor")
	wantField(t, l, "successor_state", "missing")
}

// A token from a file written before ConnectedAt existed must land in the same
// family as its successors, and the families must not depend on the zero time.
func TestRefreshFamilyForLegacyToken(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	srv.mu.Lock()
	srv.refreshTokens[hashToken(refresh)].ConnectedAt = time.Time{}
	want := familyID(owner, srv.clients[owner].CreatedAt)
	srv.mu.Unlock()
	buf := captureLog(t)

	_, body := refreshRequest(t, srv, owner, refresh)
	l := onlyLine(t, buf, "refresh: client_id")
	wantField(t, l, "family", want)

	buf.Reset()
	refreshRequest(t, srv, owner, tokenField(t, body, "refresh_token"))
	l = onlyLine(t, buf, "refresh: client_id")
	wantField(t, l, "family", want)
}

func TestRefreshLogOneLineWithHostileHeaders(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	buf := captureLog(t)
	ua := "ua\r\noh-my-graph/auth: refresh: forged " + strings.Repeat("A", 500)
	refreshRequestFrom(t, srv, owner, refresh, ua, "1.2.3.4\n5.6.7.8")
	out := buf.String()
	// The request line and the refresh line, nothing forged in between.
	if n := strings.Count(out, "\n"); n != 2 {
		t.Fatalf("want 2 log lines, got %d: %q", n, out)
	}
	if len(parseLog(out, "refresh: client_id")) != 1 {
		t.Fatalf("a header forged a refresh line: %q", out)
	}
	if strings.Contains(out, strings.Repeat("A", 250)) {
		t.Fatal("ua not clipped to 200 bytes")
	}
}

func TestRefreshSuccessorStateExpired(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	owner, refresh := connectedClient(t, srv, ts)
	refreshRequest(t, srv, owner, refresh)
	srv.mu.Lock()
	for _, rt := range srv.refreshTokens {
		if !rt.superseded() {
			rt.ExpiresAt = time.Now().Add(-time.Minute)
		}
	}
	srv.mu.Unlock()
	buf := captureLog(t)
	refreshRequest(t, srv, owner, refresh)
	l := onlyLine(t, buf, "refresh: client_id")
	wantField(t, l, "outcome", "replay_no_successor")
	wantField(t, l, "successor_state", "expired")
}

func TestRefreshLogClipsClientID(t *testing.T) {
	srv, _ := newTestHTTPServer(t, "pw")
	buf := captureLog(t)
	refreshRequest(t, srv, strings.Repeat("c", 500), "x")
	if strings.Contains(buf.String(), strings.Repeat("c", 250)) {
		t.Fatal("client_id not clipped")
	}
}

func TestAuthorizationCodeSuccessStartsTheChain(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	id, redirectURI := registerClient(t, ts.URL)
	buf := captureLog(t)

	_, refresh := authorizeAndExchange(t, noRedirectClient(), ts.URL, id, redirectURI, "pw")
	l := onlyLine(t, buf, "token authorization_code: success")
	wantField(t, l, "family", familyOf(srv, refresh))
	wantField(t, l, "refresh", digest(refresh))
	if l["at"] == "" || l["at"] == "-" || l["remote"] == "" {
		t.Errorf("missing at or remote: %v", l)
	}

	// The first refresh line continues from that refresh digest.
	buf.Reset()
	refreshRequest(t, srv, id, refresh)
	r := onlyLine(t, buf, "refresh: client_id")
	wantField(t, r, "token", l["refresh"])
	wantField(t, r, "family", l["family"])

	// Authorizing the same client again starts a different chain.
	buf.Reset()
	_, refresh2 := authorizeAndExchange(t, noRedirectClient(), ts.URL, id, redirectURI, "pw")
	l2 := onlyLine(t, buf, "token authorization_code: success")
	if l2["family"] == l["family"] || l2["family"] != familyOf(srv, refresh2) {
		t.Errorf("re-authorizing must start a new family: %q vs %q", l2["family"], l["family"])
	}
}

// codeGrant seeds an authorization code for a registered client and redeems it
// through the /token handler, as a client would.
func codeGrant(t *testing.T, srv *Server, clientID, redirectURI string) int {
	t.Helper()
	verifier := oauth2.GenerateVerifier()
	srv.mu.Lock()
	srv.codes["code-"+clientID] = &authCode{
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		CodeChallenge:       oauth2.S256ChallengeFromVerifier(verifier),
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(time.Minute),
	}
	srv.mu.Unlock()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {"code-" + clientID},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.handleToken(rec, req)
	return rec.Code
}

// The success line must follow the issue, not precede it: when no pair is
// issued the log must not claim success.
func TestNoSuccessLineWhenNothingWasIssued(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	id, redirectURI := registerClient(t, ts.URL)
	buf := captureLog(t)

	orig := readRandom
	t.Cleanup(func() { readRandom = orig })
	readRandom = func([]byte) (int, error) { return 0, errors.New("entropy unavailable") }
	if status := codeGrant(t, srv, id, redirectURI); status != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", status)
	}
	if strings.Contains(buf.String(), "success") {
		t.Fatalf("success logged although no pair was issued: %q", buf.String())
	}

	readRandom = orig
	buf.Reset()
	if status := codeGrant(t, srv, id, redirectURI); status != http.StatusOK {
		t.Fatalf("status %d, want 200", status)
	}
	onlyLine(t, buf, "token authorization_code: success")
}

// bearerGet sends one /mcp request through RequireBearer.
func bearerGet(srv *Server, access, ua string) int {
	h := srv.RequireBearer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("User-Agent", ua)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestBearerFirstUseIsLoggedOncePerToken(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	id, redirectURI := registerClient(t, ts.URL)
	access, refresh := authorizeAndExchange(t, noRedirectClient(), ts.URL, id, redirectURI, "pw")
	buf := captureLog(t)

	if bearerGet(srv, access, "claude-code/1.0") != http.StatusOK {
		t.Fatal("valid token rejected")
	}
	l := onlyLine(t, buf, "bearer: first_use")
	wantField(t, l, "client_id", id)
	wantField(t, l, "at", digest(access))
	wantField(t, l, "family", familyOf(srv, refresh))
	wantField(t, l, "refresh", digest(refresh))
	wantField(t, l, "ua", "claude-code/1.0")
	if l["at_age_ms"] == "-" || l["at_age_ms"] == "" {
		t.Errorf("at_age_ms missing: %v", l)
	}
	if strings.Contains(buf.String(), "used_after_rotation") {
		t.Fatalf("no rotation happened yet: %q", buf.String())
	}

	buf.Reset()
	bearerGet(srv, access, "claude-code/1.0")
	if strings.Contains(buf.String(), "bearer:") {
		t.Fatalf("a repeat use must not log again: %q", buf.String())
	}
}

func TestBearerUsedAfterRotationIsLoggedOnce(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	id, redirectURI := registerClient(t, ts.URL)
	oldAccess, refresh := authorizeAndExchange(t, noRedirectClient(), ts.URL, id, redirectURI, "pw")
	_, body := refreshRequest(t, srv, id, refresh)
	newAccess := tokenField(t, body, "access_token")
	buf := captureLog(t)

	// The access token that came with the replaced refresh token.
	bearerGet(srv, oldAccess, "stale-holder")
	l := onlyLine(t, buf, "bearer: used_after_rotation")
	wantField(t, l, "family", familyOf(srv, refresh))
	wantField(t, l, "refresh", digest(refresh))
	wantField(t, l, "ua", "stale-holder")
	if l["since_rotated_ms"] == "-" || l["since_rotated_ms"] == "" {
		t.Errorf("since_rotated_ms missing: %v", l)
	}
	onlyLine(t, buf, "bearer: first_use")

	buf.Reset()
	bearerGet(srv, oldAccess, "stale-holder")
	if strings.Contains(buf.String(), "bearer:") {
		t.Fatalf("logged twice: %q", buf.String())
	}

	// The access token issued with the current refresh token is not stale.
	buf.Reset()
	bearerGet(srv, newAccess, "current-holder")
	onlyLine(t, buf, "bearer: first_use")
	if strings.Contains(buf.String(), "used_after_rotation") {
		t.Fatalf("current token flagged: %q", buf.String())
	}
}

// Once the replaced refresh token is forgotten, its access token still counts
// as used after rotation, just without a rotation time.
func TestBearerUsedAfterRotationWhenRefreshTokenForgotten(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	id, redirectURI := registerClient(t, ts.URL)
	oldAccess, refresh := authorizeAndExchange(t, noRedirectClient(), ts.URL, id, redirectURI, "pw")
	refreshRequest(t, srv, id, refresh)
	srv.mu.Lock()
	delete(srv.refreshTokens, hashToken(refresh))
	srv.mu.Unlock()
	buf := captureLog(t)
	bearerGet(srv, oldAccess, "ua")
	l := onlyLine(t, buf, "bearer: used_after_rotation")
	wantField(t, l, "since_rotated_ms", "-")
}

func TestBearerRejectionLogsChainOfKnownToken(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	id, redirectURI := registerClient(t, ts.URL)
	access, refresh := authorizeAndExchange(t, noRedirectClient(), ts.URL, id, redirectURI, "pw")
	srv.mu.Lock()
	srv.tokens[access].ExpiresAt = time.Now().Add(-2 * time.Second)
	srv.mu.Unlock()
	buf := captureLog(t)

	if bearerGet(srv, access, "late") != http.StatusUnauthorized {
		t.Fatal("expired token accepted")
	}
	l := onlyLine(t, buf, "bearer: rejected")
	wantField(t, l, "known", "true")
	wantField(t, l, "expired", "true")
	wantField(t, l, "at", digest(access))
	wantField(t, l, "family", familyOf(srv, refresh))
	wantField(t, l, "ua", "late")
	if l["expired_ago_ms"] == "-" || l["expired_ago_ms"] == "" {
		t.Errorf("expired_ago_ms missing: %v", l)
	}

	// An unknown token has no chain to report, but the caller is still named.
	buf.Reset()
	bearerGet(srv, "never-issued", "who")
	l = onlyLine(t, buf, "bearer: rejected")
	wantField(t, l, "known", "false")
	wantField(t, l, "ua", "who")
	if _, has := l["family"]; has {
		t.Errorf("unknown token must not log a family: %v", l)
	}
	if strings.Contains(buf.String(), "never-issued") {
		t.Fatal("rejected token value was logged")
	}
}

// Across every event that touches tokens, no raw token value is ever logged.
func TestNoRawTokenInAnyLogLine(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	buf := captureLog(t)
	id, redirectURI := registerClient(t, ts.URL)
	access, refresh := authorizeAndExchange(t, noRedirectClient(), ts.URL, id, redirectURI, "pw")
	secrets := []string{access, refresh}

	bearerGet(srv, access, "ua")
	_, body := refreshRequest(t, srv, id, refresh)
	secrets = append(secrets, tokenField(t, body, "access_token"), tokenField(t, body, "refresh_token"))
	_, again := refreshRequest(t, srv, id, refresh) // retry
	secrets = append(secrets, tokenField(t, again, "access_token"))
	bearerGet(srv, access, "ua") // after rotation
	bearerGet(srv, tokenField(t, body, "access_token"), "ua")
	srv.mu.Lock()
	srv.tokens[access].ExpiresAt = time.Now().Add(-time.Second)
	srv.mu.Unlock()
	bearerGet(srv, access, "ua") // rejected
	bearerGet(srv, "not-a-token-1234567890", "ua")
	refreshRequest(t, srv, id, "not-a-token-0987654321")

	out := buf.String()
	secrets = append(secrets, "not-a-token-1234567890", "not-a-token-0987654321")
	for _, secret := range secrets {
		if strings.Contains(out, secret) {
			t.Fatalf("raw token %q... appeared in the log", secret[:6])
		}
	}
	if !strings.Contains(out, "bearer: first_use") || !strings.Contains(out, "used_after_rotation") {
		t.Fatalf("flow did not exercise the bearer lines: %q", out)
	}
}

func TestBearerRejectionClipsPath(t *testing.T) {
	srv := newBareServer(t)
	h := srv.RequireBearer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	buf := captureLog(t)
	req := httptest.NewRequest(http.MethodGet, "/"+strings.Repeat("p", 500), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Contains(buf.String(), strings.Repeat("p", 250)) {
		t.Fatal("request path not clipped")
	}
}

func TestRegisterLogsCallerAndSoftwareWithoutChangingResponse(t *testing.T) {
	srv := newBareServer(t)
	register := func(extra map[string]any) (int, map[string]any) {
		body := map[string]any{
			"client_name":                "test-client",
			"redirect_uris":              []string{"http://client.example/callback"},
			"token_endpoint_auth_method": "none",
		}
		for k, v := range extra {
			body[k] = v
		}
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/register", bytes.NewReader(raw))
		req.Header.Set("User-Agent", "Claude-Code/2.0\nforged")
		req.Header.Set("X-Forwarded-For", "203.0.113.50")
		rec := httptest.NewRecorder()
		srv.handleRegister(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	buf := captureLog(t)
	_, plain := register(nil)
	buf.Reset()
	status, withSoftware := register(map[string]any{"software_id": "claude-code", "software_version": "2.0.1"})
	if status != http.StatusCreated {
		t.Fatalf("status %d", status)
	}
	if strings.Count(buf.String(), "\n") != 2 { // the request line and the issued line
		t.Fatalf("a header split the log: %q", buf.String())
	}
	l := onlyLine(t, buf, "register: issued")
	wantField(t, l, "client_id", withSoftware["client_id"].(string))
	wantField(t, l, "software_id", "claude-code")
	wantField(t, l, "software_version", "2.0.1")
	wantField(t, l, "xff", "203.0.113.50")
	wantField(t, l, "ua", `Claude-Code/2.0\nforged`)

	// software_id/version change the log only, not the response.
	if len(plain) != len(withSoftware) {
		t.Fatalf("response keys differ: %v vs %v", plain, withSoftware)
	}
	for k := range plain {
		if _, ok := withSoftware[k]; !ok {
			t.Errorf("response lost key %q", k)
		}
	}
}

// The log-only fields must not leak into what is persisted: the decrypted
// token file and the clients file keep exactly the fields they had before.
func TestPersistedFilesKeepTheirFields(t *testing.T) {
	cfg := testConfig(t.TempDir(), "pw")
	srv, ts := newTestHTTPServerWithConfig(t, cfg)
	// Register with software_id/version so a regression that persisted them
	// would show up in the clients file.
	regBody := `{"client_name":"c","redirect_uris":["http://client.example/callback"],"token_endpoint_auth_method":"none","software_id":"software-marker","software_version":"9.9.9"}`
	resp, err := http.Post(ts.URL+"/register", "application/json", strings.NewReader(regBody))
	if err != nil {
		t.Fatal(err)
	}
	var reg struct {
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	owner := reg.ClientID
	_, refresh := authorizeAndExchange(t, noRedirectClient(), ts.URL, owner, "http://client.example/callback", "pw")
	refreshRequest(t, srv, owner, refresh) // leaves a superseded and a current token

	raw, err := os.ReadFile(cfg.RefreshTokensFile)
	if err != nil {
		t.Fatal(err)
	}
	saltLen := len(srv.encSalt)
	plain, err := decryptBlob(srv.encKey, refreshTokensAAD, raw[saltLen:])
	if err != nil {
		t.Fatal(err)
	}
	var tokens map[string]map[string]any
	if err := json.Unmarshal(plain, &tokens); err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 2 {
		t.Fatalf("want a superseded and a current token, got %d", len(tokens))
	}
	// The exact set: nothing added by the logging, nothing lost.
	want := []string{"ClientID", "ConnectedAt", "ExpiresAt", "IssuedAt", "LastUsedAt", "Nonce", "Scope", "SupersededAt"}
	for h, rt := range tokens {
		var got []string
		for k := range rt {
			got = append(got, k)
		}
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("token %s: persisted fields %v, want %v", h[:8], got, want)
		}
	}

	clients, err := os.ReadFile(cfg.ClientsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"family", "Family", "software", "Software", "9.9.9", "generation", "Generation"} {
		if bytes.Contains(clients, []byte(field)) {
			t.Errorf("clients file contains %q", field)
		}
	}
}

// software_id and software_version are only logged, so a client that sends
// them as something other than a string must still register.
func TestRegisterAcceptsNonStringSoftwareFields(t *testing.T) {
	srv := newBareServer(t)
	for _, extra := range []string{`"software_id": 123`, `"software_version": {"major": 1}`, `"software_id": null, "software_version": [1]`} {
		body := `{"client_name":"c","redirect_uris":["http://client.example/callback"],` + extra + `}`
		req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body))
		rec := httptest.NewRecorder()
		srv.handleRegister(rec, req)
		if rec.Code != http.StatusCreated {
			t.Errorf("%s: status %d, want 201", extra, rec.Code)
		}
	}
}

func TestRegisterLogsQuoteAuthMethodAndFailureCallers(t *testing.T) {
	srv := newBareServer(t)
	buf := captureLog(t)
	body := `{"redirect_uris":["http://client.example/callback"],"token_endpoint_auth_method":"none\noh-my-graph/auth: refresh: forged"}`
	req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body))
	req.Header.Set("User-Agent", "probe/1")
	srv.handleRegister(httptest.NewRecorder(), req)
	if strings.Count(buf.String(), "\n") != 2 || len(parseLog(buf.String(), "refresh: client_id")) != 0 {
		t.Fatalf("auth method forged a log line: %q", buf.String())
	}

	// Failure lines name the caller too.
	for _, bad := range []string{`{`, `{"redirect_uris":[]}`, `{"redirect_uris":["::bad"]}`} {
		buf.Reset()
		req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(bad))
		req.Header.Set("User-Agent", "probe/1")
		srv.handleRegister(httptest.NewRecorder(), req)
		if !strings.Contains(buf.String(), `ua="probe/1"`) {
			t.Errorf("%s: failure line lacks the caller: %q", bad, buf.String())
		}
		for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			if strings.Contains(l, "register: rejected") || strings.Contains(l, "malformed JSON") {
				if !strings.Contains(l, "remote=") {
					t.Errorf("%s: line without remote: %q", bad, l)
				}
			}
		}
	}
}

// A confidential client's secret and an authorization code are credentials:
// neither may reach the log, whether the request succeeds or fails.
func TestNoClientSecretOrAuthCodeInLog(t *testing.T) {
	srv := newBareServer(t)
	buf := captureLog(t)

	const redirectURI = "http://client.example/callback"
	raw, _ := json.Marshal(map[string]any{
		"client_name": "c", "redirect_uris": []string{redirectURI},
		"token_endpoint_auth_method": "client_secret_basic",
	})
	rec := httptest.NewRecorder()
	srv.handleRegister(rec, httptest.NewRequest(http.MethodPost, "/register", bytes.NewReader(raw)))
	var reg struct {
		ClientID string `json:"client_id"`
		Secret   string `json:"client_secret"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &reg); err != nil || reg.Secret == "" {
		t.Fatalf("register: %v %q", err, rec.Body.String())
	}

	const code = "authorization-code-value-1234567890"
	verifier := oauth2.GenerateVerifier()
	post := func(user, pass string, form url.Values) {
		req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		srv.handleToken(httptest.NewRecorder(), req)
	}
	seed := func() {
		srv.mu.Lock()
		srv.codes[code] = &authCode{ClientID: reg.ClientID, RedirectURI: redirectURI,
			CodeChallenge: oauth2.S256ChallengeFromVerifier(verifier), CodeChallengeMethod: "S256",
			ExpiresAt: time.Now().Add(time.Minute)}
		srv.mu.Unlock()
	}
	form := func() url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {code},
			"redirect_uri": {redirectURI}, "code_verifier": {verifier}}
	}
	seed()
	post(reg.ClientID, "wrong-secret-value-0987654321", form()) // client auth fails
	seed()
	post(reg.ClientID, reg.Secret, form()) // succeeds
	post(reg.ClientID, reg.Secret, form()) // code already used
	bad := form()
	bad.Set("redirect_uri", "http://other.example/cb")
	seed()
	post(reg.ClientID, reg.Secret, bad) // mismatch

	// A wrong verifier fails PKCE: the line that handles it must not echo the
	// verifier it was given.
	const wrongVerifier = "wrong-verifier-value-abcdefghijklmnopqrstuvwxyz"
	seed()
	wrong := form()
	wrong.Set("code_verifier", wrongVerifier)
	post(reg.ClientID, reg.Secret, wrong)
	if !strings.Contains(buf.String(), "PKCE verification failed") {
		t.Fatalf("PKCE failure path not exercised: %q", buf.String())
	}

	out := buf.String()
	if !strings.Contains(out, "success for client_id") {
		t.Fatalf("flow did not reach the success line: %q", out)
	}
	for _, secret := range []string{reg.Secret, "wrong-secret-value-0987654321", code, verifier, wrongVerifier} {
		if strings.Contains(out, secret) {
			t.Fatalf("credential %q... appeared in the log", secret[:6])
		}
	}
}

func TestLongCallerValuesAreClippedOnNeighbouringLines(t *testing.T) {
	srv, ts := newTestHTTPServer(t, "pw")
	id, redirectURI := registerClient(t, ts.URL)
	long := strings.Repeat("z", 600)
	buf := captureLog(t)

	// unsupported grant_type, client auth failure, redirect_uri mismatch
	post := func(form url.Values) {
		req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		srv.handleToken(httptest.NewRecorder(), req)
	}
	post(url.Values{"grant_type": {long}})
	post(url.Values{"grant_type": {"authorization_code"}, "client_id": {long}})
	verifier := oauth2.GenerateVerifier()
	srv.mu.Lock()
	srv.codes["c"] = &authCode{ClientID: id, RedirectURI: redirectURI, CodeChallenge: oauth2.S256ChallengeFromVerifier(verifier),
		CodeChallengeMethod: "S256", ExpiresAt: time.Now().Add(time.Minute)}
	srv.mu.Unlock()
	post(url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "code": {"c"},
		"redirect_uri": {long}, "code_verifier": {verifier}})

	if strings.Contains(buf.String(), strings.Repeat("z", 250)) {
		t.Fatalf("a long caller value reached the log unclipped: %q", buf.String())
	}
	if !strings.Contains(buf.String(), "unsupported grant_type") || !strings.Contains(buf.String(), "mismatch") {
		t.Fatalf("expected lines missing: %q", buf.String())
	}
}

func TestBearerRejectionClipsMethod(t *testing.T) {
	srv := newBareServer(t)
	h := srv.RequireBearer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	buf := captureLog(t)
	for _, authz := range []string{"", "Bearer unknown-token"} {
		buf.Reset()
		req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
		req.Method = strings.Repeat("M", 500)
		if authz != "" {
			req.Header.Set("Authorization", authz)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
		if strings.Contains(buf.String(), strings.Repeat("M", 250)) || !strings.Contains(buf.String(), "bearer: rejected") {
			t.Fatalf("method not clipped (%q): %q", authz, buf.String())
		}
	}
}

func TestRegisterLogsLongRedirectURIsWellFormed(t *testing.T) {
	srv := newBareServer(t)
	buf := captureLog(t)
	var uris []string
	for i := 0; i < 20; i++ {
		uris = append(uris, "http://client.example/"+strings.Repeat("a", 300)+"\\")
	}
	raw, _ := json.Marshal(map[string]any{"client_name": "c", "redirect_uris": uris})
	srv.handleRegister(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/register", bytes.NewReader(raw)))
	l := strings.SplitN(buf.String(), "\n", 2)[0]
	i := strings.Index(l, "redirect_uris=")
	j := strings.Index(l, " token_endpoint_auth_method=")
	field := l[i+len("redirect_uris=") : j]
	// %q of a []string prints space-separated quoted entries in brackets.
	if !strings.HasPrefix(field, `["`) || !strings.HasSuffix(field, `"]`) {
		t.Fatalf("redirect_uris field is not a closed list: %q", field)
	}
	if !strings.HasSuffix(field, ` "…15 more"]`) || strings.Count(field, `" "`) != maxLoggedList {
		t.Fatalf("want %d entries and a 15 more marker: %q", maxLoggedList, field)
	}
}

func loginPost(srv *Server, passphrase, next string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/login",
		strings.NewReader(url.Values{"passphrase": {passphrase}, "next": {next}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.handleLogin(rec, req)
	return rec
}

const loginTestPassphrase = "s3cret-Passphrase-XYZ"

func newLoginLogServer(t *testing.T) *Server {
	t.Helper()
	return newTestServer(t, Config{Issuer: "http://test.local", OwnerPassphrase: loginTestPassphrase})
}

// A long next is logged clipped, but the redirect still carries all of it.
func TestLoginLogClipsNextButRedirectKeepsIt(t *testing.T) {
	srv := newLoginLogServer(t)
	long := "/" + strings.Repeat("n", 600)
	if sanitizeNext(long) != long {
		t.Fatal("test value must pass sanitizeNext unchanged, or the log checks below prove nothing")
	}
	buf := captureLog(t)
	rec := loginPost(srv, loginTestPassphrase, long)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status %d, want 303", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != long {
		t.Errorf("Location was changed: %.60q...", got)
	}
	out := buf.String()
	if want := `login POST: session issued, redirecting to "/` + strings.Repeat("n", logFieldMax-1) + `"`; !strings.Contains(out, want) {
		t.Errorf("log lacks the clipped next: %q", out)
	}
	if strings.Contains(out, strings.Repeat("n", logFieldMax)) {
		t.Errorf("next reached the log longer than %d bytes", logFieldMax)
	}
	if strings.Contains(out, loginTestPassphrase) {
		t.Errorf("passphrase reached the log: %q", out)
	}
}

// A wrong passphrase never reaches the line that logs next.
func TestLoginLogWrongPassphraseLogsNoNext(t *testing.T) {
	srv := newLoginLogServer(t)
	buf := captureLog(t)
	rec := loginPost(srv, "wrong-"+loginTestPassphrase, "/"+strings.Repeat("n", 600))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want the form again (200)", rec.Code)
	}
	out := buf.String()
	if !strings.Contains(out, "login POST: incorrect passphrase") {
		t.Errorf("incorrect-passphrase line missing: %q", out)
	}
	if strings.Contains(out, strings.Repeat("n", 50)) || strings.Contains(out, loginTestPassphrase) {
		t.Errorf("next or passphrase reached the log: %q", out)
	}
}

// Normal-sized values log exactly what they always did.
func TestLoginLogLineUnchangedForNormalNext(t *testing.T) {
	srv := newLoginLogServer(t)
	buf := captureLog(t)
	if rec := loginPost(srv, loginTestPassphrase, "/connections?x=1"); rec.Code != http.StatusSeeOther {
		t.Fatalf("status %d, want 303", rec.Code)
	}
	if want := `oh-my-graph/auth: login POST: session issued, redirecting to "/connections?x=1"` + "\n"; !strings.Contains(buf.String(), want) {
		t.Errorf("log line changed: want %q in %q", want, buf.String())
	}
}

// authorizeRequest sends one /authorize request. GET values go in the query,
// POST values in the form body (the handler ignores the query for POST).
func authorizeRequest(srv *Server, method string, v url.Values) *httptest.ResponseRecorder {
	var req *http.Request
	if method == http.MethodGet {
		req = httptest.NewRequest(http.MethodGet, "/authorize?"+v.Encode(), nil)
	} else {
		req = httptest.NewRequest(http.MethodPost, "/authorize", strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	rec := httptest.NewRecorder()
	srv.handleAuthorize(rec, req)
	return rec
}

// Each field gets its own filler byte, so a failure names the value whose
// clip was removed.
func longAuthorizeValues() url.Values {
	return url.Values{
		"client_id":             {strings.Repeat("c", 600)},
		"redirect_uri":          {"http://client.example/" + strings.Repeat("r", 600)},
		"response_type":         {strings.Repeat("t", 600)},
		"code_challenge_method": {strings.Repeat("m", 600)},
		"state":                 {strings.Repeat("s", 600)},
	}
}

func TestAuthorizeLogClipsCallerValues(t *testing.T) {
	srv := newBareServer(t)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		buf := captureLog(t)
		rec := authorizeRequest(srv, method, longAuthorizeValues())
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: unknown client must still be 400, got %d", method, rec.Code)
		}
		out := buf.String()
		// The request line and the rejected line both carry the clipped values.
		wantClipped := []string{
			`client_id="` + strings.Repeat("c", logFieldMax) + `"`,
			`state="` + strings.Repeat("s", logFieldMax) + `"`,
		}
		if method == http.MethodGet {
			wantClipped = append(wantClipped,
				`response_type="`+strings.Repeat("t", logFieldMax)+`"`,
				`code_challenge_method="`+strings.Repeat("m", logFieldMax)+`"`)
		}
		for _, want := range wantClipped {
			if !strings.Contains(out, want) {
				t.Errorf("%s: log lacks the clipped value %.40q...: %q", method, want, out)
			}
		}
		if !strings.Contains(out, `rejected client_id="`+strings.Repeat("c", logFieldMax)+`":`) {
			t.Errorf("%s: rejected line lacks the clipped client_id: %q", method, out)
		}
		if !strings.Contains(out, "http://client.example/"+strings.Repeat("r", logFieldMax-len("http://client.example/"))+`"`) {
			t.Errorf("%s: log lacks the clipped redirect_uri: %q", method, out)
		}
		for _, filler := range []string{"c", "r", "t", "m", "s"} {
			if strings.Contains(out, strings.Repeat(filler, logFieldMax+1)) {
				t.Errorf("%s: a value of %q reached the log longer than %d bytes", method, filler, logFieldMax)
			}
		}
	}
}

// For a registered client the rejected line shows the short real id, so this
// exercises the redirect path: a long state and redirect_uri are logged clipped
// but the error redirect still carries them unclipped.
func TestAuthorizeRedirectKeepsFullValuesWhileLogClips(t *testing.T) {
	srv := newBareServer(t)
	redirectURI := "http://client.example/" + strings.Repeat("r", 600)
	addClient(srv, "c1", "Client", time.Now())
	srv.mu.Lock()
	srv.clients["c1"].RedirectURIs = []string{redirectURI}
	srv.mu.Unlock()
	state := strings.Repeat("s", 600)

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		buf := captureLog(t)
		v := url.Values{"client_id": {"c1"}, "redirect_uri": {redirectURI}, "state": {state},
			"response_type": {"token"}, "code_challenge_method": {"S256"}, "code_challenge": {"x"}}
		rec := authorizeRequest(srv, method, v)
		if rec.Code != http.StatusFound {
			t.Fatalf("%s: status %d, want a redirect", method, rec.Code)
		}
		loc := rec.Header().Get("Location")
		if !strings.Contains(loc, "error=unsupported_response_type") || !strings.Contains(loc, "state="+state) || !strings.HasPrefix(loc, redirectURI) {
			t.Errorf("%s: redirect changed: %.120s...", method, loc)
		}
		if out := buf.String(); strings.Contains(out, strings.Repeat("s", logFieldMax+1)) ||
			strings.Contains(out, strings.Repeat("r", logFieldMax+1)) ||
			!strings.Contains(out, `rejected client_id="c1": unsupported_response_type`) {
			t.Errorf("%s: log not clipped or rejected line missing: %q", method, out)
		}
	}
}

// Normal-sized values must log exactly what they always did.
func TestAuthorizeLogLinesUnchangedForNormalValues(t *testing.T) {
	srv := newBareServer(t)
	v := url.Values{"client_id": {"unknown-client"}, "redirect_uri": {"http://client.example/cb"},
		"response_type": {"code"}, "code_challenge_method": {"S256"}, "state": {"abc"}}

	buf := captureLog(t)
	authorizeRequest(srv, http.MethodGet, v)
	for _, want := range []string{
		`oh-my-graph/auth: authorize GET: client_id="unknown-client" redirect_uri="http://client.example/cb" response_type="code" code_challenge_method="S256" state="abc"` + "\n",
		`oh-my-graph/auth: authorize GET: rejected client_id="unknown-client": invalid_client (unknown client_id) mustNotRedirect=true` + "\n",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("GET log changed: want %q in %q", want, buf.String())
		}
	}

	buf.Reset()
	authorizeRequest(srv, http.MethodPost, v)
	for _, want := range []string{
		`oh-my-graph/auth: authorize POST: client_id="unknown-client" redirect_uri="http://client.example/cb" state="abc"` + "\n",
		`oh-my-graph/auth: authorize POST: rejected client_id="unknown-client": invalid_client (unknown client_id) mustNotRedirect=true` + "\n",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("POST log changed: want %q in %q", want, buf.String())
		}
	}
}

// A successful POST with long values: the log is clipped, but the stored code
// and the redirect carry the full redirect_uri and state.
func TestAuthorizeSuccessKeepsFullValuesWhileLogClips(t *testing.T) {
	srv := newBareServer(t)
	redirectURI := "http://client.example/" + strings.Repeat("r", 600)
	addClient(srv, "c1", "Client", time.Now())
	srv.mu.Lock()
	srv.clients["c1"].RedirectURIs = []string{redirectURI}
	srv.mu.Unlock()
	state := strings.Repeat("s", 600)
	buf := captureLog(t)

	rec := authorizeRequest(srv, http.MethodPost, url.Values{
		"client_id": {"c1"}, "redirect_uri": {redirectURI}, "state": {state}, "response_type": {"code"},
		"code_challenge_method": {"S256"}, "code_challenge": {"challenge"}, "passphrase": {"pw"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, body %.200q", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); !strings.Contains(body, redirectURI) || !strings.Contains(body, "state="+state) {
		t.Errorf("success page lacks the full redirect_uri or state")
	}
	srv.mu.Lock()
	var stored []string
	for _, ac := range srv.codes {
		stored = append(stored, ac.RedirectURI)
	}
	srv.mu.Unlock()
	if len(stored) != 1 || stored[0] != redirectURI {
		t.Errorf("stored code does not carry the full redirect_uri: %d codes", len(stored))
	}
	out := buf.String()
	if strings.Contains(out, strings.Repeat("s", logFieldMax+1)) || strings.Contains(out, strings.Repeat("r", logFieldMax+1)) {
		t.Errorf("a long value reached the log: %q", out)
	}
	if !strings.Contains(out, `issued code for client_id="c1"`) {
		t.Errorf("success line missing: %q", out)
	}
}
