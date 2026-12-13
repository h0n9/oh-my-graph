package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func registerRecorder(srv *Server, meta map[string]any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(meta)
	rec := httptest.NewRecorder()
	srv.handleRegister(rec, httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(string(raw))))
	return rec
}

func validMeta() map[string]any {
	return map[string]any{"client_name": "c", "redirect_uris": []string{"http://client.example/cb"}}
}

// from sets the address a request comes from, as one proxy would report it.
func from(req *http.Request, ip string) *http.Request {
	req.RemoteAddr = ip + ":1234"
	return req
}

func registerFrom(srv *Server, ip string) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(validMeta())
	rec := httptest.NewRecorder()
	srv.handleRegister(rec, from(httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(string(raw))), ip))
	return rec
}

func loginFrom(srv *Server, ip, passphrase string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(url.Values{"passphrase": {passphrase}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.handleLogin(rec, from(req, ip))
	return rec
}

func testIP(i int) string { return fmt.Sprintf("198.51.%d.%d", i/250, i%250+1) }

// fakeClock drives a limiter by hand.
func fakeClock(l *limiter) *time.Time {
	now := time.Now()
	l.now = func() time.Time { return now }
	return &now
}

func TestRegisterRejectsOversizedMetadata(t *testing.T) {
	uris := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("http://client.example/%d", i)
		}
		return out
	}
	with := func(k string, v any) map[string]any {
		m := validMeta()
		m[k] = v
		return m
	}
	for name, tc := range map[string]struct {
		meta map[string]any
		want int
	}{
		"body":        {with("padding", strings.Repeat("p", maxRegisterBytes)), http.StatusRequestEntityTooLarge},
		"uri count":   {with("redirect_uris", uris(maxRedirectURIs+1)), http.StatusBadRequest},
		"uri length":  {with("redirect_uris", []string{"http://client.example/" + strings.Repeat("u", maxRedirectURILen)}), http.StatusBadRequest},
		"name":        {with("client_name", strings.Repeat("n", maxClientNameLen+1)), http.StatusBadRequest},
		"auth method": {with("token_endpoint_auth_method", strings.Repeat("m", maxAuthMethodLen+1)), http.StatusBadRequest},
		"at limits":   {with("redirect_uris", uris(maxRedirectURIs)), http.StatusCreated},
	} {
		t.Run(name, func(t *testing.T) {
			srv := newBareServer(t)
			if rec := registerRecorder(srv, tc.meta); rec.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
			if want := tc.want == http.StatusCreated; (len(srv.clients) == 1) != want {
				t.Fatalf("stored %d client(s)", len(srv.clients))
			}
		})
	}
}

func TestRegisterRateLimitPerIP(t *testing.T) {
	srv := newBareServer(t)
	now := fakeClock(srv.registerLimit)
	for i := range registerPerIPBurst {
		if rec := registerFrom(srv, "192.0.2.1"); rec.Code != http.StatusCreated {
			t.Fatalf("registration %d: status %d", i, rec.Code)
		}
	}
	// Refused requests cost the shared limit nothing.
	for range registerBurst * 2 {
		rec := registerFrom(srv, "192.0.2.1")
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "300" {
			t.Fatalf("status %d Retry-After %q, want 429 and 300", rec.Code, rec.Header().Get("Retry-After"))
		}
	}
	if len(srv.clients) != registerPerIPBurst {
		t.Fatalf("%d clients stored, want %d", len(srv.clients), registerPerIPBurst)
	}
	if rec := registerFrom(srv, "192.0.2.2"); rec.Code != http.StatusCreated {
		t.Fatalf("another address: status %d", rec.Code)
	}
	*now = now.Add(registerPerIPEvery)
	if rec := registerFrom(srv, "192.0.2.1"); rec.Code != http.StatusCreated {
		t.Fatalf("after the interval: status %d", rec.Code)
	}
}

func TestRegisterSharedLimitBacksUpPerIP(t *testing.T) {
	srv := newBareServer(t)
	now := fakeClock(srv.registerLimit)
	for i := range registerBurst {
		if rec := registerFrom(srv, testIP(i)); rec.Code != http.StatusCreated {
			t.Fatalf("registration %d: status %d", i, rec.Code)
		}
	}
	rec := registerFrom(srv, testIP(registerBurst))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "10" {
		t.Fatalf("status %d Retry-After %q, want 429 and 10", rec.Code, rec.Header().Get("Retry-After"))
	}
	if len(srv.registerLimit.keys) != registerBurst {
		t.Fatalf("a refused address was stored: %d keys", len(srv.registerLimit.keys))
	}
	*now = now.Add(registerEvery)
	if rec := registerFrom(srv, testIP(registerBurst)); rec.Code != http.StatusCreated {
		t.Fatalf("after the interval: status %d", rec.Code)
	}
}

func TestLimiterForgetsRefilledAndBoundsKeys(t *testing.T) {
	// A shared rate too loose to matter, so only the map bound does.
	l := newLimiter(rate{10 * maxLimiterKeys, time.Second}, rate{2, time.Hour})
	now := fakeClock(l)
	l.take("drained")
	l.take("drained")
	for i := range maxLimiterKeys * 2 {
		l.take(testIP(i))
		if len(l.keys) > maxLimiterKeys {
			t.Fatalf("%d keys, want at most %d", len(l.keys), maxLimiterKeys)
		}
	}
	if ok, _ := l.take("drained"); ok {
		t.Fatal("a spread of addresses reset a drained bucket")
	}
	*now = now.Add(2 * time.Hour)
	l.take("new")
	if len(l.keys) != 1 {
		t.Fatalf("%d keys after everything refilled, want 1", len(l.keys))
	}
	l.refund("new")
	if len(l.keys) != 0 {
		t.Fatalf("a refunded key was kept: %d keys", len(l.keys))
	}
}

func TestClientKey(t *testing.T) {
	const logged = "160.79.106.161, 35.173.186.43, 169.155.48.226, 172.16.22.114"
	for name, tc := range map[string]struct {
		hops   int
		xff    []string
		remote string
		want   string
	}{
		"two hops":            {2, []string{logged}, "[fdf::2]:9", "35.173.186.43"},
		"three hops":          {3, []string{logged}, "[fdf::2]:9", "160.79.106.161"},
		"one proxy":           {0, []string{"192.0.2.7"}, "10.0.0.1:9", "192.0.2.7"},
		"forged left entries": {2, []string{"203.0.113.99, " + logged}, "[fdf::2]:9", "35.173.186.43"},
		"separate headers":    {2, []string{"203.0.113.99", "192.0.2.7", "10.0.0.2, 10.0.0.3"}, "[fdf::2]:9", "192.0.2.7"},
		"too few entries":     {2, []string{"192.0.2.7, 10.0.0.2"}, "10.0.0.1:9", "10.0.0.1"},
		"no header":           {2, nil, "10.0.0.1:9", "10.0.0.1"},
		"not an address":      {0, []string{"unknown"}, "10.0.0.1:9", "10.0.0.1"},
		"header ignored":      {-1, []string{logged}, "10.0.0.1:9", "10.0.0.1"},
		"IPv6 by /64":         {0, []string{"2001:db8:1:2:3:4:5:6"}, "10.0.0.1:9", "2001:db8:1:2::/64"},
		"IPv6 remote":         {2, nil, "[fdf::2]:9", "fdf::/64"},
		"IPv4 in IPv6":        {0, []string{"::ffff:192.0.2.7"}, "10.0.0.1:9", "192.0.2.7"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/register", nil)
		req.RemoteAddr = tc.remote
		for _, v := range tc.xff {
			req.Header.Add("X-Forwarded-For", v)
		}
		if got := clientKey(req, tc.hops); got != tc.want {
			t.Errorf("%s: clientKey = %q, want %q", name, got, tc.want)
		}
	}
}

func TestRegisterCapDropsLongestUnusedClient(t *testing.T) {
	srv := newBareServer(t)
	now := time.Now()
	for i := range maxClients {
		id := fmt.Sprintf("c%d", i)
		srv.clients[id] = &client{ID: id, CreatedAt: now.Add(time.Duration(i-maxClients) * time.Minute)}
	}
	// The two oldest are in use: one holds a token, one is being authorized.
	srv.refreshTokens["h"] = &refreshToken{ClientID: "c0", ExpiresAt: now.Add(time.Hour)}
	srv.clients["c1"].LastAuthorizeAt = now

	if rec := registerRecorder(srv, validMeta()); rec.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if len(srv.clients) != maxClients {
		t.Fatalf("%d clients, want %d", len(srv.clients), maxClients)
	}
	for id, want := range map[string]bool{"c0": true, "c1": true, "c2": false, "c3": true} {
		if _, ok := srv.clients[id]; ok != want {
			t.Errorf("client %s present=%v, want %v", id, ok, want)
		}
	}
}

func TestRegisterCapRefusesWhenEveryClientIsInUse(t *testing.T) {
	srv := newBareServer(t)
	for i := range maxClients {
		id := fmt.Sprintf("c%d", i)
		srv.clients[id] = &client{ID: id, LastAuthorizeAt: time.Now()}
	}
	if rec := registerRecorder(srv, validMeta()); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", rec.Code)
	}
	if len(srv.clients) != maxClients {
		t.Fatalf("%d clients, want %d", len(srv.clients), maxClients)
	}
}

// The clients file is written without s.mu, so a slow disk under /register
// must not block token checks. Holding clientsWriteMu stands in for the write.
func TestPersistClientsWaitsWithoutBlockingTokenChecks(t *testing.T) {
	srv := newTestServer(t, testConfig(t.TempDir(), "pw"))
	srv.clientsWriteMu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		registerRecorder(srv, validMeta())
	}()
	// The registration reaches memory, then queues behind the write.
	deadline := time.Now().Add(5 * time.Second)
	for {
		srv.mu.Lock()
		n := len(srv.clients)
		srv.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("registration never reached memory")
		}
		time.Sleep(time.Millisecond)
	}
	handler := srv.RequireBearer(http.NotFoundHandler())
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer nope")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req) // would deadlock if mu were held
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d", rec.Code)
	}
	srv.clientsWriteMu.Unlock()
	<-done
}

func TestPassphraseLimitSharedByLoginAndAuthorize(t *testing.T) {
	srv := newLoginLogServer(t)
	now := fakeClock(srv.passphraseLimit)
	rec := registerRecorder(srv, validMeta())
	var reg struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &reg); err != nil {
		t.Fatal(err)
	}
	authorize := func(passphrase string) *httptest.ResponseRecorder {
		return authorizeRequest(srv, http.MethodPost, url.Values{
			"response_type": {"code"}, "client_id": {reg.ClientID},
			"redirect_uri": {"http://client.example/cb"}, "code_challenge": {"x"},
			"code_challenge_method": {"S256"}, "passphrase": {passphrase},
		})
	}

	// Correct passphrases cost nothing.
	for range passphraseBurst * 2 {
		if rec := loginPost(srv, loginTestPassphrase, "/"); rec.Code != http.StatusSeeOther {
			t.Fatalf("correct passphrase: status %d", rec.Code)
		}
	}
	// authorizeRequest and loginPost share httptest's address, so five wrong
	// guesses across the two routes use up its limit.
	for i := range passphrasePerIPBurst {
		var rec *httptest.ResponseRecorder
		if i%2 == 0 {
			rec = loginPost(srv, "wrong", "/")
		} else {
			rec = authorize("wrong")
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("guess %d: status %d", i, rec.Code)
		}
	}
	// Now even the right one is not checked, at either route.
	for _, rec := range []*httptest.ResponseRecorder{loginPost(srv, loginTestPassphrase, "/"), authorize(loginTestPassphrase)} {
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "300" {
			t.Fatalf("status %d Retry-After %q, want 429 and 300", rec.Code, rec.Header().Get("Retry-After"))
		}
		if !strings.Contains(rec.Body.String(), tooManyAttempts) {
			t.Fatalf("form lacks the message: %s", rec.Body)
		}
	}
	if len(srv.codes) != 0 {
		t.Fatal("a code was issued while limited")
	}
	if rec := loginFrom(srv, "192.0.2.2", loginTestPassphrase); rec.Code != http.StatusSeeOther {
		t.Fatalf("owner at another address: status %d", rec.Code)
	}
	*now = now.Add(passphrasePerIPEvery)
	if rec := loginPost(srv, loginTestPassphrase, "/"); rec.Code != http.StatusSeeOther {
		t.Fatalf("after the interval: status %d", rec.Code)
	}
}

func TestPassphraseSharedLimitBacksUpPerIP(t *testing.T) {
	srv := newLoginLogServer(t)
	fakeClock(srv.passphraseLimit)
	for i := range passphraseBurst {
		if rec := loginFrom(srv, testIP(i), "wrong"); rec.Code != http.StatusOK {
			t.Fatalf("guess %d: status %d", i, rec.Code)
		}
	}
	if rec := loginFrom(srv, testIP(passphraseBurst), "wrong"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", rec.Code)
	}
}

func TestFormBodyLimit(t *testing.T) {
	srv := newLoginLogServer(t)
	if rec := loginPost(srv, loginTestPassphrase, "/"+strings.Repeat("n", maxOAuthForm)); rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
}
