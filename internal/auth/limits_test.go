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
	// Chains as seen in the production log: what the caller's side reported,
	// then three entries added by the proxies in front of the server.
	const (
		logged  = "160.79.106.161, 35.173.186.43, 169.155.48.226, 172.16.22.114"
		logged2 = "160.79.106.161, 54.237.229.52, 169.155.48.226, 172.16.22.114"
		logged3 = "160.79.106.161, 34.237.144.53, 169.155.48.226, 172.16.22.114"
		fly     = "[fdf::2]:9"
		peer    = "10.0.0.1:9"
		peerKey = "10.0.0.1"
	)
	line := func(v ...string) []string { return v }
	for _, tc := range []struct {
		name   string
		hops   int
		xff    []string // header lines; nil sends no header
		remote string
		want   string
	}{
		{"log, 2 hops", 2, line(logged), fly, "35.173.186.43"},
		{"log, 2 hops, second call", 2, line(logged2), fly, "54.237.229.52"},
		{"log, 2 hops, third call", 2, line(logged3), fly, "34.237.144.53"},
		{"log, 3 hops", 3, line(logged), fly, "160.79.106.161"},
		{"log, 3 hops, second call", 3, line(logged2), fly, "160.79.106.161"},
		{"one proxy", 0, line("192.0.2.7"), peer, "192.0.2.7"},

		{"forged left, 2 hops", 2, line("203.0.113.99, " + logged), fly, "35.173.186.43"},
		{"forged left, 3 hops", 3, line("203.0.113.99, " + logged), fly, "160.79.106.161"},
		{"many forged left", 2, line(strings.Repeat("203.0.113.99, ", 500) + logged), fly, "35.173.186.43"},
		{"forged proxy lookalikes", 2, line("169.155.48.226, 172.16.22.114, " + logged), fly, "35.173.186.43"},
		{"forged garbage left", 2, line(`unknown, , <x>, "y, ` + logged), fly, "35.173.186.43"},
		{"forged header line", 2, line("203.0.113.99", logged), fly, "35.173.186.43"},

		{"one entry fewer than needed", 2, line("192.0.2.7, 10.0.0.2"), peer, peerKey},
		{"one entry", 2, line("192.0.2.7"), peer, peerKey},
		{"just enough entries", 2, line("192.0.2.7, 10.0.0.2, 10.0.0.3"), peer, "192.0.2.7"},
		{"empty header", 2, line(""), peer, peerKey},
		{"empty header, 0 hops", 0, line(""), peer, peerKey},
		{"only commas", 2, line(",,,"), peer, peerKey},
		{"no header", 2, nil, peer, peerKey},
		{"no header, IPv6 peer", 2, nil, fly, "fdf::/64"},
		{"peer is not host:port", 2, nil, "@", "@"},

		{"two lines, 0 hops", 0, line("192.0.2.1", "192.0.2.2"), peer, "192.0.2.2"},
		{"two lines, 1 hop", 1, line("192.0.2.1", "192.0.2.2"), peer, "192.0.2.1"},
		{"two lines split the chain", 2, line("160.79.106.161, 35.173.186.43", "169.155.48.226, 172.16.22.114"), fly, "35.173.186.43"},

		{"extra spaces", 2, line("  192.0.2.7  ,10.0.0.2,\t10.0.0.3  "), peer, "192.0.2.7"},
		// An empty item keeps its place. Skipping it would move the choice left,
		// towards what the caller sent.
		{"empty item chosen", 2, line("203.0.113.99, , 10.0.0.2, 10.0.0.3"), peer, peerKey},
		{"empty item among the proxies", 2, line("203.0.113.99, 192.0.2.7, , 10.0.0.3"), peer, "192.0.2.7"},
		{"trailing comma", 0, line("192.0.2.7,"), peer, peerKey},
		{"unknown chosen", 2, line("203.0.113.99, unknown, 10.0.0.2, 10.0.0.3"), peer, peerKey},
		{"garbage chosen", 2, line("203.0.113.99, not-an-ip, 10.0.0.2, 10.0.0.3"), peer, peerKey},
		{"host name chosen", 0, line("example.com:443"), peer, peerKey},
		{"two addresses, no comma", 0, line("192.0.2.1 192.0.2.2"), peer, peerKey},
		{"garbage elsewhere", 1, line("unknown, 192.0.2.7, garbage"), peer, "192.0.2.7"},

		{"IPv4 with port", 0, line("192.0.2.7:443"), peer, "192.0.2.7"},
		{"IPv6", 0, line("2001:db8:1:2:3:4:5:6"), peer, "2001:db8:1:2::/64"},
		{"IPv6, same /64", 0, line("2001:db8:1:2:ffff:ffff:ffff:ffff"), peer, "2001:db8:1:2::/64"},
		{"IPv6, next /64", 0, line("2001:db8:1:3::1"), peer, "2001:db8:1:3::/64"},
		{"IPv6 in brackets", 0, line("[2001:db8:1:2::1]"), peer, "2001:db8:1:2::/64"},
		{"IPv6 with port", 0, line("[2001:db8:1:2::1]:443"), peer, "2001:db8:1:2::/64"},
		{"IPv6 with zone", 0, line("fe80::1%eth0"), peer, "fe80::/64"},
		{"IPv4 in IPv6", 0, line("::ffff:192.0.2.7"), peer, "192.0.2.7"},
		{"IPv4 in IPv6 with port", 0, line("[::ffff:192.0.2.7]:443"), peer, "192.0.2.7"},
		{"open bracket only", 0, line("[2001:db8::1"), peer, peerKey},
		{"close bracket only", 0, line("2001:db8::1]"), peer, peerKey},
		{"empty brackets", 0, line("[]"), peer, peerKey},

		{"-1 ignores the header", -1, line(logged), peer, peerKey},
		{"-1 ignores a forged one", -1, line("203.0.113.99"), fly, "fdf::/64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/register", nil)
			req.RemoteAddr = tc.remote
			for _, v := range tc.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			if got := clientKey(req, tc.hops); got != tc.want {
				t.Errorf("clientKey(hops=%d, %q) = %q, want %q", tc.hops, tc.xff, got, tc.want)
			}
		})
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
