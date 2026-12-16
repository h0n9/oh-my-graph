package viz_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/h0n9/oh-my-graph/internal/auth"
	"github.com/h0n9/oh-my-graph/internal/graph"
	"github.com/h0n9/oh-my-graph/internal/viz"
)

// authedMux mirrors cmd/oh-my-graph/main.go with --auth: the viz UI behind the
// owner session, the public assets mounted directly on the mux.
func authedMux(t *testing.T, opts ...viz.Option) http.Handler {
	t.Helper()
	dir := t.TempDir()
	mgr := graph.NewManager(dir)
	t.Cleanup(mgr.Close)
	srv := auth.NewServer(auth.Config{
		Issuer:            "http://test.local",
		OwnerPassphrase:   "secret",
		ClientsFile:       filepath.Join(dir, "oauth-clients.json"),
		RefreshTokensFile: filepath.Join(dir, "oauth-refresh-tokens.enc"),
	})
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	mux.Handle("/favicon.ico", viz.PWAAssets(opts...))
	mux.Handle("/", srv.RequireOwnerSession(viz.NewHandler(mgr, opts...)))
	return mux
}

func get(h http.Handler, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func TestFaviconPublicWithoutSession(t *testing.T) {
	rec := get(authedMux(t), "GET", "/favicon.ico")
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/x-icon" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "max-age=") {
		t.Errorf("Cache-Control = %q", cc)
	}
	if b := rec.Body.Bytes(); len(b) < 6 || b[0] != 0 || b[1] != 0 || b[2] != 1 || b[3] != 0 {
		t.Errorf("body is not an ICO file (%d bytes)", len(b))
	}
}

func TestAuthUnchangedForOtherPaths(t *testing.T) {
	mux := authedMux(t)
	rec := get(mux, "GET", "/graph?topic=x")
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/login?next=") {
		t.Errorf("/graph: status=%d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := get(mux, "GET", "/topics"); rec.Code != http.StatusFound {
		t.Errorf("/topics: status=%d, want 302", rec.Code)
	}
	if rec := get(mux, "GET", "/api/graph"); rec.Code != http.StatusUnauthorized {
		t.Errorf("/api/graph: status=%d, want 401", rec.Code)
	}
	if rec := get(mux, "GET", "/favicon.ico/x"); rec.Code != http.StatusFound {
		t.Errorf("/favicon.ico/x: status=%d, want 302 (only the exact path is public)", rec.Code)
	}
}

func TestLoginPageLinksFavicon(t *testing.T) {
	rec := get(authedMux(t), "GET", "/login")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<link rel="icon" href="/favicon.ico"`) {
		t.Fatalf("login: status=%d, missing icon link", rec.Code)
	}
}

func TestFaviconHeadAndMethods(t *testing.T) {
	h := viz.NewHandler(graph.NewManager(t.TempDir()))
	if rec := get(h, "HEAD", "/favicon.ico"); rec.Code != 200 || rec.Body.Len() != 0 {
		t.Errorf("HEAD: status=%d body=%d", rec.Code, rec.Body.Len())
	}
	rec := get(h, "POST", "/favicon.ico")
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") == "" {
		t.Errorf("POST: status=%d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
}

func TestVizPagesLinkFavicon(t *testing.T) {
	mgr := graph.NewManager(t.TempDir())
	defer mgr.Close()
	h := viz.NewHandler(mgr)
	for _, path := range []string{"/topics", "/graph"} {
		rec := get(h, "GET", path)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<link rel="icon" href="/favicon.ico"`) {
			t.Errorf("%s: status=%d, missing icon link", path, rec.Code)
		}
	}
}

func TestFaviconOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "icon.svg")
	svg := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>`
	if err := os.WriteFile(path, []byte(svg), 0o600); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	rec := get(authedMux(t, viz.WithFavicon(data)), "GET", "/favicon.ico")
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != 200 || string(body) != svg {
		t.Fatalf("status=%d body=%q", rec.Code, body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/svg+xml" {
		t.Errorf("Content-Type = %q", ct)
	}
	// Empty data keeps the embedded default.
	rec = get(viz.NewHandler(graph.NewManager(t.TempDir()), viz.WithFavicon(nil)), "GET", "/favicon.ico")
	if ct := rec.Header().Get("Content-Type"); ct != "image/x-icon" {
		t.Errorf("empty override Content-Type = %q", ct)
	}
}
