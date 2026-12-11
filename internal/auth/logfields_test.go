package auth

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDigest(t *testing.T) {
	if got := digest(""); got != "-" {
		t.Fatalf("digest of empty = %q, want -", got)
	}
	if got, want := digest("abc"), hashToken("abc")[:8]; got != want {
		t.Fatalf("digest = %q, want %q", got, want)
	}
	if got := digestOfHash("ab"); got != "-" {
		t.Fatalf("digestOfHash of a short value = %q, want -", got)
	}
}

func TestReqMetaQuotesAndClips(t *testing.T) {
	r := httptest.NewRequest("POST", "/token", nil)
	r.RemoteAddr = "10.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("User-Agent", "evil\" ua=\"forged"+strings.Repeat("x", 500))
	got := reqMeta(r)
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("reqMeta spans lines: %q", got)
	}
	if !strings.HasPrefix(got, `remote="10.0.0.1:1234" xff="203.0.113.7" ua="evil\" ua=\"forged`) {
		t.Fatalf("reqMeta = %q", got)
	}
	if len(got) > 3*logFieldMax+100 {
		t.Fatalf("reqMeta not clipped: %d bytes", len(got))
	}
}

func TestClipKeepsValidUTF8(t *testing.T) {
	in := strings.Repeat("가", 100) // 3 bytes each, 300 bytes
	out := clip(in)
	if len(out) > logFieldMax || strings.ToValidUTF8(out, "?") != out {
		t.Fatalf("clip produced %d bytes / invalid UTF-8", len(out))
	}
	// Bytes that were already invalid are kept, not silently dropped.
	if got := clip("a\xffb"); got != "a\xffb" {
		t.Fatalf("clip changed a short string: %q", got)
	}
	long := "\xff" + strings.Repeat("x", 300)
	if got := clip(long); len(got) != logFieldMax || got[0] != 0xff {
		t.Fatalf("clip dropped an invalid byte inside the prefix: len %d", len(got))
	}
}

func TestFamilyID(t *testing.T) {
	at := time.Date(2026, 12, 1, 3, 4, 5, 6, time.UTC)
	a := familyID("c1", at)
	if a == "-" || a != familyID("c1", at.In(time.FixedZone("x", 9*3600))) {
		t.Fatalf("family must be stable across time zones, got %q", a)
	}
	if a == familyID("c2", at) || a == familyID("c1", at.Add(time.Nanosecond)) {
		t.Fatal("family must change with client or connection time")
	}
	if familyID("c1", time.Time{}) != "-" {
		t.Fatal("unknown connection time must give -")
	}
}

func TestConnectedAtOfFallsBackToClientCreation(t *testing.T) {
	created := time.Now().Add(-time.Hour)
	c := &client{CreatedAt: created}
	if got := connectedAtOf(&refreshToken{}, c); !got.Equal(created) {
		t.Fatalf("fallback = %v, want %v", got, created)
	}
	set := time.Now()
	if got := connectedAtOf(&refreshToken{ConnectedAt: set}, c); !got.Equal(set) {
		t.Fatalf("own value = %v, want %v", got, set)
	}
	if !connectedAtOf(&refreshToken{}, nil).IsZero() {
		t.Fatal("no client and no value must stay zero")
	}
}

func TestMsSince(t *testing.T) {
	now := time.Now()
	if msSince(time.Time{}, now) != "-" {
		t.Fatal("zero time must give -")
	}
	if got := msSince(now.Add(-1500*time.Millisecond), now); got != "1500" {
		t.Fatalf("msSince = %q, want 1500", got)
	}
}
