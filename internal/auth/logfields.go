package auth

import (
	"fmt"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"
)

// Helpers for the key=value fields that the auth log lines share. Nothing here
// reads or changes server state, and nothing logs a raw token: tokens appear
// only as the first 8 hex characters of their SHA-256 digest (see digest).

// logFieldMax caps each caller-controlled value (address, header) in a log
// line, so a hostile request cannot bloat the log.
const logFieldMax = 200

// digest is how a raw token appears in a log: the first 8 hex characters of
// its SHA-256 digest, or "-" when there is no token.
func digest(raw string) string {
	if raw == "" {
		return "-"
	}
	return hashToken(raw)[:8]
}

// digestOfHash shortens an already hashed token (a map key) the same way.
func digestOfHash(hash string) string {
	if len(hash) < 8 {
		return "-"
	}
	return hash[:8]
}

// clip cuts s to at most logFieldMax bytes, backing up to a rune boundary so a
// multi-byte character is not split. Invalid bytes already in s are kept: %q
// shows them as escapes.
func clip(s string) string {
	if len(s) <= logFieldMax {
		return s
	}
	n := logFieldMax
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// reqMeta returns the request details every event line ends with. All three
// values are caller-controlled, so they are clipped and quoted (%q): a newline
// or quote in one of them cannot forge another log line. remote is the TCP
// peer, which behind a proxy is the proxy; xff is the X-Forwarded-For header
// as received.
func reqMeta(r *http.Request) string {
	return fmt.Sprintf("remote=%q xff=%q ua=%q",
		clip(r.RemoteAddr), clip(r.Header.Get("X-Forwarded-For")), clip(r.UserAgent()))
}

// familyID names a refresh-token chain without storing anything new: every
// token in a chain carries the same client and ConnectedAt (rotation copies
// it), so the digest of the two is the same for the whole chain and survives
// restarts. Authorizing the same client again starts a new chain. It is "-"
// when connectedAt is unknown.
func familyID(clientID string, connectedAt time.Time) string {
	if connectedAt.IsZero() {
		return "-"
	}
	return digest(clientID + "|" + connectedAt.UTC().Format(time.RFC3339Nano))
}

// connectedAtOf is when the chain rt belongs to was first authorized. Tokens
// from a token file written before ConnectedAt existed decode it as zero; they
// fall back to the client's registration time, which is also what rotation
// carries forward, so such a token and its successors share one family. c may
// be nil (the client is gone), in which case the result can be zero.
func connectedAtOf(rt *refreshToken, c *client) time.Time {
	if !rt.ConnectedAt.IsZero() {
		return rt.ConnectedAt
	}
	if c != nil {
		return c.CreatedAt
	}
	return time.Time{}
}

// msSince is the whole milliseconds from t to now, or "-" when t is unknown.
func msSince(t, now time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return strconv.FormatInt(now.Sub(t).Milliseconds(), 10)
}
