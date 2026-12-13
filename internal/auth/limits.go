package auth

import (
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits on what an unauthenticated caller can make the server do. /register
// is open by spec and /login and /authorize are where the passphrase can be
// guessed, so each is bounded here.
//
// Each rate limit is kept per caller address (see clientKey), with a looser
// limit shared by all callers as a backstop against a spread of addresses. All
// of it is in memory only, so a restart refills it.
const (
	maxRegisterBytes = 16 << 10 // whole /register body
	maxOAuthForm     = 64 << 10 // /login, /authorize and /token bodies

	maxRedirectURIs   = 10
	maxRedirectURILen = 2048
	maxClientNameLen  = 256
	maxAuthMethodLen  = 64

	// maxClients caps stored registrations; see makeRoomForClientLocked.
	maxClients = 200

	// The shared limits, and the tighter ones for one caller address.
	registerBurst      = 30
	registerEvery      = 10 * time.Second
	registerPerIPBurst = 5
	registerPerIPEvery = 5 * time.Minute

	passphraseBurst      = 10
	passphraseEvery      = 30 * time.Second
	passphrasePerIPBurst = 5
	passphrasePerIPEvery = 5 * time.Minute

	// maxLimiterKeys bounds the addresses one limiter remembers.
	maxLimiterKeys = 1024
)

// bucket is a token bucket: it holds up to burst tokens and regains one every
// interval.
type bucket struct {
	tokens float64
	last   time.Time
}

type rate struct {
	burst int
	every time.Duration
}

func (r rate) full(now time.Time) *bucket {
	return &bucket{tokens: float64(r.burst), last: now}
}

func (r rate) refill(b *bucket, now time.Time) {
	b.tokens = math.Min(float64(r.burst), b.tokens+float64(now.Sub(b.last))/float64(r.every))
	b.last = now
}

// wait is how long until b holds a whole token, zero if it does already.
func (r rate) wait(b *bucket) time.Duration {
	return max(0, time.Duration((1-b.tokens)*float64(r.every)))
}

// limiter is a bucket per key plus one shared by all keys. A call spends from
// both or, when either is empty, from neither: a caller over its own limit
// cannot drain the shared one.
//
// A key is only stored once it has spent a token, so new keys arrive no faster
// than the shared bucket allows, and a bucket that has refilled is forgotten.
type limiter struct {
	mu            sync.Mutex
	shared, perIP rate
	all           *bucket
	keys          map[string]*bucket
	now           func() time.Time // replaced by tests
}

func newLimiter(shared, perIP rate) *limiter {
	return &limiter{shared: shared, perIP: perIP, keys: make(map[string]*bucket), now: time.Now}
}

// take spends one token for key. When it cannot, it reports how long until it
// can.
func (l *limiter) take(key string) (ok bool, wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.all == nil {
		l.all = l.shared.full(now)
	}
	l.shared.refill(l.all, now)
	b := l.keys[key]
	known := b != nil
	if !known {
		b = l.perIP.full(now)
	}
	l.perIP.refill(b, now)
	if wait = max(l.shared.wait(l.all), l.perIP.wait(b)); wait > 0 {
		return false, wait
	}
	l.all.tokens--
	b.tokens--
	if !known {
		l.makeRoomForKeyLocked(now)
		l.keys[key] = b
	}
	return true, 0
}

// refund returns a token taken for something that turned out not to count.
func (l *limiter) refund(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.all != nil {
		l.all.tokens = math.Min(float64(l.shared.burst), l.all.tokens+1)
	}
	if b := l.keys[key]; b != nil {
		b.tokens++
		if b.tokens >= float64(l.perIP.burst) {
			delete(l.keys, key)
		}
	}
}

// makeRoomForKeyLocked forgets refilled buckets, which hold nothing a new one
// would not, and if the map is still full, the bucket closest to refilled.
func (l *limiter) makeRoomForKeyLocked(now time.Time) {
	fullest := ""
	for key, b := range l.keys {
		l.perIP.refill(b, now)
		if b.tokens >= float64(l.perIP.burst) {
			delete(l.keys, key)
		} else if fullest == "" || b.tokens > l.keys[fullest].tokens {
			fullest = key
		}
	}
	if len(l.keys) >= maxLimiterKeys {
		delete(l.keys, fullest)
	}
}

// clientKey is the address the per-caller limits count r against. Each proxy
// appends the address it was reached from to X-Forwarded-For, so with hops
// proxy entries of our own at the right, the one before them is the address
// that reached the first of those proxies, and a caller cannot forge it.
// Anything further left is whatever the caller sent. A negative hops ignores
// the header, for a server that callers reach directly.
//
// The TCP peer's address is used when the header has too few entries or that
// entry is not an address. IPv6 addresses are counted by their /64, which one
// host usually has to itself.
func clientKey(r *http.Request, hops int) string {
	if hops >= 0 {
		// All header lines: a proxy may add its own instead of appending.
		entries := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		if i := len(entries) - 1 - hops; i >= 0 {
			if addr, ok := parseEntry(strings.TrimSpace(entries[i])); ok {
				return addrKey(addr)
			}
		}
	}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return addrKey(ap.Addr())
	}
	return r.RemoteAddr
}

// parseEntry reads one X-Forwarded-For entry. Proxies write a bare address, but
// some add a port or put an IPv6 address in brackets.
func parseEntry(s string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr(), true
	}
	if inner, ok := strings.CutPrefix(s, "["); ok {
		if s, ok = strings.CutSuffix(inner, "]"); !ok {
			return netip.Addr{}, false
		}
	}
	addr, err := netip.ParseAddr(s)
	return addr, err == nil
}

func addrKey(addr netip.Addr) string {
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		p, _ := addr.Prefix(64) // cannot fail for an IPv6 address
		return p.String()
	}
	return addr.String()
}

func setRetryAfter(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
}

// makeRoomForClientLocked makes sure one more registration fits under
// maxClients, dropping the least recently registered or authorized clients
// that hold nothing: no unexpired token or code, and no /authorize within
// pruneGrace. Unlike PruneStale it does not spare a new registration, or junk
// registrations could block every new client for pruneGrace. It reports false
// when every registration is in use. The caller must hold s.mu and persists
// the clients afterwards.
func (s *Server) makeRoomForClientLocked(now time.Time) bool {
	if len(s.clients) < maxClients {
		return true
	}
	live := s.liveClientsLocked(now)
	var idle []string
	for id, c := range s.clients {
		if !live[id] && now.Sub(c.LastAuthorizeAt) > pruneGrace {
			idle = append(idle, id)
		}
	}
	need := len(s.clients) - maxClients + 1
	if len(idle) < need {
		return false
	}
	lastActive := func(id string) time.Time {
		c := s.clients[id]
		if c.LastAuthorizeAt.After(c.CreatedAt) {
			return c.LastAuthorizeAt
		}
		return c.CreatedAt
	}
	slices.SortFunc(idle, func(a, b string) int { return lastActive(a).Compare(lastActive(b)) })
	for _, id := range idle[:need] {
		s.removeClientLocked(id)
	}
	return true
}
