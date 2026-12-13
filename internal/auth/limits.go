package auth

import (
	"math"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Limits on what an unauthenticated caller can make the server do. /register
// is open by spec and /login and /authorize are where the passphrase can be
// guessed, so each is bounded here.
//
// The two rate limits are global, not per caller: behind a proxy every request
// has the proxy's address, and X-Forwarded-For can be forged. The price is
// that a flood can make the owner wait too. Both are in memory only, so a
// restart refills them.
const (
	maxRegisterBytes = 16 << 10 // whole /register body
	maxOAuthForm     = 64 << 10 // /login, /authorize and /token bodies

	maxRedirectURIs   = 10
	maxRedirectURILen = 2048
	maxClientNameLen  = 256
	maxAuthMethodLen  = 64

	// maxClients caps stored registrations; see makeRoomForClientLocked.
	maxClients = 200

	registerBurst = 30
	registerEvery = 10 * time.Second

	passphraseBurst = 10
	passphraseEvery = 30 * time.Second
)

// limiter is a token bucket: it holds up to burst tokens and regains one every
// interval.
type limiter struct {
	mu     sync.Mutex
	burst  float64
	every  time.Duration
	tokens float64
	last   time.Time
	now    func() time.Time // replaced by tests
}

func newLimiter(burst int, every time.Duration) *limiter {
	return &limiter{burst: float64(burst), every: every, tokens: float64(burst), now: time.Now}
}

// take spends one token. When none is left it reports how long until there is
// one.
func (l *limiter) take() (ok bool, wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if !l.last.IsZero() {
		l.tokens = math.Min(l.burst, l.tokens+float64(now.Sub(l.last))/float64(l.every))
	}
	l.last = now
	if l.tokens < 1 {
		return false, time.Duration((1 - l.tokens) * float64(l.every))
	}
	l.tokens--
	return true, 0
}

// refund returns a token taken for something that turned out not to count.
func (l *limiter) refund() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tokens = math.Min(l.burst, l.tokens+1)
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
