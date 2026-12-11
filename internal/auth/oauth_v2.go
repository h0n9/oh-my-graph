// Package auth implements the MCP Authorization spec flow: OAuth 2.1
// Authorization Code + PKCE, RFC 7591 Dynamic Client Registration, and
// RFC 9728 / RFC 8414 discovery metadata. It is single-tenant — there is one
// owner, gated by a shared passphrase entered once per client at /authorize.
// DCR registration is unauthenticated by spec, so the passphrase (not
// registration) is the real access control.
//
// Authorization codes and access tokens are in-memory only and do not
// survive a restart -- by design, since they're short-lived (60s and 1h
// respectively) and cheap to reissue. Refresh tokens are longer-lived (90d)
// and are optionally persisted to disk, AES-256-GCM-encrypted under a key
// derived from Config.OwnerPassphrase (Config.RefreshTokensFile), so a
// restarted process can silently reissue an access token via the
// refresh_token grant instead of forcing every connected client through
// interactive re-authentication. DCR client registrations are similarly
// optionally persisted to disk (Config.ClientsFile) since clients treat
// registration as a durable, one-time bootstrap step and have no way to
// recover from their client_id becoming unknown -- unlike token expiry,
// which they're built to handle gracefully.
//
// Because refresh tokens now survive restarts, "restart the server" is no
// longer a way to revoke a leaked refresh token. Use RevokeClient (the
// Connected Agents page) to revoke one client, or delete
// Config.RefreshTokensFile or rotate Config.OwnerPassphrase to force every
// client to re-authenticate at once.
//
// Refresh tokens are keyed by their SHA-256 hash, not their raw value, in
// both the in-memory map and the persisted file -- defense in depth so a
// leaked file or memory-only leak (core dump, swap, host-level inspection)
// yields hashes, not directly usable credentials. See hashToken's doc
// comment for why no salt/HMAC is needed here.
//
// Refresh tokens rotate on every use, but a used token is not forgotten at
// once. A client whose refresh response was lost (a host cold-waking, a
// timeout) or that raced itself retries with the token it already spent; if
// that were rejected the client would write the whole connection off. So a
// redeemed token is kept, marked superseded, for the replay window
// (Server.replayGrace, DefaultReplayGrace unless configured), and a retry
// inside that window gets the same successor again plus a fresh access token.
//
// To return the same successor without ever storing a raw refresh token, the
// successor is derived rather than random: an HMAC of the redeemed token and
// that token's own random nonce (refreshToken.Nonce), keyed from the token
// file's encryption key (deriveSuccessor). On disk (encrypted) that adds only
// the nonce and the SupersededAt time to each entry; after the window the
// entry, and with it the nonce, is purged on the next save or prune, or
// dropped when the file is loaded. A retry after the window, from another
// client, once the successor has itself been redeemed, or once the successor
// is gone is an ordinary invalid_grant (a revoked client fails client
// authentication first). Every refresh logs its outcome (logRefresh), which is
// how to tell these cases apart.
//
// The trade-off: a refresh token that leaks is honoured for replayGrace after
// the real client has used it, so strict single use is given up. The
// window is short and a copied token cannot walk the chain further than one
// hop. Someone holding a copy of the current token can still keep following
// the chain alongside the legitimate client, as long as each refreshes within
// replayGrace of the other; before this window, the first rotation cut the
// other copy off.
//
// Downgrading to a build without this scheme reads superseded entries as
// current ones: each client's most recently used refresh token, if it is still
// on disk (it stays until a save after its replay window), can become valid
// again until it is used or expires.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

const (
	authCodeTTL    = 60 * time.Second
	accessTokenTTL = time.Hour
	refreshTTL     = 90 * 24 * time.Hour

	// sessionTTL is long on purpose: as long as the process stays up, the
	// owner should only ever be asked for the passphrase once. In practice
	// what actually forces re-auth is a process restart (e.g. a Sprites
	// cold-wake), which wipes sessions along with everything else in this
	// package's in-memory stores — not this TTL.
	sessionTTL        = 90 * 24 * time.Hour
	sessionCookieName = "omg_session"

	// DefaultReplayGrace is how long, by default, a refresh token that has
	// already been redeemed stays recognisable (Server.replayGrace). A client
	// whose refresh response was lost (a host cold-waking, a timeout) or that
	// raced itself retries with the token it already used; inside this window
	// that retry is answered instead of being rejected, which would make the
	// client treat the whole connection as dead. Past it a retry is refused,
	// and the token is purged at the next save or prune, or on load.
	DefaultReplayGrace = 3 * time.Minute

	// MaxReplayGrace caps Config.ReplayGrace. The window is also how long a
	// leaked, already-used refresh token keeps working, so it stays short.
	MaxReplayGrace = 15 * time.Minute

	// replayPersistEvery is the least a replay must advance a token's
	// LastUsedAt for the replay to rewrite the token file. With a window
	// shorter than this a replay practically never saves it, which is
	// harmless: the drift is less than the window and the next save writes it.
	replayPersistEvery = time.Minute
)

type Config struct {
	Issuer            string // public base URL, e.g. https://oh-my-graph-h0n9.sprites.app
	OwnerPassphrase   string
	ClientsFile       string // optional; persists DCR client registrations across restarts
	RefreshTokensFile string // optional; persists refresh tokens (AES-256-GCM encrypted) across restarts

	// ReplayGrace is how long a refresh token that was already redeemed can be
	// retried (see DefaultReplayGrace). Zero means DefaultReplayGrace, a
	// negative value turns retries off (a redeemed token is refused at once),
	// and anything above MaxReplayGrace is capped to it. A value typed by a
	// user, where 0 means "off", goes through ReplayGraceFromUser instead.
	ReplayGrace time.Duration
}

// ReplayGraceFromUser converts a retry window typed by a user, where 0 means
// "retries off", into a Config.ReplayGrace value. It rejects negative values
// and anything above MaxReplayGrace rather than capping them.
func ReplayGraceFromUser(d time.Duration) (time.Duration, error) {
	switch {
	case d < 0:
		return 0, fmt.Errorf("retry window %s must not be negative", d)
	case d > MaxReplayGrace:
		return 0, fmt.Errorf("retry window %s is above the maximum of %s", d, MaxReplayGrace)
	case d == 0:
		return -1, nil // Config spells "off" as a negative value
	}
	return d, nil
}

type client struct {
	ID                      string
	Secret                  string // empty for public clients (token_endpoint_auth_method=none)
	Name                    string
	RedirectURIs            []string
	TokenEndpointAuthMethod string
	CreatedAt               time.Time

	// LastAuthorizeAt is when /authorize last validated this client. It lets
	// PruneStale leave alone a client whose owner has the authorize form open
	// but hasn't submitted it yet. It is stamped in memory only (the route is
	// unauthenticated, so it must never trigger a disk write) and reaches disk
	// with the next persist that happens anyway. Any /authorize request for a
	// known client_id stamps it, even one with otherwise invalid parameters;
	// that only delays pruning a registration and is harmless. Absent in older
	// oauth-clients.json files, which decode it as zero, so no format bump.
	LastAuthorizeAt time.Time
}

type authCode struct {
	ClientID            string
	RedirectURI         string
	CodeChallenge       string
	CodeChallengeMethod string
	Scope               string
	ExpiresAt           time.Time
}

type accessToken struct {
	ClientID  string
	Scope     string
	ExpiresAt time.Time

	// Where the token came from, for log lines only. Access tokens are never
	// persisted, so these live in memory and change no file format. Family is
	// the chain id (familyID) and RefreshHash the full SHA-256 of the refresh
	// token issued with it; RefreshHash is never logged, only digestOfHash of
	// it. The two flags make the first-use lines print once per token.
	Family              string
	RefreshHash         string
	IssuedAt            time.Time
	firstUseLogged      bool
	afterRotationLogged bool
}

type refreshToken struct {
	ClientID  string
	Scope     string
	ExpiresAt time.Time

	// Connection metadata for the Connected Agents page. These fields were
	// added after refresh tokens were first persisted, so tokens loaded from
	// an older file decode them as zero times ("unknown"); the file format
	// (and refreshTokensAAD) is unchanged because adding JSON fields is
	// backward compatible.
	//
	// ConnectedAt is when the client was originally authorized and is carried
	// across rotation; IssuedAt is when this particular token was issued;
	// LastUsedAt is when this token (or its predecessor) last redeemed a grant.
	ConnectedAt time.Time
	IssuedAt    time.Time
	LastUsedAt  time.Time

	// SupersededAt is when this token was redeemed and replaced by its
	// successor; zero while it is still the client's current token. A
	// superseded token is kept only for replayGrace (see there) and is never
	// counted as a live credential. Absent in older token files, which decode
	// it as zero, so every loaded token is current and no format bump is needed.
	SupersededAt time.Time

	// Nonce is random per token and feeds deriveSuccessor when this token is
	// redeemed, so a successor cannot be computed from the raw token alone. It
	// lives only as long as this entry. Empty on tokens from older files, which
	// simply derive with an empty nonce.
	Nonce string
}

// superseded reports whether the token has been redeemed and replaced.
func (rt *refreshToken) superseded() bool { return !rt.SupersededAt.IsZero() }

// retired reports whether the token was superseded long enough ago that its
// replay window is over and it should be forgotten.
func (rt *refreshToken) retired(now time.Time, grace time.Duration) bool {
	// With no window at all, retired at once: comparing times would depend on
	// the clock having ticked between marking and purging.
	return rt.superseded() && (grace <= 0 || now.After(rt.SupersededAt.Add(grace)))
}

// purgeRetiredLocked drops superseded tokens whose replay window has passed.
// The caller must hold s.mu. It returns how many it dropped. It runs on every
// persist (grants, refreshes and replays that save, and revokes) and from
// PruneStale; loading the token file drops the same entries itself. It never
// runs on read paths, so listing connections never changes state. Until the
// next save or prune, retired entries (and their nonces) stay in memory and on
// disk, but they are never accepted: see retired.
func (s *Server) purgeRetiredLocked(now time.Time) int {
	n := 0
	for hash, rt := range s.refreshTokens {
		if rt.retired(now, s.replayGrace) {
			delete(s.refreshTokens, hash)
			n++
		}
	}
	return n
}

type Server struct {
	issuer               string
	ownerPassphrase      string
	clientsFile          string
	refreshTokensFile    string
	authorizeTmpl        *template.Template
	authorizeSuccessTmpl *template.Template
	loginTmpl            *template.Template

	mu            sync.Mutex
	clients       map[string]*client
	codes         map[string]*authCode
	tokens        map[string]*accessToken
	refreshTokens map[string]*refreshToken
	sessions      map[string]time.Time // session ID -> expiry

	// lastSeen records, per client, when a valid access token was last
	// presented to RequireBearer. It is in-memory only: never persisted from
	// the request path (that would do disk I/O under mu on every MCP call), so
	// after a restart last-used is only accurate to about one access-token TTL.
	lastSeen map[string]time.Time

	// encKey and encSalt are derived once (in loadRefreshTokens, called from
	// NewServer) and never mutated afterward, so they're safe to read from
	// persistRefreshTokens without holding mu.
	encKey  []byte
	encSalt []byte

	// successorKey keys deriveSuccessor. It is derived from encKey once in
	// NewServer and never mutated afterward. Without an encKey (no token file,
	// or key setup failed) it is random, which is fine: refresh tokens then
	// die with the process anyway, so a successor never has to be re-derived
	// after a restart. It is nil only if even that failed.
	successorKey []byte

	// replayGrace is how long a redeemed refresh token can still be retried;
	// see DefaultReplayGrace. Set once in NewServer from Config.ReplayGrace.
	replayGrace time.Duration
}

func NewServer(cfg Config) *Server {
	s := &Server{
		issuer:               strings.TrimRight(cfg.Issuer, "/"),
		ownerPassphrase:      cfg.OwnerPassphrase,
		clientsFile:          cfg.ClientsFile,
		refreshTokensFile:    cfg.RefreshTokensFile,
		authorizeTmpl:        template.Must(template.New("authorize").Parse(authorizeHTML)),
		authorizeSuccessTmpl: template.Must(template.New("authorize-success").Parse(authorizeSuccessHTML)),
		loginTmpl:            template.Must(template.New("login").Parse(loginHTML)),
		clients:              make(map[string]*client),
		codes:                make(map[string]*authCode),
		tokens:               make(map[string]*accessToken),
		refreshTokens:        make(map[string]*refreshToken),
		sessions:             make(map[string]time.Time),
		lastSeen:             make(map[string]time.Time),
		replayGrace:          replayGraceFor(cfg.ReplayGrace),
	}
	s.loadClients()
	warned := s.loadRefreshTokens() // true if it already warned about the file
	if s.replayGrace > 0 {
		log.Printf("oh-my-graph/auth: refresh retry window: %s", s.replayGrace)
	} else {
		log.Printf("oh-my-graph/auth: refresh retry window: off (a used refresh token is refused at once)")
	}
	if s.refreshTokensFile != "" && len(s.clients) > 0 && len(s.refreshTokens) == 0 && !warned {
		// The usual signature of a wiped or unreadable token file: clients are
		// registered (their ids survive) but hold no usable refresh token, so
		// each of them is about to fail its next refresh.
		log.Printf("oh-my-graph/auth: WARNING: %d client registration(s) but no refresh tokens loaded (token file wiped or unreadable, every token expired, or no client ever finished authorizing): any connected client must authorize again", len(s.clients))
	}
	if s.encKey != nil {
		if key, err := deriveSuccessorKey(s.encKey); err != nil {
			log.Printf("oh-my-graph/auth: successor key unavailable, refresh retries will not be answered: %v", err)
		} else {
			s.successorKey = key
		}
	} else {
		key := make([]byte, 32)
		if _, err := readRandom(key); err != nil {
			// Without a key, refreshes still work but hand out random
			// successors, so a retried refresh cannot be answered.
			log.Printf("oh-my-graph/auth: successor key unavailable, refresh retries will not be answered: %v", err)
		} else {
			s.successorKey = key
		}
	}
	return s
}

// replayGraceFor turns Config.ReplayGrace into the window the server uses:
// zero is the default, negative is no window at all, and a value above
// MaxReplayGrace is capped.
func replayGraceFor(configured time.Duration) time.Duration {
	switch {
	case configured == 0:
		return DefaultReplayGrace
	case configured < 0:
		return 0
	case configured > MaxReplayGrace:
		return MaxReplayGrace
	}
	return configured
}

// loadClients best-effort restores DCR client registrations from disk so a
// restart doesn't orphan already-connected clients (see package doc). A
// missing or unreadable file just starts with an empty registry -- this is a
// convenience cache, not a source of truth clients can't function without.
func (s *Server) loadClients() {
	if s.clientsFile == "" {
		return
	}
	data, err := os.ReadFile(s.clientsFile)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("oh-my-graph/auth: loadClients: %v", err)
		}
		return
	}
	var clients map[string]*client
	if err := json.Unmarshal(data, &clients); err != nil {
		log.Printf("oh-my-graph/auth: loadClients: parse %s: %v", s.clientsFile, err)
		return
	}
	s.clients = clients
	log.Printf("oh-my-graph/auth: loaded %d client registration(s) from %s", len(clients), s.clientsFile)
}

// writeFileAtomic writes data to path via a temp file + rename so readers
// never observe a partially written file. The temp file is fsynced before the
// rename (and the directory afterwards, best-effort) so a crash can't leave a
// renamed-but-empty file, and it is removed if any step fails.
func writeFileAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("write: %w", err)
	}
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write: %w", err)
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync: %w", err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	if err = os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	if d, derr := os.Open(dir); derr == nil {
		d.Sync() // best-effort: not supported on every platform/filesystem
		d.Close()
	}
	return nil
}

// persistClients writes the current client registry to disk and returns any
// error. Grant and registration paths treat it as best-effort (log and carry
// on: the in-memory registry stays authoritative for this process), while
// revoke/prune surface the error so a revocation never silently fails to
// reach disk.
//
// It holds s.mu for the entire marshal+write, like persistRefreshTokens, so a
// concurrent /register or revoke can't have its newer snapshot overwritten on
// disk by an older one (which could resurrect a removed client).
//
// It must NOT be called with s.mu already held (sync.Mutex is not reentrant).
// The file write (including fsync) happens under the lock on purpose; do not
// release it early to recover latency, that reintroduces the stale-snapshot race.
func (s *Server) persistClients() error {
	if s.clientsFile == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := json.MarshalIndent(s.clients, "", "  ")
	if err != nil {
		return fmt.Errorf("persistClients: marshal: %w", err)
	}
	if err := writeFileAtomic(s.clientsFile, data); err != nil {
		return fmt.Errorf("persistClients: %w", err)
	}
	return nil
}

// errNoEncryptionKey is returned by persistRefreshTokens when a refresh-token
// file is configured but no encryption key could be established, so nothing
// was written.
var errNoEncryptionKey = errors.New("persistRefreshTokens: no encryption key available, refresh tokens not persisted")

// refreshTokensAAD binds the encrypted refresh-tokens file to its purpose
// and format version, so it can never be silently misinterpreted as some
// other ciphertext (and gives a natural place to bump on a future format
// change: change the string, old files simply fail to decrypt like any
// other corruption).
var refreshTokensAAD = []byte("oh-my-graph/oauth-refresh-tokens/v1")

// loadRefreshTokens best-effort restores persisted refresh tokens and
// establishes s.encKey/s.encSalt for this process's lifetime -- derived
// once here (expensive, by design) and reused by every later
// persistRefreshTokens call rather than re-derived per write. A missing
// file, corrupt file, or wrong/rotated passphrase (GCM auth-tag failure)
// all just log and leave the server with an empty refreshTokens map and a
// freshly generated salt/key for future writes -- this is a durability
// optimization, not a source of truth the server can't run without.
// Already-expired entries, and superseded entries whose replay window is over,
// are dropped on load. It reports whether it logged a WARNING about the file,
// so NewServer does not add a second one.
func (s *Server) loadRefreshTokens() (warned bool) {
	if s.refreshTokensFile == "" {
		return false
	}

	var salt []byte
	data, err := os.ReadFile(s.refreshTokensFile)
	switch {
	case err != nil && !os.IsNotExist(err):
		log.Printf("oh-my-graph/auth: loadRefreshTokens: %v", err)
		fallthrough
	case err != nil:
		if os.IsNotExist(err) {
			log.Printf("oh-my-graph/auth: loadRefreshTokens: no token file at %s, starting with no refresh tokens", s.refreshTokensFile)
		}
		if salt, err = newSalt(); err != nil {
			log.Printf("oh-my-graph/auth: loadRefreshTokens: generate salt: %v", err)
			return
		}
	case len(data) < saltSize:
		log.Printf("oh-my-graph/auth: loadRefreshTokens: %s: file too short, starting with no refresh tokens", s.refreshTokensFile)
		if salt, err = newSalt(); err != nil {
			log.Printf("oh-my-graph/auth: loadRefreshTokens: generate salt: %v", err)
			return
		}
	default:
		salt = append([]byte(nil), data[:saltSize]...)
	}

	key, err := deriveKeyFunc(s.ownerPassphrase, salt)
	if err != nil {
		log.Printf("oh-my-graph/auth: loadRefreshTokens: derive key: %v", err)
		return
	}
	s.encSalt = salt
	s.encKey = key

	if len(data) <= saltSize {
		return // missing/too-short file, already logged above -- start with no refresh tokens
	}

	plaintext, err := decryptBlob(key, refreshTokensAAD, data[saltSize:])
	if err != nil {
		// Never log err's details beyond this generic line -- it carries no
		// key material, but keep it that way deliberately (see package doc).
		log.Printf("oh-my-graph/auth: loadRefreshTokens: WARNING: %s: could not decrypt (owner passphrase changed or file corrupted?), starting with no refresh tokens: every connected client must authorize again", s.refreshTokensFile)
		warned = true
		return
	}

	var tokens map[string]*refreshToken
	if err := json.Unmarshal(plaintext, &tokens); err != nil {
		log.Printf("oh-my-graph/auth: loadRefreshTokens: parse: %v", err)
		return
	}

	now := time.Now()
	kept := make(map[string]*refreshToken, len(tokens))
	for tok, rt := range tokens {
		if now.After(rt.ExpiresAt) || rt.retired(now, s.replayGrace) {
			continue
		}
		kept[tok] = rt
	}
	s.refreshTokens = kept
	log.Printf("oh-my-graph/auth: loaded %d refresh token(s) from %s", len(kept), s.refreshTokensFile)
	return false
}

// persistRefreshTokens drops retired refresh tokens, then serializes the
// in-memory refreshTokens map and atomically writes it to disk,
// AES-256-GCM-encrypted under s.encKey.
//
// Like persistClients, this holds s.mu for the *entire* marshal+encrypt+
// write sequence, not just the marshal. Releasing the lock before I/O would
// let two concurrent /token calls' writes land on disk out of order and
// resurrect an already-rotated refresh token. Do not "simplify" this to a
// lock-then-unlock-then-write shape -- that reintroduces the race this
// comment is here to prevent.
//
// It returns any error; see persistClients for who treats that as fatal.
// It must NOT be called with s.mu already held (sync.Mutex is not reentrant).
func (s *Server) persistRefreshTokens() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.persistRefreshTokensLocked()
}

// persistRefreshTokensLocked is persistRefreshTokens for a caller that already
// holds s.mu. Token-issuing paths use it so the mutation and its write to disk
// happen in one critical section: a concurrent request can then never observe
// (and answer from) a token that is not on disk yet -- unless the write
// itself fails, which callers log -- and a restart can never bring back a
// token that was already rotated away.
func (s *Server) persistRefreshTokensLocked() error {
	// Purge first, even with no file configured, so superseded tokens never
	// accumulate in a memory-only server.
	s.purgeRetiredLocked(time.Now())
	return s.writeRefreshTokensLocked()
}

// writeRefreshTokensLocked encrypts and writes the current refreshTokens map
// without purging. The caller must hold s.mu.
func (s *Server) writeRefreshTokensLocked() error {
	if s.refreshTokensFile == "" {
		return nil
	}

	if s.encKey == nil {
		// loadRefreshTokens couldn't establish a key (e.g. salt generation
		// failed) -- nothing safe to encrypt under, so nothing is written.
		// Report it so revoke/prune don't claim success; best-effort callers
		// just log it.
		return errNoEncryptionKey
	}

	plaintext, err := json.Marshal(s.refreshTokens)
	if err != nil {
		return fmt.Errorf("persistRefreshTokens: marshal: %w", err)
	}
	ciphertext, err := encryptBlob(s.encKey, refreshTokensAAD, plaintext)
	if err != nil {
		return fmt.Errorf("persistRefreshTokens: encrypt: %w", err)
	}
	data := make([]byte, 0, len(s.encSalt)+len(ciphertext))
	data = append(data, s.encSalt...)
	data = append(data, ciphertext...)

	if err := writeFileAtomic(s.refreshTokensFile, data); err != nil {
		return fmt.Errorf("persistRefreshTokens: %w", err)
	}
	return nil
}

func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/.well-known/oauth-protected-resource", s.handleProtectedResourceMetadata)
	mux.HandleFunc("/.well-known/oauth-authorization-server", s.handleAuthServerMetadata)
	mux.HandleFunc("/register", s.handleRegister)
	mux.HandleFunc("/authorize", s.handleAuthorize)
	mux.HandleFunc("/token", s.handleToken)
	mux.HandleFunc("/login", s.handleLogin)
}

// RequireBearer wraps next so that requests must carry a valid access token
// issued by this server. On failure it replies 401 with a WWW-Authenticate
// challenge pointing at the protected-resource metadata (RFC 9728), which is
// how MCP clients discover this authorization server in the first place.
func (s *Server) RequireBearer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		authz := r.Header.Get("Authorization")
		if !strings.HasPrefix(authz, prefix) {
			log.Printf("oh-my-graph/auth: bearer: rejected %s %q: missing/malformed Authorization header (%s) %s", r.Method, r.URL.Path, describeAuthz(authz), reqMeta(r))
			s.unauthorized(w)
			return
		}

		tok := strings.TrimPrefix(authz, prefix)
		now := time.Now()
		s.mu.Lock()
		at, ok := s.tokens[tok]
		expired := ok && now.After(at.ExpiresAt)
		// What to log once s.mu is released. Everything is read here, under the
		// lock, so the log lines never touch shared state.
		var use bearerUse
		if ok && !expired {
			// Same critical section as the lookup, and only for a token that is
			// both found and unexpired, so a lookup racing a revoke can't
			// recreate a lastSeen entry for a client that was just removed.
			s.lastSeen[at.ClientID] = now
			use = s.noteBearerUseLocked(at, now)
		}
		known := bearerKnown{ok: ok}
		if ok {
			known = bearerKnown{ok: true, clientID: at.ClientID, family: at.Family, expiredAgo: msSince(at.ExpiresAt, now)}
		}
		s.mu.Unlock()
		if !ok || expired {
			who := ""
			if ok {
				who = fmt.Sprintf(" client_id=%q at=%s family=%s expired_ago_ms=%s", known.clientID, digest(tok), dash(known.family), known.expiredAgo)
			}
			log.Printf("oh-my-graph/auth: bearer: rejected %s %q: token known=%v expired=%v%s %s", r.Method, r.URL.Path, ok, expired, who, reqMeta(r))
			s.unauthorized(w)
			return
		}
		use.print(tok, r)

		next.ServeHTTP(w, r)
	})
}

// bearerKnown is what the rejection line says about a token the server knows.
type bearerKnown struct {
	ok                           bool
	clientID, family, expiredAgo string
}

// bearerUse is what a valid /mcp request adds to the log: which of the two
// once-per-token lines it triggers and their fields. The zero value logs
// nothing.
type bearerUse struct {
	first, afterRotation bool
	clientID, family     string
	refresh              string // digest of the refresh token issued with the access token
	atAge, sinceRotated  string
}

// noteBearerUseLocked decides which use lines a valid request owes and marks
// them done, so each prints once per access token. The caller must hold s.mu.
// A token counts as used after rotation when the refresh token it was issued
// with has been replaced or is gone: the holder of that access token is then
// working from an older state than the newest refresh token.
func (s *Server) noteBearerUseLocked(at *accessToken, now time.Time) bearerUse {
	var u bearerUse
	if at.firstUseLogged && at.afterRotationLogged {
		return u
	}
	rt, found := s.refreshTokens[at.RefreshHash]
	rotated := at.RefreshHash != "" && (!found || rt.superseded())
	if !at.firstUseLogged {
		at.firstUseLogged = true
		u.first = true
	}
	if rotated && !at.afterRotationLogged {
		at.afterRotationLogged = true
		u.afterRotation = true
	}
	if !u.first && !u.afterRotation {
		return u
	}
	u.clientID, u.family = at.ClientID, at.Family
	u.refresh = digestOfHash(at.RefreshHash)
	u.atAge = msSince(at.IssuedAt, now)
	u.sinceRotated = "-"
	if rotated && found {
		u.sinceRotated = msSince(rt.SupersededAt, now)
	}
	return u
}

func (u bearerUse) print(tok string, r *http.Request) {
	if u.first {
		log.Printf("oh-my-graph/auth: bearer: first_use client_id=%q at=%s family=%s refresh=%s at_age_ms=%s %s",
			u.clientID, digest(tok), dash(u.family), u.refresh, u.atAge, reqMeta(r))
	}
	if u.afterRotation {
		log.Printf("oh-my-graph/auth: bearer: used_after_rotation client_id=%q at=%s family=%s refresh=%s since_rotated_ms=%s %s",
			u.clientID, digest(tok), dash(u.family), u.refresh, u.sinceRotated, reqMeta(r))
	}
}

// describeAuthz says what kind of Authorization header was received without
// ever echoing it: a malformed header can be a bare or mis-cased token, which
// must not end up in the logs.
func describeAuthz(h string) string {
	if h == "" {
		return "absent"
	}
	scheme, _, _ := strings.Cut(h, " ")
	switch strings.ToLower(scheme) {
	case "bearer":
		if scheme == "Bearer" {
			return "Bearer scheme without a token"
		}
		return "scheme " + scheme + ", only \"Bearer\" is accepted"
	case "basic":
		return "Basic scheme"
	}
	return fmt.Sprintf("unrecognised scheme, %d bytes", len(h))
}

func (s *Server) unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, s.issuer))
	writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "missing or invalid bearer access token")
}

// RequireOwnerSession gates browser-facing pages (which can't attach a
// Bearer header to a plain navigation) behind a session cookie issued by
// /login. The viz UI has exactly one JS-fetched route (/api/graph); it gets
// a plain 401 so the page's own fetch().catch() handles it, while real page
// navigations get redirected to /login to keep the passphrase prompt as an
// in-app page instead of the browser's native Basic Auth dialog.
func (s *Server) RequireOwnerSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.hasValidSession(r) {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/api/graph" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		nextURL := r.URL.RequestURI()
		if r.Method == http.MethodPost {
			// Return to the list after login. The form must be resubmitted.
			nextURL = "/"
		}
		q := url.Values{"next": {nextURL}}
		http.Redirect(w, r, "/login?"+q.Encode(), http.StatusFound)
	})
}

func (s *Server) hasValidSession(r *http.Request) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	s.mu.Lock()
	expiresAt, ok := s.sessions[c.Value]
	s.mu.Unlock()
	return ok && time.Now().Before(expiresAt)
}

// --- discovery metadata ---

func (s *Server) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":              s.issuer + "/omg-mcp",
		"authorization_servers": []string{s.issuer},
	})
}

func (s *Server) handleAuthServerMetadata(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                s.issuer,
		"authorization_endpoint":                s.issuer + "/authorize",
		"token_endpoint":                        s.issuer + "/token",
		"registration_endpoint":                 s.issuer + "/register",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_basic"},
	})
}

// --- RFC 7591 dynamic client registration ---

type registerRequest struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`

	// RFC 7591 software_id and software_version. Decoded for the log only:
	// they are neither stored nor echoed in the response.
	SoftwareID      string `json:"software_id"`
	SoftwareVersion string `json:"software_version"`
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req registerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		log.Printf("oh-my-graph/auth: register: malformed JSON body: %v", err)
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "malformed JSON body")
		return
	}
	log.Printf("oh-my-graph/auth: register: client_name=%q redirect_uris=%q token_endpoint_auth_method=%q software_id=%q software_version=%q %s",
		req.ClientName, req.RedirectURIs, req.TokenEndpointAuthMethod, clip(req.SoftwareID), clip(req.SoftwareVersion), reqMeta(r))
	if len(req.RedirectURIs) == 0 {
		log.Printf("oh-my-graph/auth: register: rejected: no redirect_uris")
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris is required")
		return
	}
	for _, u := range req.RedirectURIs {
		parsed, err := url.ParseRequestURI(u)
		if err != nil || parsed.Scheme == "" {
			log.Printf("oh-my-graph/auth: register: rejected: invalid redirect_uris entry %q: %v", u, err)
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "invalid redirect_uris entry: "+u)
			return
		}
	}

	authMethod := req.TokenEndpointAuthMethod
	if authMethod == "" {
		authMethod = "none"
	}

	clientID, err := randomToken(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	c := &client{
		ID:                      clientID,
		Name:                    req.ClientName,
		RedirectURIs:            req.RedirectURIs,
		TokenEndpointAuthMethod: authMethod,
		CreatedAt:               time.Now(),
	}

	resp := map[string]any{
		"client_id":                  clientID,
		"client_id_issued_at":        c.CreatedAt.Unix(),
		"client_name":                c.Name,
		"redirect_uris":              c.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": authMethod,
	}

	if authMethod != "none" {
		secret, err := randomToken(32)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		c.Secret = secret
		resp["client_secret"] = secret
		resp["client_secret_expires_at"] = 0
	}

	s.mu.Lock()
	s.clients[clientID] = c
	s.mu.Unlock()
	if err := s.persistClients(); err != nil {
		log.Printf("oh-my-graph/auth: register: %v", err) // best-effort
	}

	log.Printf("oh-my-graph/auth: register: issued client_id=%s auth_method=%s software_id=%q software_version=%q %s",
		clientID, authMethod, clip(req.SoftwareID), clip(req.SoftwareVersion), reqMeta(r))
	writeJSON(w, http.StatusCreated, resp)
}

// --- /authorize ---

const authorizeHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<title>Authorize — oh-my-graph</title>
<style>
  :root {
    --bg:     #ffffff;
    --fg:     #000000;
    --muted:  #666666;
    --border: #dddddd;
    --err:    #b00020;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg:     #111111;
      --fg:     #eeeeee;
      --muted:  #999999;
      --border: #333333;
      --err:    #ff6b6b;
    }
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { height: 100%; }
  body {
    background: var(--bg);
    color: var(--fg);
    font-family: ui-monospace, "SFMono-Regular", Menlo, monospace;
    font-size: 14px;
    display: flex;
    align-items: center;
    justify-content: center;
    /* 100vh alone under-covers a standalone iOS PWA's actual visible area
       (Dynamic Island / home-indicator safe areas), which throws off
       centering in the installed app despite it centering correctly in an
       ordinary browser tab. 100dvh (dynamic viewport height) reflects the
       real visible viewport; the plain 100vh line stays first as a
       fallback for browsers that don't support dvh yet. */
    min-height: 100vh;
    min-height: 100dvh;
    padding: max(24px, env(safe-area-inset-top)) max(24px, env(safe-area-inset-right))
             max(24px, env(safe-area-inset-bottom)) max(24px, env(safe-area-inset-left));
  }
  form { width: 100%; max-width: 300px; }
  h1 {
    font-size: 16px;
    font-weight: 600;
    letter-spacing: -0.3px;
    margin-bottom: 8px;
  }
  .desc { color: var(--muted); font-size: 12px; margin-bottom: 24px; line-height: 1.5; }
  input[type=password] {
    width: 100%;
    padding: 10px 12px;
    font: inherit;
    background: var(--bg);
    color: var(--fg);
    border: 1px solid var(--border);
    border-radius: 6px;
    margin-bottom: 12px;
  }
  input[type=password]:focus { outline: none; border-color: var(--fg); }
  button {
    width: 100%;
    padding: 10px 12px;
    font: inherit;
    font-weight: 600;
    background: var(--fg);
    color: var(--bg);
    border: none;
    border-radius: 6px;
    cursor: pointer;
  }
  button:hover { opacity: 0.85; }
  .err { color: var(--err); font-size: 12px; margin-bottom: 12px; }
</style>
</head>
<body>
<form id="authorize-form" method="POST" action="/authorize">
  <h1>Authorize {{.ClientName}}</h1>
  <p class="desc">Enter the owner passphrase to grant this client access to oh-my-graph.</p>
  {{if .Error}}<p class="err">{{.Error}}</p>{{end}}
  <input type="hidden" name="response_type" value="{{.ResponseType}}">
  <input type="hidden" name="client_id" value="{{.ClientID}}">
  <input type="hidden" name="redirect_uri" value="{{.RedirectURI}}">
  <input type="hidden" name="code_challenge" value="{{.CodeChallenge}}">
  <input type="hidden" name="code_challenge_method" value="{{.CodeChallengeMethod}}">
  <input type="hidden" name="state" value="{{.State}}">
  <input type="hidden" name="scope" value="{{.Scope}}">
  <input type="password" name="passphrase" placeholder="Passphrase" autofocus required>
  <button id="authorize-btn" type="submit">Authorize</button>
</form>
<script>
document.getElementById('authorize-form').addEventListener('submit', function () {
  var btn = document.getElementById('authorize-btn');
  btn.disabled = true;
  btn.textContent = 'Authorizing…';
});
</script>
</body>
</html>`

const authorizeSuccessHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<meta http-equiv="refresh" content="1.5;url={{.RedirectURL}}">
<title>Authorized — oh-my-graph</title>
<style>
  :root {
    --bg:     #ffffff;
    --fg:     #000000;
    --muted:  #666666;
    --border: #dddddd;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg:     #111111;
      --fg:     #eeeeee;
      --muted:  #999999;
      --border: #333333;
    }
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { height: 100%; }
  body {
    background: var(--bg);
    color: var(--fg);
    font-family: ui-monospace, "SFMono-Regular", Menlo, monospace;
    font-size: 14px;
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 100vh;
    min-height: 100dvh;
    padding: max(24px, env(safe-area-inset-top)) max(24px, env(safe-area-inset-right))
             max(24px, env(safe-area-inset-bottom)) max(24px, env(safe-area-inset-left));
  }
  .card { width: 100%; max-width: 300px; }
  h1 {
    font-size: 16px;
    font-weight: 600;
    letter-spacing: -0.3px;
    margin-bottom: 8px;
  }
  .desc { color: var(--muted); font-size: 12px; margin-bottom: 24px; line-height: 1.5; }
  a.btn {
    display: block;
    width: 100%;
    padding: 10px 12px;
    font: inherit;
    font-weight: 600;
    background: var(--fg);
    color: var(--bg);
    border: none;
    border-radius: 6px;
    text-align: center;
    text-decoration: none;
    box-sizing: border-box;
  }
  a.btn:hover { opacity: 0.85; }
</style>
</head>
<body>
<div class="card">
  <h1>Authorization is complete.</h1>
  <p class="desc">You're being redirected back to {{.ClientName}}…</p>
  <a class="btn" href="{{.RedirectURL}}">Continue to {{.ClientName}} →</a>
</div>
</body>
</html>`

type authorizeParams struct {
	ResponseType        string
	ClientID            string
	RedirectURI         string
	CodeChallenge       string
	CodeChallengeMethod string
	State               string
	Scope               string
}

type authorizeView struct {
	authorizeParams
	ClientName string
	Error      string
}

type authorizeSuccessView struct {
	ClientName  string
	RedirectURL string
}

func parseAuthorizeParams(values url.Values) authorizeParams {
	return authorizeParams{
		ResponseType:        values.Get("response_type"),
		ClientID:            values.Get("client_id"),
		RedirectURI:         values.Get("redirect_uri"),
		CodeChallenge:       values.Get("code_challenge"),
		CodeChallengeMethod: values.Get("code_challenge_method"),
		State:               values.Get("state"),
		Scope:               values.Get("scope"),
	}
}

// validateAuthorizeParams reports whether an error must be shown directly
// (unknown client_id or a redirect_uri that doesn't match registration —
// unsafe to redirect to) versus one that's safe to relay back to the client
// via redirect, per RFC 6749 §4.1.2.1.
func (s *Server) validateAuthorizeParams(p authorizeParams) (c *client, mustNotRedirect bool, errCode, errDesc string) {
	s.mu.Lock()
	cl, ok := s.clients[p.ClientID]
	if ok {
		cl.LastAuthorizeAt = time.Now() // in memory only; see client.LastAuthorizeAt
	}
	s.mu.Unlock()
	if !ok {
		return nil, true, "invalid_client", "unknown client_id"
	}

	found := false
	for _, u := range cl.RedirectURIs {
		if u == p.RedirectURI {
			found = true
			break
		}
	}
	if !found {
		return nil, true, "invalid_request", "redirect_uri does not match a registered value"
	}
	if p.ResponseType != "code" {
		return cl, false, "unsupported_response_type", "only response_type=code is supported"
	}
	if p.CodeChallengeMethod != "S256" || p.CodeChallenge == "" {
		return cl, false, "invalid_request", "PKCE with code_challenge_method=S256 is required"
	}
	return cl, false, "", ""
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		p := parseAuthorizeParams(r.URL.Query())
		log.Printf("oh-my-graph/auth: authorize GET: client_id=%q redirect_uri=%q response_type=%q code_challenge_method=%q state=%q", p.ClientID, p.RedirectURI, p.ResponseType, p.CodeChallengeMethod, p.State)
		c, mustNotRedirect, errCode, errDesc := s.validateAuthorizeParams(p)
		if errCode != "" {
			log.Printf("oh-my-graph/auth: authorize GET: rejected client_id=%q: %s (%s) mustNotRedirect=%v", p.ClientID, errCode, errDesc, mustNotRedirect)
			if mustNotRedirect {
				http.Error(w, errDesc, http.StatusBadRequest)
				return
			}
			redirectWithError(w, r, p.RedirectURI, p.State, errCode, errDesc)
			return
		}
		s.renderAuthorizeForm(w, p, c.Name, "")

	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			log.Printf("oh-my-graph/auth: authorize POST: invalid form body: %v", err)
			http.Error(w, "invalid form body", http.StatusBadRequest)
			return
		}
		p := parseAuthorizeParams(r.PostForm)
		log.Printf("oh-my-graph/auth: authorize POST: client_id=%q redirect_uri=%q state=%q", p.ClientID, p.RedirectURI, p.State)
		c, mustNotRedirect, errCode, errDesc := s.validateAuthorizeParams(p)
		if errCode != "" {
			log.Printf("oh-my-graph/auth: authorize POST: rejected client_id=%q: %s (%s) mustNotRedirect=%v", p.ClientID, errCode, errDesc, mustNotRedirect)
			if mustNotRedirect {
				http.Error(w, errDesc, http.StatusBadRequest)
				return
			}
			redirectWithError(w, r, p.RedirectURI, p.State, errCode, errDesc)
			return
		}

		passphrase := r.PostForm.Get("passphrase")
		if subtle.ConstantTimeCompare([]byte(passphrase), []byte(s.ownerPassphrase)) != 1 {
			log.Printf("oh-my-graph/auth: authorize POST: incorrect passphrase for client_id=%s", p.ClientID)
			s.renderAuthorizeForm(w, p, c.Name, "Incorrect passphrase. Try again.")
			return
		}

		code, err := randomToken(24)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		s.mu.Lock()
		s.codes[code] = &authCode{
			ClientID:            p.ClientID,
			RedirectURI:         p.RedirectURI,
			CodeChallenge:       p.CodeChallenge,
			CodeChallengeMethod: p.CodeChallengeMethod,
			Scope:               p.Scope,
			ExpiresAt:           time.Now().Add(authCodeTTL),
		}
		s.mu.Unlock()

		redirectURL, err := url.Parse(p.RedirectURI)
		if err != nil {
			http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
			return
		}
		q := redirectURL.Query()
		q.Set("code", code)
		if p.State != "" {
			q.Set("state", p.State)
		}
		redirectURL.RawQuery = q.Encode()
		log.Printf("oh-my-graph/auth: authorize POST: issued code for client_id=%q (redirect target and code omitted from log)", p.ClientID)
		s.renderAuthorizeSuccess(w, c.Name, redirectURL.String())

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) renderAuthorizeForm(w http.ResponseWriter, p authorizeParams, clientName, formErr string) {
	if clientName == "" {
		clientName = "this client"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	view := authorizeView{authorizeParams: p, ClientName: clientName, Error: formErr}
	if err := s.authorizeTmpl.Execute(w, view); err != nil {
		log.Printf("oh-my-graph: render authorize form: %v", err)
	}
}

func (s *Server) renderAuthorizeSuccess(w http.ResponseWriter, clientName, redirectURL string) {
	if clientName == "" {
		clientName = "this client"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	view := authorizeSuccessView{ClientName: clientName, RedirectURL: redirectURL}
	if err := s.authorizeSuccessTmpl.Execute(w, view); err != nil {
		log.Printf("oh-my-graph: render authorize success: %v", err)
	}
}

func redirectWithError(w http.ResponseWriter, r *http.Request, redirectURI, state, errCode, desc string) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	q := u.Query()
	q.Set("error", errCode)
	q.Set("error_description", desc)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// --- /login ---
//
// A styled in-app passphrase page for the viz UI, replacing the browser's
// native HTTP Basic Auth dialog. Unlike authorizeHTML (a generic
// OAuth-consent-screen look for third-party clients), this is part of the
// product's own UI, so it borrows the actual app's dark/light
// prefers-color-scheme palette and monospace font from index.html/graph.html
// instead of introducing a third, inconsistent style.

const loginHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<title>oh-my-graph</title>
<style>
  :root {
    --bg:     #ffffff;
    --fg:     #000000;
    --muted:  #666666;
    --border: #dddddd;
    --err:    #b00020;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg:     #111111;
      --fg:     #eeeeee;
      --muted:  #999999;
      --border: #333333;
      --err:    #ff6b6b;
    }
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { height: 100%; }
  body {
    background: var(--bg);
    color: var(--fg);
    font-family: ui-monospace, "SFMono-Regular", Menlo, monospace;
    font-size: 14px;
    display: flex;
    align-items: center;
    justify-content: center;
    /* 100vh alone under-covers a standalone iOS PWA's actual visible area
       (Dynamic Island / home-indicator safe areas), which throws off
       centering in the installed app despite it centering correctly in an
       ordinary browser tab. 100dvh (dynamic viewport height) reflects the
       real visible viewport; the plain 100vh line stays first as a
       fallback for browsers that don't support dvh yet. */
    min-height: 100vh;
    min-height: 100dvh;
    padding: max(24px, env(safe-area-inset-top)) max(24px, env(safe-area-inset-right))
             max(24px, env(safe-area-inset-bottom)) max(24px, env(safe-area-inset-left));
  }
  form { width: 100%; max-width: 300px; }
  h1 {
    font-size: 16px;
    font-weight: 600;
    letter-spacing: -0.3px;
    margin-bottom: 24px;
  }
  input[type=password] {
    width: 100%;
    padding: 10px 12px;
    font: inherit;
    background: var(--bg);
    color: var(--fg);
    border: 1px solid var(--border);
    border-radius: 6px;
    margin-bottom: 12px;
  }
  input[type=password]:focus { outline: none; border-color: var(--fg); }
  button {
    width: 100%;
    padding: 10px 12px;
    font: inherit;
    font-weight: 600;
    background: var(--fg);
    color: var(--bg);
    border: none;
    border-radius: 6px;
    cursor: pointer;
  }
  button:hover { opacity: 0.85; }
  .err { color: var(--err); font-size: 12px; margin-bottom: 12px; }
</style>
</head>
<body>
<form method="POST" action="/login">
  <h1>oh-my-graph</h1>
  {{if .Error}}<p class="err">{{.Error}}</p>{{end}}
  <input type="hidden" name="next" value="{{.Next}}">
  <input type="password" name="passphrase" placeholder="Passphrase" autofocus required>
  <button type="submit">Log in</button>
</form>
</body>
</html>`

type loginView struct {
	Next  string
	Error string
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		next := sanitizeNext(r.URL.Query().Get("next"))
		s.renderLoginForm(w, next, "")

	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			log.Printf("oh-my-graph/auth: login POST: invalid form body: %v", err)
			http.Error(w, "invalid form body", http.StatusBadRequest)
			return
		}
		next := sanitizeNext(r.PostForm.Get("next"))

		passphrase := r.PostForm.Get("passphrase")
		if subtle.ConstantTimeCompare([]byte(passphrase), []byte(s.ownerPassphrase)) != 1 {
			log.Printf("oh-my-graph/auth: login POST: incorrect passphrase")
			s.renderLoginForm(w, next, "Incorrect passphrase. Try again.")
			return
		}

		sessionID, err := randomToken(32)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		expiresAt := time.Now().Add(sessionTTL)
		s.mu.Lock()
		s.sessions[sessionID] = expiresAt
		s.mu.Unlock()

		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    sessionID,
			Path:     "/",
			Expires:  expiresAt,
			MaxAge:   int(sessionTTL.Seconds()),
			HttpOnly: true,
			Secure:   strings.HasPrefix(s.issuer, "https://"),
			SameSite: http.SameSiteLaxMode,
		})
		log.Printf("oh-my-graph/auth: login POST: session issued, redirecting to %q", next)
		http.Redirect(w, r, next, http.StatusSeeOther)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) renderLoginForm(w http.ResponseWriter, next, formErr string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	view := loginView{Next: next, Error: formErr}
	if err := s.loginTmpl.Execute(w, view); err != nil {
		log.Printf("oh-my-graph: render login form: %v", err)
	}
}

// sanitizeNext guards against open redirects: only an on-site relative path
// is allowed through (a leading "/" that isn't "//", which browsers treat
// as protocol-relative to an attacker-controlled host); anything else falls
// back to "/". Backslashes are normalized to "/" before the check, since
// some browsers treat a leading "\" like "/" when resolving a relative URL
// (e.g. "/\evil.com" behaving like "//evil.com"), which would otherwise
// slip past a naive single-slash check.
func sanitizeNext(next string) string {
	normalized := strings.ReplaceAll(next, "\\", "/")
	if normalized == "" || normalized[0] != '/' || strings.HasPrefix(normalized, "//") {
		return "/"
	}
	return next
}

// --- /token ---

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		log.Printf("oh-my-graph/auth: token: malformed form body: %v", err)
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}

	grantType := r.PostForm.Get("grant_type")
	log.Printf("oh-my-graph/auth: token: grant_type=%q client_id=%q", grantType, r.PostForm.Get("client_id"))
	switch grantType {
	case "authorization_code":
		s.handleAuthorizationCodeGrant(w, r)
	case "refresh_token":
		s.handleRefreshTokenGrant(w, r)
	default:
		log.Printf("oh-my-graph/auth: token: unsupported grant_type=%q", grantType)
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "supported grant types: authorization_code, refresh_token")
	}
}

// authenticateClient supports both confidential-client auth styles advertised
// in discovery metadata: client_secret_basic (RFC 6749 §2.3.1 -- client_id and
// client_secret as HTTP Basic Auth credentials on the request, NOT form
// fields) and client_secret_post (client_secret as a form field). Basic Auth
// takes precedence when present.
func (s *Server) authenticateClient(r *http.Request, form url.Values) (*client, string, string) {
	clientID := form.Get("client_id")
	var secret string
	var haveSecret bool
	if basicUser, basicPass, ok := r.BasicAuth(); ok {
		clientID = basicUser
		secret = basicPass
		haveSecret = true
	} else if v := form.Get("client_secret"); v != "" {
		secret = v
		haveSecret = true
	}

	c, ok := s.lookupClient(clientID)
	if !ok {
		return nil, "invalid_client", "unknown client_id"
	}
	if c.TokenEndpointAuthMethod != "none" {
		if !haveSecret || subtle.ConstantTimeCompare([]byte(secret), []byte(c.Secret)) != 1 {
			return nil, "invalid_client", "client authentication failed"
		}
	}
	return c, "", ""
}

func (s *Server) lookupClient(id string) (*client, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[id]
	return c, ok
}

func (s *Server) handleAuthorizationCodeGrant(w http.ResponseWriter, r *http.Request) {
	form := r.PostForm
	c, errCode, desc := s.authenticateClient(r, form)
	if errCode != "" {
		log.Printf("oh-my-graph/auth: token authorization_code: client auth failed for client_id=%q: %s", form.Get("client_id"), desc)
		writeOAuthError(w, http.StatusUnauthorized, errCode, desc)
		return
	}

	code := form.Get("code")
	s.mu.Lock()
	ac, ok := s.codes[code]
	if ok {
		delete(s.codes, code) // single-use: consume on first presentation regardless of outcome
	}
	s.mu.Unlock()

	if !ok || time.Now().After(ac.ExpiresAt) {
		log.Printf("oh-my-graph/auth: token authorization_code: code invalid or expired for client_id=%s (known=%v)", c.ID, ok)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid or expired")
		return
	}
	if ac.ClientID != c.ID || ac.RedirectURI != form.Get("redirect_uri") {
		log.Printf("oh-my-graph/auth: token authorization_code: mismatch: code.client_id=%s got=%s code.redirect_uri=%q got=%q", ac.ClientID, c.ID, ac.RedirectURI, form.Get("redirect_uri"))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id or redirect_uri mismatch")
		return
	}

	verifier := form.Get("code_verifier")
	if verifier == "" || oauth2.S256ChallengeFromVerifier(verifier) != ac.CodeChallenge {
		log.Printf("oh-my-graph/auth: token authorization_code: PKCE verification failed for client_id=%s (verifier present=%v)", c.ID, verifier != "")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}

	// issueTokenPair has already answered the client. Logging here, inside the
	// handler, still precedes the client's next request: the small response is
	// only flushed when the handler returns.
	if family, pair, ok := s.issueTokenPair(w, c.ID, ac.Scope); ok {
		// This line starts the refresh chain in the log: refresh= is generation
		// 0, and each refresh: line's successor= extends it. Logging only after
		// the pair is stored means a client that vanished meanwhile gets no
		// success line.
		log.Printf("oh-my-graph/auth: token authorization_code: success for client_id=%s family=%s refresh=%s at=%s %s",
			c.ID, family, digest(pair.refresh), digest(pair.access), reqMeta(r))
	}
}

// refreshLog is one refresh request's log line. The handler fills in what it
// knows while it holds s.mu and prints after releasing it. A field left empty
// is logged as "-".
//
// Only short digests of tokens are logged (enough to correlate a retry with
// its first attempt, and to chain each request's successor to the next
// request's token), never the tokens. duration includes lock wait and the
// write to disk, so a large value points at a slow disk or lock contention,
// for example right after the host wakes.
type refreshLog struct {
	clientID   string
	outcome    string
	rawRefresh string
	start      time.Time
	status     int

	family         string // chain id of the presented token, "-" if unknown
	successor      string // digest of the refresh token returned (or that a retry would return)
	tokenAge       string // ms since the presented token was issued
	sinceRotated   string // ms since the presented token was replaced, "-" if it was not
	successorState string // new, current, redeemed, missing or -
	at             string // digest of the access token returned
	tokenClient    string // owner of the presented token, only for client_mismatch
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// print writes the line. The first four fields and their order are the ones
// earlier versions logged; new fields only follow them.
func (ev refreshLog) print(r *http.Request) {
	tok := "none" // no refresh_token in the request
	if ev.rawRefresh != "" {
		tok = hashToken(ev.rawRefresh)[:8]
	}
	extra := ""
	if ev.tokenClient != "" {
		extra = fmt.Sprintf(" token_client=%q", ev.tokenClient)
	}
	log.Printf("oh-my-graph/auth: refresh: client_id=%q outcome=%s token=%s duration=%s family=%s successor=%s token_age_ms=%s since_rotated_ms=%s successor_state=%s at=%s status=%d%s %s",
		ev.clientID, ev.outcome, tok, time.Since(ev.start).Round(time.Millisecond),
		dash(ev.family), dash(ev.successor), dash(ev.tokenAge), dash(ev.sinceRotated), dash(ev.successorState), dash(ev.at), ev.status, extra, reqMeta(r))
}

// logWriteFailed records that the response to an otherwise successful refresh
// could not be written. It only catches errors visible when the body is
// written (a connection already gone), not a client that received the tokens
// and then failed to save them.
func logWriteFailed(clientID, outcome string, err error) {
	log.Printf("oh-my-graph/auth: refresh: write_failed client_id=%q outcome=%s err=%q", clientID, outcome, clip(err.Error()))
}

func (s *Server) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	form := r.PostForm
	rawRefresh := form.Get("refresh_token")
	c, errCode, desc := s.authenticateClient(r, form)
	if errCode != "" {
		claimed := form.Get("client_id")
		if user, _, ok := r.BasicAuth(); ok {
			claimed = user // confidential clients identify themselves via HTTP Basic
		}
		refreshLog{clientID: claimed, outcome: "client_auth_failed", rawRefresh: rawRefresh, start: start, status: http.StatusUnauthorized}.print(r)
		writeOAuthError(w, http.StatusUnauthorized, errCode, desc)
		return
	}

	// Everything that can fail without touching state happens first: the new
	// pair is generated before the lock, and the presented token is validated
	// (client match included) before anything is changed. A rejected request
	// must leave the presented token exactly as it was.
	pair, err := newTokenPair()
	if err != nil {
		refreshLog{clientID: c.ID, outcome: "internal_error", rawRefresh: rawRefresh, start: start, status: http.StatusInternalServerError}.print(r)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	rtHash := hashToken(rawRefresh)
	s.mu.Lock()
	now := time.Now()
	old, ok := s.refreshTokens[rtHash]
	ev := refreshLog{clientID: c.ID, rawRefresh: rawRefresh, start: start, status: http.StatusBadRequest}
	if ok {
		// Describe the presented token itself, even if it belongs to another
		// client: its chain is what a log reader wants to follow.
		ev.family = familyID(old.ClientID, connectedAtOf(old, s.clients[old.ClientID]))
		ev.tokenAge = msSince(old.IssuedAt, now)
		ev.sinceRotated = msSince(old.SupersededAt, now)
	}
	if !ok || old.ClientID != c.ID || now.After(old.ExpiresAt) {
		ev.outcome = "unknown_token"
		switch {
		case ok && old.ClientID != c.ID:
			ev.outcome = "client_mismatch"
			ev.tokenClient = old.ClientID
		case ok:
			ev.outcome = "expired"
		}
		s.mu.Unlock()
		ev.print(r)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh_token is invalid, expired, or was issued to a different client")
		return
	}

	// The successor is a pure function of the presented token, so redeeming it
	// twice yields the same refresh token. Without a key (see successorKey) it
	// stays the random one from newTokenPair.
	if s.successorKey != nil {
		pair.refresh = deriveSuccessor(s.successorKey, rawRefresh, old.Nonce)
	}

	if old.superseded() {
		// A retry of a refresh that already succeeded: the client most likely
		// never got the response, or raced itself. Answer it with the same
		// successor instead of failing, so the connection is not written off.
		s.replayRefreshLocked(w, c, old, pair, ev, r)
		return
	}

	// Carry the original connection time across rotation. Tokens persisted
	// before ConnectedAt existed decode it as zero; fall back to the client's
	// registration time rather than staying "unknown" forever. connectedAt is
	// non-zero here (a zero value would be treated as a first grant and reset
	// the original connection time).
	connectedAt := connectedAtOf(old, c)
	// Mint the successor before retiring the old token: if the client was
	// revoked since it was authenticated, nothing has changed yet.
	// Defensive: removeClientLocked deletes a client's refresh tokens under the
	// same lock as its registration, so a token that matched above implies the
	// client still exists and this should be unreachable.
	if err := s.mintTokenPairLocked(pair, c.ID, old.Scope, connectedAt); err != nil {
		s.mu.Unlock()
		ev.outcome, ev.status = "client_gone", http.StatusUnauthorized
		ev.print(r)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client is not registered")
		return
	}
	// Rotate per OAuth 2.1 guidance for public clients, but keep the old token
	// for replayGrace so a lost response can be retried (see replayGrace).
	old.SupersededAt = time.Now()
	persistErr := s.persistRefreshTokensLocked()
	scope := old.Scope
	s.mu.Unlock()
	if persistErr != nil {
		log.Printf("oh-my-graph/auth: token: %v", persistErr) // best-effort: never fail /token over disk errors
	}

	ev.outcome, ev.status = "ok", http.StatusOK
	ev.successor, ev.successorState, ev.at = digest(pair.refresh), "new", digest(pair.access)
	ev.print(r)
	if err := writeTokenResponse(w, pair, scope); err != nil {
		logWriteFailed(c.ID, ev.outcome, err)
	}
}

// replayShouldSave reports whether a replay at now, for a token last used at
// lastUsed, is worth rewriting the token file for: only when the last-used
// time moves by at least replayPersistEvery.
func replayShouldSave(lastUsed, now time.Time) bool {
	return now.Sub(lastUsed) >= replayPersistEvery
}

// replayRefreshLocked answers a refresh with an already-superseded token. The
// caller holds s.mu, which this releases before writing. old is that token and
// pair.refresh is its derived successor. It succeeds only if the replay window
// is open and the successor still exists; the successor normally outlives the
// window, so a missing or expired one (a defensive case) ends the chain. It
// responds with a fresh access token -- access tokens are memory-only and
// cheap -- with the same refresh token as the first time.
// The map is unchanged apart from the successor's LastUsedAt, which is saved
// best-effort (a failed write is logged, never returned to the client) and
// only when it moved by replayPersistEvery or more, so a client repeating
// retries cannot make every one of them rewrite the token file. A
// replay is refused if the successor has itself been redeemed: the client
// already holds a newer token, and answering would let a copied old token walk
// the chain one hop per window. It prints ev (the caller's description of the
// presented token, completed here with the successor and the outcome) just
// before it writes the response, so the logged duration does not include
// writing it (as for a first redemption).
func (s *Server) replayRefreshLocked(w http.ResponseWriter, c *client, old *refreshToken, pair tokenPair, ev refreshLog, r *http.Request) {
	now := time.Now()
	// Without a successor key pair.refresh is a random token that was never
	// stored, so there is nothing to report or look up.
	var next *refreshToken
	var haveNext bool
	if s.successorKey != nil {
		next, haveNext = s.refreshTokens[hashToken(pair.refresh)]
		ev.successor = digest(pair.refresh)
		switch {
		case !haveNext || next.ClientID != c.ID:
			ev.successorState = "missing"
		case next.superseded():
			ev.successorState = "redeemed"
		default:
			ev.successorState = "current"
		}
	}
	reject := func(outcome string) {
		s.mu.Unlock()
		ev.outcome, ev.status = outcome, http.StatusBadRequest
		ev.print(r)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh_token is invalid, expired, or was issued to a different client")
	}
	if s.successorKey == nil {
		reject("replay_unavailable")
		return
	}
	if old.retired(now, s.replayGrace) {
		reject("replay_window_over")
		return
	}
	ok := haveNext
	// The ClientID check is defensive: a derived successor is always minted for
	// the predecessor's client.
	if !ok || next.ClientID != c.ID || now.After(next.ExpiresAt) {
		reject("replay_no_successor")
		return
	}
	if next.superseded() {
		reject("replay_chain_advanced")
		return
	}
	save := replayShouldSave(next.LastUsedAt, now)
	next.LastUsedAt = now // a replay is a use
	s.mintAccessTokenLocked(pair.access, c.ID, old.Scope, familyID(c.ID, connectedAtOf(old, c)), hashToken(pair.refresh))
	var persistErr error
	if save {
		persistErr = s.persistRefreshTokensLocked()
	}
	scope := old.Scope
	s.mu.Unlock()
	if persistErr != nil {
		log.Printf("oh-my-graph/auth: token: %v", persistErr) // best-effort, as for a first redemption
	}
	ev.outcome, ev.status, ev.at = "replayed", http.StatusOK, digest(pair.access)
	ev.print(r)
	if err := writeTokenResponse(w, pair, scope); err != nil {
		logWriteFailed(c.ID, ev.outcome, err)
	}
}

// tokenPair is a freshly generated access/refresh pair that has not been
// stored yet.
type tokenPair struct {
	access, refresh string
	nonce           string // stored with the refresh token; see refreshToken.Nonce
}

// newTokenPair generates the random values for a new pair. It touches no
// server state, so callers run it before taking s.mu and a failure here can
// never leave a half-applied change behind.
func newTokenPair() (tokenPair, error) {
	access, err := randomToken(32)
	if err != nil {
		return tokenPair{}, err
	}
	refresh, err := randomToken(32)
	if err != nil {
		return tokenPair{}, err
	}
	nonce, err := randomToken(16)
	if err != nil {
		return tokenPair{}, err
	}
	return tokenPair{access: access, refresh: refresh, nonce: nonce}, nil
}

// mintTokenPairLocked stores pair for clientID. connectedAt is the time the
// client was originally authorized (carried across refresh rotation); the zero
// time means a first grant and uses now. The caller must hold s.mu. It fails,
// storing nothing, if the client is no longer registered: callers authenticate
// the client in an earlier critical section, so a revoke landing in between
// must not still mint (and persist) a fresh token pair.
func (s *Server) mintTokenPairLocked(pair tokenPair, clientID, scope string, connectedAt time.Time) error {
	if _, ok := s.clients[clientID]; !ok {
		return errors.New("client is not registered")
	}
	now := time.Now()
	if connectedAt.IsZero() {
		connectedAt = now
	}
	family := familyID(clientID, connectedAt)
	s.mintAccessTokenLocked(pair.access, clientID, scope, family, hashToken(pair.refresh))
	// Store the token hashed, not raw -- see hashToken's doc comment. Only
	// the response body ever carries the raw value; from here on the
	// server (memory and disk alike) only ever holds its SHA-256 digest.
	s.refreshTokens[hashToken(pair.refresh)] = &refreshToken{
		ClientID:    clientID,
		Scope:       scope,
		ExpiresAt:   now.Add(refreshTTL),
		ConnectedAt: connectedAt,
		IssuedAt:    now,
		LastUsedAt:  now, // the grant that minted this token is itself a use
		Nonce:       pair.nonce,
	}
	return nil
}

// mintAccessTokenLocked stores a new access token. family and refreshHash
// record which refresh-token chain and token it was issued with (log fields
// only). The caller must hold s.mu.
func (s *Server) mintAccessTokenLocked(access, clientID, scope, family, refreshHash string) {
	now := time.Now()
	s.tokens[access] = &accessToken{
		ClientID:    clientID,
		Scope:       scope,
		ExpiresAt:   now.Add(accessTokenTTL),
		Family:      family,
		RefreshHash: refreshHash,
		IssuedAt:    now,
	}
}

// issueTokenPair mints an access/refresh pair for clientID on a first grant
// (authorization code). The pair is stored and persisted in one critical
// section. It answers the client itself and returns the pair and the new
// chain's family id for the caller's log line; ok is false when it answered
// with an error instead.
func (s *Server) issueTokenPair(w http.ResponseWriter, clientID, scope string) (family string, pair tokenPair, ok bool) {
	pair, err := newTokenPair()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return "", tokenPair{}, false
	}

	s.mu.Lock()
	if err := s.mintTokenPairLocked(pair, clientID, scope, time.Time{}); err != nil {
		s.mu.Unlock()
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client is not registered")
		return "", tokenPair{}, false
	}
	family = familyID(clientID, s.refreshTokens[hashToken(pair.refresh)].ConnectedAt)
	persistErr := s.persistRefreshTokensLocked()
	s.mu.Unlock()
	if persistErr != nil {
		log.Printf("oh-my-graph/auth: token: %v", persistErr) // best-effort: never fail /token over disk errors
	}

	if err := writeTokenResponse(w, pair, scope); err != nil {
		log.Printf("oh-my-graph: encode auth response: %v", err)
	}
	return family, pair, true
}

// writeTokenResponse sends the token response and returns the write error, if
// any, so the refresh paths can log it with their context.
func writeTokenResponse(w http.ResponseWriter, pair tokenPair, scope string) error {
	return writeJSONErr(w, http.StatusOK, map[string]any{
		"access_token":  pair.access,
		"token_type":    "Bearer",
		"expires_in":    int(accessTokenTTL.Seconds()),
		"refresh_token": pair.refresh,
		"scope":         scope,
	})
}

// --- helpers ---

// readRandom is the entropy source for randomToken and for the random
// successor key in NewServer. It is a variable only so tests can make it fail;
// production never reassigns it.
var readRandom = rand.Read

func randomToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := readRandom(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	if err := writeJSONErr(w, status, v); err != nil {
		log.Printf("oh-my-graph: encode auth response: %v", err)
	}
}

// writeJSONErr is writeJSON for callers that log the failure themselves.
func writeJSONErr(w http.ResponseWriter, status int, v any) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	return json.NewEncoder(w).Encode(v)
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}
