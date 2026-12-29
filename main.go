// CE Panel v1.1 — codEEnum. Own code, AGPL-3.0.
// Single Go binary, stdlib only, embedded UI, JSON store.
// Privileged work (vhosts, databases, SSL, services) goes through the
// root agent (agent.go) via typed AgentRequest/AgentResponse calls;
// this process never builds shell strings.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const version = "v1.1"

//go:embed web
var webFS embed.FS

// indexPage is the whole login UI in one document: CSS, JS and the
// transparent logo (data URI) inlined at startup, so first paint needs
// a single request — important over slow links / Tailscale relay.
var indexPage, indexETag = buildIndex()

func buildIndex() ([]byte, string) {
	read := func(name string) string {
		b, err := webFS.ReadFile("web/" + name)
		if err != nil {
			log.Fatal(err)
		}
		return string(b)
	}
	logo, err := webFS.ReadFile("web/logo.webp")
	if err != nil {
		log.Fatal(err)
	}
	page := read("index.html")
	page = strings.Replace(page, "/*__CSS__*/", read("style.css"), 1)
	page = strings.Replace(page, "/*__JS__*/", read("app.js"), 1)
	page = strings.Replace(page, "__LOGO__",
		"data:image/webp;base64,"+base64.StdEncoding.EncodeToString(logo), 1)
	sum := sha256.Sum256([]byte(page))
	return []byte(page), `"` + hex.EncodeToString(sum[:8]) + `"`
}

// gzipHandler compresses text responses (HTML/CSS/JS/JSON) with stdlib
// gzip when the client accepts it. Already-compressed images pass through.
type gzipRW struct {
	http.ResponseWriter
	gz    *gzip.Writer
	wrote bool
}

func (g *gzipRW) WriteHeader(code int) {
	if g.wrote {
		return
	}
	g.wrote = true
	ct := g.Header().Get("Content-Type")
	if code == 200 && (strings.HasPrefix(ct, "text/") ||
		strings.Contains(ct, "javascript") || strings.Contains(ct, "json")) {
		g.Header().Set("Content-Encoding", "gzip")
		g.Header().Del("Content-Length")
		g.gz = gzip.NewWriter(g.ResponseWriter)
	}
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipRW) Write(b []byte) (int, error) {
	if !g.wrote {
		if g.Header().Get("Content-Type") == "" {
			g.Header().Set("Content-Type", http.DetectContentType(b))
		}
		g.WriteHeader(200)
	}
	if g.gz != nil {
		return g.gz.Write(b)
	}
	return g.ResponseWriter.Write(b)
}

func gzipHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Add("Vary", "Accept-Encoding")
		g := &gzipRW{ResponseWriter: w}
		next.ServeHTTP(g, r)
		if g.gz != nil {
			g.gz.Close()
		}
	})
}

type Record map[string]any

type Store struct {
	mu    sync.Mutex
	path  string
	Admin struct {
		User string `json:"user"`
		Salt string `json:"salt"`
		Hash string `json:"hash"`
	} `json:"admin"`
	Settings map[string]any       `json:"settings"`
	Data     map[string][]Record  `json:"data"`
	Audit    []Record             `json:"audit"`
	sessions map[string]time.Time `json:"-"`
}

var (
	domainRe           = regexp.MustCompile(`^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$`)
	panelDBIdentRe     = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	panelServiceNameRe = regexp.MustCompile(`^[A-Za-z0-9@._-]{1,64}$`)
)

// Password hashing: PBKDF2-HMAC-SHA256 (Go stdlib crypto/pbkdf2, zero
// dependencies). 600000 iterations (OWASP level for SHA256) measured
// ~188ms on the build machine; on a 1-vCPU server expect roughly
// 0.5-1s per login — acceptable for a single-admin panel, and login
// throttling caps guessing. Stored format is versioned and
// self-contained, with the iteration count in the stored string:
//
//	pbkdf2-sha256$<iterations>$<saltHex>$<hashHex>
//
// The legacy format (bare hex of sha256(salt + ":" + pw), salt in the
// separate Salt field) is still verified so existing installs keep
// logging in; a successful legacy login is transparently rehashed.
const pbkdf2Iterations = 600000

func hashPw(pw string) (saltHex, stored string) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		log.Fatalf("crypto/rand: %v", err)
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iterations, 32)
	if err != nil {
		log.Fatalf("pbkdf2: %v", err)
	}
	saltHex = hex.EncodeToString(salt)
	return saltHex, fmt.Sprintf("pbkdf2-sha256$%d$%s$%s",
		pbkdf2Iterations, saltHex, hex.EncodeToString(key))
}

// legacyHashPw is the pre-PBKDF2 format, kept only to verify (and then
// rehash) passwords stored by older versions. Never store new ones.
func legacyHashPw(salt, pw string) string {
	h := sha256.Sum256([]byte(salt + ":" + pw))
	return hex.EncodeToString(h[:])
}

// verifyPw checks pw against the stored admin hash. needsRehash is true
// when the password is correct but stored in the legacy format or with
// fewer iterations than current policy.
func verifyPw(stored, legacySalt, pw string) (ok, needsRehash bool) {
	if strings.HasPrefix(stored, "pbkdf2-sha256$") {
		parts := strings.Split(stored, "$")
		if len(parts) != 4 {
			return false, false
		}
		iter, err := strconv.Atoi(parts[1])
		if err != nil || iter < 1 || iter > 5000000 {
			return false, false
		}
		salt, err := hex.DecodeString(parts[2])
		if err != nil || len(salt) < 8 {
			return false, false
		}
		want, err := hex.DecodeString(parts[3])
		if err != nil || len(want) != 32 {
			return false, false
		}
		key, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
		if err != nil {
			return false, false
		}
		if subtle.ConstantTimeCompare(key, want) != 1 {
			return false, false
		}
		return true, iter < pbkdf2Iterations
	}
	// Legacy bare-hex sha256(salt:pw).
	if subtle.ConstantTimeCompare([]byte(legacyHashPw(legacySalt, pw)), []byte(stored)) == 1 {
		return true, true
	}
	return false, false
}
func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func loadStore(dir string) *Store {
	s := &Store{path: filepath.Join(dir, "store.json"), sessions: map[string]time.Time{}}
	if b, err := os.ReadFile(s.path); err == nil {
		json.Unmarshal(b, s)
	}
	if s.Data == nil {
		s.Data = map[string][]Record{}
	}
	if s.Settings == nil {
		// First run: seed the stored port from CE_PORT (installer) so
		// the Settings value starts truthful; afterwards the stored
		// port is what main() listens on (see resolvePanelPort).
		port := 12321
		if n, err := strconv.Atoi(os.Getenv("CE_PORT")); err == nil && n >= 1 && n <= 65535 {
			port = n
		}
		s.Settings = map[string]any{"panel_name": "CE Panel", "panel_port": port}
	}
	// Legacy normalisation is persisted, not just applied to list
	// copies: records an older build saved as active/ssl=true for a
	// dry-run (or active Email/DNS) are repaired in the store itself,
	// and the save() below writes the repaired state to disk.
	normaliseStoreData(s)
	if s.Admin.User == "" {
		// Optional env path: CE_ADMIN_PASSWORD (12+ chars) creates the admin
		// on first run. Without it the panel starts in first-run setup mode
		// and the user sets the password directly in the UI (POST /api/setup),
		// so the password never travels via env or chat. No default password.
		if pw := os.Getenv("CE_ADMIN_PASSWORD"); pw != "" {
			if len(pw) < 12 {
				log.Fatal("CE_ADMIN_PASSWORD is set but under 12 characters; use a strong password (12+) or unset it and use first-run setup")
			}
			s.Admin.User = "Agent"
			s.Admin.Salt, s.Admin.Hash = hashPw(pw)
		}
	}
	// Verify the store can actually be written before serving anything.
	// A panel that accepts a setup password it cannot save loses that
	// admin on the next restart (seen 2026-12-22: data dir not writable
	// by the service user, save errors were swallowed, setup_required
	// flipped back to true after an update restart). Fail loudly instead.
	if err := s.save(); err != nil {
		log.Fatalf("cannot write store %s: %v (check data dir ownership/permissions for the service user)", s.path, err)
	}
	return s
}
func (s *Store) save() error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// sanitiseAuditText strips control characters (log/audit injection
// via crafted usernames or error strings) and caps length.
func sanitiseAuditText(v string, max int) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, v)
	v = strings.TrimSpace(v)
	if len([]rune(v)) > max {
		v = string([]rune(v)[:max]) + "..."
	}
	return v
}

func (s *Store) audit(action, detail string) {
	action = sanitiseAuditText(action, 64)
	detail = sanitiseAuditText(detail, 300)
	s.Audit = append([]Record{{"time": time.Now().Format(time.RFC3339), "action": action, "detail": detail}}, s.Audit...)
	if len(s.Audit) > 200 {
		s.Audit = s.Audit[:200]
	}
}

type App struct {
	s       *Store
	dataDir string
	agent   *Agent
	// loginMu serialises login attempts so PBKDF2 verification can run
	// outside the store lock (see login) without parallel guesses all
	// passing the throttle check before any failure is recorded.
	loginMu sync.Mutex
	// Login throttling state (in-memory; a restart clears lockouts).
	failMu     sync.Mutex
	loginFails map[string]*loginAttempt
	idem       *idempotencyStore
}

type loginAttempt struct {
	count       int
	windowStart time.Time
	lockedUntil time.Time
}

// Login throttle policy: 5 failures for one IP+username within 15
// minutes locks further attempts for 5 minutes (HTTP 429).
const (
	loginMaxFails = 5
	loginWindow   = 15 * time.Minute
	loginLockout  = 5 * time.Minute
)

func loginKey(r *http.Request, user string) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	return ip + "|" + strings.ToLower(strings.TrimSpace(user))
}

// loginLocked returns seconds remaining if this IP+username is locked.
func (a *App) loginLocked(key string) int {
	a.failMu.Lock()
	defer a.failMu.Unlock()
	if att := a.loginFails[key]; att != nil {
		if d := time.Until(att.lockedUntil); d > 0 {
			return int(d.Seconds()) + 1
		}
	}
	return 0
}

func (a *App) loginFailed(key string) {
	a.failMu.Lock()
	defer a.failMu.Unlock()
	if a.loginFails == nil {
		a.loginFails = map[string]*loginAttempt{}
	}
	// Prune stale entries so the map cannot grow without bound.
	if len(a.loginFails) > 1000 {
		now := time.Now()
		for k, att := range a.loginFails {
			if now.After(att.lockedUntil) && now.Sub(att.windowStart) > loginWindow {
				delete(a.loginFails, k)
			}
		}
	}
	att := a.loginFails[key]
	if att == nil || time.Since(att.windowStart) > loginWindow {
		att = &loginAttempt{windowStart: time.Now()}
		a.loginFails[key] = att
	}
	att.count++
	if att.count >= loginMaxFails {
		att.lockedUntil = time.Now().Add(loginLockout)
		att.count = 0
		att.windowStart = time.Now()
	}
}

func (a *App) loginSucceeded(key string) {
	a.failMu.Lock()
	defer a.failMu.Unlock()
	delete(a.loginFails, key)
}

func newApp(dataDir string) *App {
	os.MkdirAll(filepath.Join(dataDir, "www"), 0755)
	os.MkdirAll(filepath.Join(dataDir, "generated"), 0755)
	a := &App{s: loadStore(dataDir), dataDir: dataDir, agent: NewAgent(dataDir)}
	os.MkdirAll(a.wwwRoot(), 0755)
	return a
}

// wwwRoot is the file-manager root and the base for default website
// roots: CE_WWW_DIR when set (production, e.g. /var/www), else
// <dataDir>/www.
func (a *App) wwwRoot() string {
	if v := strings.TrimSpace(os.Getenv("CE_WWW_DIR")); v != "" {
		return filepath.Clean(v)
	}
	return filepath.Join(a.dataDir, "www")
}

func jsonOut(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
func errOut(w http.ResponseWriter, code int, msg string) {
	jsonOut(w, code, map[string]string{"error": msg})
}

// persist saves the store and reports failure to the client instead of
// claiming success for a change that would vanish on restart.
// Caller must hold a.s.mu.
func (a *App) persist(w http.ResponseWriter) bool {
	if err := a.s.save(); err != nil {
		log.Printf("store save failed: %v", err)
		errOut(w, 500, "could not save panel data; check data dir permissions")
		return false
	}
	return true
}

// auditSave records an audit entry outside a store-locked section
// (file manager, service actions) and persists it best-effort.
func (a *App) auditSave(action, detail string) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	a.s.audit(action, detail)
	if err := a.s.save(); err != nil {
		log.Printf("store save failed: %v", err)
	}
}

func (a *App) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("ce_session")
		a.s.mu.Lock()
		exp, ok := a.s.sessions[cValue(c, err)]
		a.s.mu.Unlock()
		if err != nil || !ok || time.Now().After(exp) {
			errOut(w, 401, "login required")
			return
		}
		next(w, r)
	}
}
func cValue(c *http.Cookie, err error) string {
	if err != nil || c == nil {
		return ""
	}
	return c.Value
}

// Request body size limits. Every JSON endpoint is bounded: a small
// cap for ordinary API calls, a tighter one for auth/setup/settings,
// and a larger one only for file-write (512KB text + JSON escaping).
// Oversized bodies get 413, never a silent truncation or unbounded read.
const (
	maxJSONBytes     = 64 << 10
	maxAuthJSONBytes = 16 << 10
	maxFileJSONBytes = 1 << 20
)

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeJSONLimit(w, r, v, maxJSONBytes)
}

func decodeJSONLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			errOut(w, 413, "request body too large")
		} else {
			errOut(w, 400, "bad json")
		}
		return false
	}
	// Reject trailing data after the first JSON value.
	if dec.More() {
		errOut(w, 400, "bad json")
		return false
	}
	return true
}

func panelValidEmail(s string) bool {
	if strings.Count(s, "@") != 1 || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	local, domain, _ := strings.Cut(s, "@")
	return local != "" && domainRe.MatchString(domain)
}

// generateDBPassword returns a 24-character password from a
// shell/SQL-friendly alphabet (no quotes or backslashes).
func generateDBPassword() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789-_"
	b := make([]byte, 24)
	rand.Read(b)
	for i, v := range b {
		b[i] = alphabet[int(v)%len(alphabet)]
	}
	return string(b)
}

func recStr(r Record, key string) string {
	if v, ok := r[key].(string); ok {
		return v
	}
	if r[key] == nil {
		return ""
	}
	return fmt.Sprint(r[key])
}

// agentCall runs one typed agent action and normalises the error text.
func (a *App) agentCall(req AgentRequest) AgentResponse {
	if a.agent == nil {
		return AgentResponse{OK: false, Error: "agent unavailable"}
	}
	resp := a.agent.Call(req)
	if !resp.OK && strings.TrimSpace(resp.Error) == "" {
		resp.Error = "agent action failed: " + req.Action
	}
	return resp
}

// agentFail surfaces an agent failure as 502. Callers must not have
// mutated the store yet, so panel state stays consistent with reality.
func agentFail(w http.ResponseWriter, resp AgentResponse) {
	jsonOut(w, 502, map[string]string{"error": resp.Error, "detail": resp.Detail})
}

// snapshot/restore let a handler roll back an in-memory mutation when
// persisting fails. Caller must hold a.s.mu.
func (a *App) snapshot(coll string) ([]Record, []Record) {
	return append([]Record(nil), a.s.Data[coll]...), append([]Record(nil), a.s.Audit...)
}
func (a *App) restore(coll string, items, audit []Record) {
	a.s.Data[coll] = items
	a.s.Audit = audit
}

// findRecord returns a copy of the record and its index, or -1.
// Caller must hold a.s.mu.
func (a *App) findRecord(coll, id string) (Record, int) {
	for i, it := range a.s.Data[coll] {
		if recStr(it, "id") == id {
			cp := Record{}
			for k, v := range it {
				cp[k] = v
			}
			return cp, i
		}
	}
	return nil, -1
}

// removeRecord deletes by id. Caller must hold a.s.mu.
func (a *App) removeRecord(coll, id string) bool {
	items := a.s.Data[coll]
	out := make([]Record, 0, len(items))
	found := false
	for _, it := range items {
		if recStr(it, "id") == id {
			found = true
			continue
		}
		out = append(out, it)
	}
	if found {
		a.s.Data[coll] = out
	}
	return found
}

// notLiveStatus is the only status Email/DNS records may carry until
// real mail/DNS provisioning exists. They are panel records only: no
// mailbox is created and no DNS record is published.
const notLiveStatus = "pending (not live)"

// pendingDryRunStatus is the status for website/database records the
// agent did not actually apply (dry-run: no agent socket). Such a
// record is panel bookkeeping only — no vhost, pool or database
// exists — so it must never be reported as "active", and a website
// must never report ssl=true for it.
const pendingDryRunStatus = "pending (dry-run)"

// recordApplied reports whether a stored record was really applied by
// the agent. New records carry applied/provisioned booleans; older
// records are judged by their agent_detail, where a dry-run detail
// means nothing was applied however the status was saved.
func recordApplied(rec Record) bool {
	if v, ok := rec["applied"].(bool); ok {
		return v
	}
	if v, ok := rec["provisioned"].(bool); ok {
		return v
	}
	detail := strings.ToLower(recStr(rec, "agent_detail"))
	if strings.Contains(detail, "dry-run") ||
		strings.Contains(detail, "agent socket not present") ||
		strings.Contains(detail, "no changes applied") {
		return false
	}
	// No marker and no dry-run detail: a pre-fix record created via a
	// real agent. Keep its saved status.
	return true
}

// normaliseProvisioned copies website/database records, forcing any
// record the agent did not apply to pending (dry-run) with
// provisioned=false and, for websites, ssl=false. This repairs
// records saved by older builds that claimed active/SSL Yes for a
// dry-run create (e.g. example.com with an SSL email but no agent).
func normaliseProvisioned(coll string, items []Record) []Record {
	out := make([]Record, len(items))
	for i, item := range items {
		cp := make(Record, len(item)+2)
		for k, v := range item {
			cp[k] = v
		}
		stripSecretKeys(cp)
		if !recordApplied(item) {
			cp["status"] = pendingDryRunStatus
			cp["applied"] = false
			cp["provisioned"] = false
			if coll == "websites" {
				cp["ssl"] = false
			}
		} else {
			cp["applied"] = true
			cp["provisioned"] = true
			if coll == "websites" {
				if _, ok := cp["ssl"].(bool); !ok {
					cp["ssl"] = false
				}
			}
		}
		out[i] = cp
	}
	return out
}

// Record caps (1GB profile): creation stops at the cap instead of
// growing the JSON store without bound. Email/DNS are 501 today;
// their caps remain for when provisioning exists.
const (
	maxWebsites     = 200
	maxDatabases    = 200
	maxEmailRecords = 500
	maxDNSRecords   = 500
)

func recordCap(coll string) int {
	switch coll {
	case "websites":
		return maxWebsites
	case "databases":
		return maxDatabases
	case "emails":
		return maxEmailRecords
	case "dns":
		return maxDNSRecords
	}
	return 0
}

// stripSecretKeys deletes password-like fields from a record copy.
// Legacy email records could carry a plaintext mailbox password saved
// by an older build; passwords must never persist in the store or be
// returned by any GET, so normalisation (persisted on load and on
// list) removes them wherever they appear.
func stripSecretKeys(cp Record) {
	for k := range cp {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "password") || strings.Contains(lk, "passwd") ||
			lk == "pwd" || strings.Contains(lk, "secret") {
			delete(cp, k)
		}
	}
}

// normaliseRecords returns repaired copies for one collection.
func normaliseRecords(coll string, items []Record) []Record {
	if coll == "emails" || coll == "dns" {
		out := make([]Record, len(items))
		for i, item := range items {
			cp := make(Record, len(item)+2)
			for k, v := range item {
				cp[k] = v
			}
			stripSecretKeys(cp)
			cp["status"] = notLiveStatus
			cp["provisioned"] = false
			out[i] = cp
		}
		return out
	}
	if coll == "websites" || coll == "databases" {
		return normaliseProvisioned(coll, items)
	}
	return items
}

func recordsEqual(a, b []Record) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return bytes.Equal(ab, bb)
}

// normaliseStoreData repairs legacy records in the store itself.
// Caller: loadStore, before its verify-save, so the repair persists.
func normaliseStoreData(s *Store) {
	for _, coll := range []string{"websites", "databases", "emails", "dns"} {
		if items, ok := s.Data[coll]; ok {
			s.Data[coll] = normaliseRecords(coll, items)
		}
	}
}

func (a *App) listRecords(w http.ResponseWriter, coll string) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	items := a.s.Data[coll]
	if items == nil {
		items = []Record{}
	}
	normalised := normaliseRecords(coll, items)
	if !recordsEqual(normalised, items) {
		// Persist the repair, not just the response copy, so the
		// store on disk stops claiming active/live for legacy rows.
		a.s.Data[coll] = normalised
		if err := a.s.save(); err != nil {
			log.Printf("store save failed: %v", err)
		}
		items = normalised
	}
	if cap := recordCap(coll); cap > 0 && len(items) > cap {
		w.Header().Set("X-Total-Count", strconv.Itoa(len(items)))
		w.Header().Set("X-Record-Cap", strconv.Itoa(cap))
		items = items[:cap]
	}
	jsonOut(w, 200, items)
}

// validSetupUsername reports whether a first-run username is safe to
// store and use as the single admin login: 1-64 characters after
// trimming, letters/digits plus dot, underscore and hyphen only.
func validSetupUsername(user string) bool {
	if len(user) < 1 || len(user) > 64 {
		return false
	}
	for _, c := range user {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '-':
		default:
			return false
		}
	}
	return true
}

// setup handles first-run admin creation. GET reports whether setup is
// required and the stored username (empty before setup); POST creates
// the admin with the chosen username and a 12+ character password
// entered twice. Once an admin exists, POST is 409.
func (a *App) setup(w http.ResponseWriter, r *http.Request) {
	a.s.mu.Lock()
	storedUser := a.s.Admin.User
	exists := storedUser != ""
	a.s.mu.Unlock()
	if r.Method == "GET" {
		jsonOut(w, 200, map[string]any{"setup_required": !exists, "user": storedUser})
		return
	}
	if r.Method != "POST" {
		errOut(w, 405, "method not allowed")
		return
	}
	if exists {
		errOut(w, 409, "admin already set up")
		return
	}
	var in struct{ User, Password, Confirm string }
	if !decodeJSONLimit(w, r, &in, maxAuthJSONBytes) {
		return
	}
	if len(in.Password) > 256 || len(in.Confirm) > 256 {
		errOut(w, 400, "password too long")
		return
	}
	user := strings.TrimSpace(in.User)
	if !validSetupUsername(user) {
		errOut(w, 400, "username must be 1-64 characters: letters, digits, dot, underscore or hyphen")
		return
	}
	if len(in.Password) < 12 {
		errOut(w, 400, "password must be 12+ characters")
		return
	}
	if in.Confirm != "" && in.Confirm != in.Password {
		errOut(w, 400, "passwords do not match")
		return
	}
	// PBKDF2 (600k iterations) runs outside the store lock so first-run
	// setup cannot stall every other panel request; the re-lock below
	// re-checks that no admin appeared while hashing.
	salt, hash := hashPw(in.Password)
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	if a.s.Admin.User != "" {
		errOut(w, 409, "admin already set up")
		return
	}
	a.s.Admin.User = user
	a.s.Admin.Salt, a.s.Admin.Hash = salt, hash
	a.s.audit("setup", "admin created: "+user)
	if !a.persist(w) {
		a.s.Admin.User, a.s.Admin.Salt, a.s.Admin.Hash = "", "", ""
		return
	}
	// Log the new admin straight in. Making them retype the password they
	// just set only adds a failure point (browser autofill of an old
	// password, a typo) with no security gain: they just proved it twice.
	tok := randHex(32)
	a.s.sessions[tok] = time.Now().Add(12 * time.Hour)
	http.SetCookie(w, &http.Cookie{Name: "ce_session", Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 43200})
	jsonOut(w, 201, map[string]string{"ok": "admin created and logged in", "user": user})
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	// Setup order first: before first-run setup, login is 409
	// whatever the body contains (even oversized/malformed).
	a.s.mu.Lock()
	needsSetup := a.s.Admin.User == ""
	a.s.mu.Unlock()
	if needsSetup {
		errOut(w, 409, "first-run setup required")
		return
	}
	var in struct{ User, Password string }
	if !decodeJSONLimit(w, r, &in, maxAuthJSONBytes) {
		return
	}
	if len(in.User) > 64 || len(in.Password) > 256 {
		errOut(w, 400, "username or password too long")
		return
	}
	// Serialise attempts (throttle stays exact), but never hold the
	// store lock across PBKDF2: 600k iterations take ~0.5-1s on a
	// 1-vCPU server and would stall every other panel request.
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	key := loginKey(r, in.User)
	if wait := a.loginLocked(key); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(wait))
		errOut(w, 429, "too many failed logins; try again later")
		return
	}
	for {
		// Snapshot the admin credentials, then verify outside the
		// store lock.
		a.s.mu.Lock()
		snapUser, snapSalt, snapHash := a.s.Admin.User, a.s.Admin.Salt, a.s.Admin.Hash
		a.s.mu.Unlock()
		if snapUser == "" {
			errOut(w, 409, "first-run setup required")
			return
		}
		pwOK, needsRehash := verifyPw(snapHash, snapSalt, in.Password)
		ok := in.User == snapUser && pwOK
		var newSalt, newHash string
		if ok && needsRehash {
			// Transparent upgrade of a legacy/low-iteration hash,
			// also computed outside the store lock.
			newSalt, newHash = hashPw(in.Password)
		}
		// Re-lock and confirm the credentials are unchanged before
		// trusting the verification. If they changed while PBKDF2
		// ran (e.g. a concurrent login rehashed a legacy hash),
		// discard the stale result and re-verify against the
		// current credentials instead of logging in on old ones.
		a.s.mu.Lock()
		if a.s.Admin.User != snapUser || a.s.Admin.Salt != snapSalt || a.s.Admin.Hash != snapHash {
			a.s.mu.Unlock()
			continue
		}
		if !ok {
			a.loginFailed(key)
			a.s.audit("login_failed", in.User)
			_ = a.s.save()
			a.s.mu.Unlock()
			errOut(w, 401, "invalid credentials")
			return
		}
		a.loginSucceeded(key)
		if needsRehash {
			// persist() below saves the upgraded hash with the
			// login audit entry.
			a.s.Admin.Salt, a.s.Admin.Hash = newSalt, newHash
			a.s.audit("password_rehashed", in.User)
		}
		tok := randHex(32)
		a.s.sessions[tok] = time.Now().Add(12 * time.Hour)
		a.s.audit("login", in.User)
		if !a.persist(w) {
			delete(a.s.sessions, tok)
			if needsRehash {
				a.s.Admin.Salt, a.s.Admin.Hash = snapSalt, snapHash
			}
			a.s.mu.Unlock()
			return
		}
		a.s.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "ce_session", Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 43200})
		jsonOut(w, 200, map[string]string{"ok": "logged in", "user": in.User})
		return
	}
}
func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("ce_session"); err == nil {
		a.s.mu.Lock()
		delete(a.s.sessions, c.Value)
		a.s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "ce_session", Path: "/", MaxAge: -1})
	jsonOut(w, 200, map[string]string{"ok": "logged out"})
}

// ---- Websites -----------------------------------------------------------

func (a *App) websites(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		a.listRecords(w, "websites")
	case "POST":
		a.createWebsite(w, r)
	case "DELETE":
		a.deleteWebsite(w, r)
	default:
		errOut(w, 405, "method not allowed")
	}
}

func (a *App) createWebsite(w http.ResponseWriter, r *http.Request) {
	// Note: any client-sent "ssl" or "status" fields are deliberately
	// not decoded. SSL is true only after a real certificate issuance
	// and status is active only when the agent applied the site;
	// neither is ever taken from client input or from the mere
	// presence of an SSL email.
	var in struct {
		Domain     string `json:"domain"`
		Root       string `json:"root"`
		Email      string `json:"email"`
		SSLEmail   string `json:"ssl_email"`
		PHPVersion string `json:"php_version"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	domain := strings.ToLower(strings.TrimSpace(in.Domain))
	email := strings.TrimSpace(in.Email)
	if email == "" {
		email = strings.TrimSpace(in.SSLEmail)
	}
	if !domainRe.MatchString(domain) {
		errOut(w, 400, "valid domain required")
		return
	}
	if email != "" && !panelValidEmail(email) {
		errOut(w, 400, "valid SSL email required")
		return
	}
	root := strings.TrimSpace(in.Root)
	if root == "" {
		// Default document root under the web root base.
		root = filepath.Join(a.wwwRoot(), domain, "public_html")
	} else {
		root = filepath.Clean(root)
		if !filepath.IsAbs(root) || root == string(filepath.Separator) ||
			strings.ContainsAny(root, ";\n\r{}$`") {
			errOut(w, 400, "safe absolute root path required")
			return
		}
	}
	// Duplicate + cap check before doing any privileged work.
	a.s.mu.Lock()
	if len(a.s.Data["websites"]) >= maxWebsites {
		a.s.mu.Unlock()
		errOut(w, 409, "website limit reached for this server profile")
		return
	}
	for _, it := range a.s.Data["websites"] {
		if strings.EqualFold(recStr(it, "domain"), domain) {
			a.s.mu.Unlock()
			errOut(w, 409, "website already exists: "+domain)
			return
		}
	}
	a.s.mu.Unlock()

	// Agent first: if it fails without applying anything, nothing is
	// saved (clean state, retryable). A dry-run reply is OK but not
	// applied: the record is saved as pending (dry-run), ssl=false.
	// The one partial case — site applied, SSL failed — is saved as
	// active with ssl=false and the SSL error kept on the record.
	resp := a.agentCall(AgentRequest{
		Action: "website.create", Domain: domain, Root: root,
		Email: email, SSL: email != "",
	})
	if !resp.OK && !resp.Applied {
		a.auditSave("create_websites_failed", domain+": "+resp.Error)
		agentFail(w, resp)
		return
	}
	status := pendingDryRunStatus
	if resp.Applied {
		status = "active"
	}
	rec := Record{
		"id": randHex(6), "domain": domain, "root": root,
		"email": email,
		// SSL Yes only on a real issued certificate.
		"ssl":          resp.Applied && resp.SSLIssued,
		"status":       status,
		"applied":      resp.Applied,
		"provisioned":  resp.Applied,
		"agent_detail": resp.Detail, "created": time.Now().Format(time.RFC3339),
	}
	if !resp.OK {
		rec["ssl_error"] = resp.Error
	}
	if v := strings.TrimSpace(in.PHPVersion); v != "" {
		rec["php_version"] = v
	}
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	for _, it := range a.s.Data["websites"] { // re-check under lock
		if strings.EqualFold(recStr(it, "domain"), domain) {
			errOut(w, 409, "website already exists: "+domain)
			return
		}
	}
	oldItems, oldAudit := a.snapshot("websites")
	a.s.Data["websites"] = append(a.s.Data["websites"], rec)
	a.s.audit("create_websites", domain)
	if !a.persist(w) {
		a.restore("websites", oldItems, oldAudit)
		return
	}
	jsonOut(w, 201, rec)
}

func (a *App) deleteWebsite(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	a.s.mu.Lock()
	rec, _ := a.findRecord("websites", id)
	a.s.mu.Unlock()
	if rec == nil {
		errOut(w, 404, "not found")
		return
	}
	domain, root := recStr(rec, "domain"), recStr(rec, "root")
	// Agent first: on failure keep the record so the user can retry.
	resp := a.agentCall(AgentRequest{Action: "website.delete", Domain: domain, Root: root})
	if !resp.OK {
		a.auditSave("delete_websites_failed", domain+": "+resp.Error)
		agentFail(w, resp)
		return
	}
	if !resp.Applied && recordApplied(rec) {
		// Dry-run delete of a really-applied site would orphan its
		// vhost/pool while the record disappears. Keep the record.
		a.auditSave("delete_websites_failed", domain+": dry-run, agent did not apply delete")
		errOut(w, 503, "website not deleted: "+resp.Detail)
		return
	}
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	oldItems, oldAudit := a.snapshot("websites")
	if !a.removeRecord("websites", id) {
		errOut(w, 404, "not found")
		return
	}
	a.s.audit("delete_websites", domain)
	if !a.persist(w) {
		a.restore("websites", oldItems, oldAudit)
		return
	}
	jsonOut(w, 200, map[string]any{"ok": "deleted", "detail": resp.Detail})
}

// issueSSL handles POST /api/websites/ssl {id, email}.
func (a *App) issueSSL(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		errOut(w, 405, "method not allowed")
		return
	}
	var in struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	a.s.mu.Lock()
	rec, _ := a.findRecord("websites", in.ID)
	a.s.mu.Unlock()
	if rec == nil {
		errOut(w, 404, "website not found")
		return
	}
	email := strings.TrimSpace(in.Email)
	if email == "" {
		email = recStr(rec, "email")
	}
	if !panelValidEmail(email) {
		errOut(w, 400, "valid SSL email required")
		return
	}
	domain, root := recStr(rec, "domain"), recStr(rec, "root")
	resp := a.agentCall(AgentRequest{
		Action: "ssl.issue", Domain: domain, Root: root, Email: email, SSL: true,
	})
	if !resp.OK {
		a.auditSave("ssl_issue_failed", domain+": "+resp.Error)
		agentFail(w, resp)
		return
	}
	if !resp.Applied || !resp.SSLIssued {
		// Dry-run: no certificate was issued. Leave the record
		// completely unchanged (ssl stays whatever it honestly was,
		// normally false) and say so instead of claiming SSL Yes.
		// The dry-run detail is not written over agent_detail, which
		// would wrongly downgrade a really-applied site on listing.
		a.auditSave("ssl_issue_failed", domain+": dry-run, certificate not issued")
		errOut(w, 503, "SSL not issued: "+resp.Detail)
		return
	}
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	_, idx := a.findRecord("websites", in.ID)
	if idx < 0 {
		errOut(w, 404, "website not found")
		return
	}
	oldItems, oldAudit := a.snapshot("websites")
	// Deep-copy the record being mutated so restore is exact.
	updated := Record{}
	for k, v := range a.s.Data["websites"][idx] {
		updated[k] = v
	}
	// Only reached on a real issued certificate (applied+ssl_issued).
	updated["ssl"] = true
	updated["email"] = email
	updated["status"] = "active"
	updated["applied"] = true
	updated["provisioned"] = true
	delete(updated, "ssl_error")
	updated["agent_detail"] = resp.Detail
	a.s.Data["websites"][idx] = updated
	a.s.audit("ssl_issue", domain)
	if !a.persist(w) {
		a.restore("websites", oldItems, oldAudit)
		return
	}
	jsonOut(w, 200, updated)
}

// ---- Databases ----------------------------------------------------------

func (a *App) databases(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		a.listRecords(w, "databases")
	case "POST":
		a.createDatabase(w, r)
	case "DELETE":
		a.deleteDatabase(w, r)
	default:
		errOut(w, 405, "method not allowed")
	}
}

func (a *App) createDatabase(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string `json:"name"`
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	name := strings.TrimSpace(in.Name)
	user := strings.TrimSpace(in.User)
	if user == "" {
		user = name
	}
	if !panelDBIdentRe.MatchString(name) {
		errOut(w, 400, "database name must be letters, digits or underscore (max 64)")
		return
	}
	if !panelDBIdentRe.MatchString(user) {
		errOut(w, 400, "database user must be letters, digits or underscore (max 64)")
		return
	}
	a.s.mu.Lock()
	if len(a.s.Data["databases"]) >= maxDatabases {
		a.s.mu.Unlock()
		errOut(w, 409, "database limit reached for this server profile")
		return
	}
	for _, it := range a.s.Data["databases"] {
		if recStr(it, "name") == name {
			a.s.mu.Unlock()
			errOut(w, 409, "database already exists: "+name)
			return
		}
	}
	a.s.mu.Unlock()

	// Blank password: generate one here and hand it to the agent, so
	// the database is created with a password we can show once.
	pw := in.Password
	if pw == "" {
		pw = generateDBPassword()
	}
	resp := a.agentCall(AgentRequest{
		Action: "database.create", Name: name, User: user, Password: pw,
	})
	if !resp.OK {
		a.auditSave("create_databases_failed", name+": "+resp.Error)
		agentFail(w, resp)
		return
	}
	// The password is returned once (db_password) and never stored —
	// and only when the database was really created. In dry-run no
	// database/user exists, so showing a password would be a lie.
	if resp.Password != "" {
		pw = resp.Password
	}
	status := pendingDryRunStatus
	if resp.Applied {
		status = "active"
	}
	rec := Record{
		"id": randHex(6), "name": name, "user": user, "status": status,
		"applied": resp.Applied, "provisioned": resp.Applied,
		"agent_detail": resp.Detail, "created": time.Now().Format(time.RFC3339),
	}
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	for _, it := range a.s.Data["databases"] {
		if recStr(it, "name") == name {
			errOut(w, 409, "database already exists: "+name)
			return
		}
	}
	oldItems, oldAudit := a.snapshot("databases")
	a.s.Data["databases"] = append(a.s.Data["databases"], rec)
	a.s.audit("create_databases", name+" ("+user+")")
	if !a.persist(w) {
		a.restore("databases", oldItems, oldAudit)
		return
	}
	out := Record{}
	for k, v := range rec {
		out[k] = v
	}
	if resp.Applied {
		out["db_password"] = pw
	}
	jsonOut(w, 201, out)
}

func (a *App) deleteDatabase(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	a.s.mu.Lock()
	rec, _ := a.findRecord("databases", id)
	a.s.mu.Unlock()
	if rec == nil {
		errOut(w, 404, "not found")
		return
	}
	name, user := recStr(rec, "name"), recStr(rec, "user")
	resp := a.agentCall(AgentRequest{Action: "database.delete", Name: name, User: user})
	if !resp.OK {
		a.auditSave("delete_databases_failed", name+": "+resp.Error)
		agentFail(w, resp)
		return
	}
	if !resp.Applied && recordApplied(rec) {
		// Dry-run delete of a real database would leave it in MariaDB
		// while its record disappears. Keep the record.
		a.auditSave("delete_databases_failed", name+": dry-run, agent did not apply delete")
		errOut(w, 503, "database not deleted: "+resp.Detail)
		return
	}
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	oldItems, oldAudit := a.snapshot("databases")
	if !a.removeRecord("databases", id) {
		errOut(w, 404, "not found")
		return
	}
	a.s.audit("delete_databases", name)
	if !a.persist(w) {
		a.restore("databases", oldItems, oldAudit)
		return
	}
	jsonOut(w, 200, map[string]any{"ok": "deleted", "detail": resp.Detail})
}

// ---- Services -----------------------------------------------------------

func (a *App) services(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		resp := a.agentCall(AgentRequest{Action: "service.status"})
		if !resp.OK {
			agentFail(w, resp)
			return
		}
		svcs := resp.Services
		if svcs == nil {
			svcs = []Record{}
		}
		jsonOut(w, 200, svcs)
	case "POST":
		var in struct {
			Name string `json:"name"`
			Op   string `json:"op"`
		}
		if !decodeJSON(w, r, &in) {
			return
		}
		name := strings.TrimSpace(in.Name)
		op := strings.ToLower(strings.TrimSpace(in.Op))
		if !panelServiceNameRe.MatchString(name) {
			errOut(w, 400, "valid service name required")
			return
		}
		switch op {
		case "restart", "reload", "start", "stop":
		default:
			errOut(w, 400, "op must be restart, reload, start or stop")
			return
		}
		resp := a.agentCall(AgentRequest{Action: "service.action", Service: name, Op: op})
		if !resp.OK {
			a.auditSave("service_action_failed", op+" "+name+": "+resp.Error)
			agentFail(w, resp)
			return
		}
		a.auditSave("service_action", op+" "+name)
		jsonOut(w, 200, map[string]any{
			"ok": true, "name": name, "op": op, "detail": resp.Detail,
		})
	default:
		errOut(w, 405, "method not allowed")
	}
}

// ---- Generic CRUD (emails, dns) -----------------------------------------
//
// Email/DNS are not live: there is no mail server to create a mailbox
// on and no DNS service to publish a record to. Every method returns
// 501 after auth (settled API decision) — including GET and DELETE —
// so legacy records are never listed (a legacy email record could
// carry a plaintext password; normalisation strips it from the store
// on load) and nothing pretends to be provisioned.

func (a *App) crud(coll string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		msg := "email is not live yet: no mail server is provisioned, so no mailbox was created"
		if coll == "dns" {
			msg = "DNS is not live yet: no DNS service is provisioned, so no record was published"
		}
		jsonOut(w, 501, map[string]any{
			"error": msg, "status": notLiveStatus, "provisioned": false,
		})
	}
}

// ---- File manager --------------------------------------------------------
//
// Rooted at CE_WWW_DIR or <dataDir>/www. Every path is checked against
// symlink escape: the resolved (EvalSymlinks) target — or, for paths
// that do not exist yet, the resolved nearest existing ancestor — must
// stay inside the resolved root. ".." segments are rejected outright.

const (
	maxTextBytes   = 512 << 10 // read/write text files
	maxUploadBytes = 32 << 20
)

// resolvePath maps a user-supplied relative path to an absolute path
// inside the web root. It returns the absolute path and the clean
// slash-separated relative path ("" for the root itself).
// followFinal=false checks only the parent chain, so a symlink itself
// can be renamed/deleted without following it outside the root.
func (a *App) resolvePath(input string, followFinal bool) (string, string, error) {
	if strings.ContainsRune(input, 0) {
		return "", "", fmt.Errorf("invalid path")
	}
	normalised := strings.ReplaceAll(input, "\\", "/")
	for _, seg := range strings.Split(normalised, "/") {
		if seg == ".." {
			return "", "", fmt.Errorf("path traversal is not allowed")
		}
	}
	rel := strings.TrimPrefix(path.Clean("/"+normalised), "/")
	if rel == "." {
		rel = ""
	}
	root := a.wwwRoot()
	if err := os.MkdirAll(root, 0755); err != nil {
		return "", "", err
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", "", err
	}
	rootEval, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", "", err
	}
	inside := func(p string) bool {
		if p == rootEval {
			return true
		}
		prefix := rootEval
		if !strings.HasSuffix(prefix, string(filepath.Separator)) {
			prefix += string(filepath.Separator)
		}
		return strings.HasPrefix(p, prefix)
	}
	candidate := filepath.Join(rootEval, filepath.FromSlash(rel))
	if !inside(candidate) {
		return "", "", fmt.Errorf("path outside web root")
	}
	// What must resolve inside the root: the target itself when it
	// exists and we follow it, otherwise its parent chain.
	check := candidate
	if !followFinal || !exists(candidate) {
		check = filepath.Dir(candidate)
	}
	// Walk up to the nearest existing ancestor and resolve symlinks.
	ancestor := check
	var rest []string
	for {
		if eval, err := filepath.EvalSymlinks(ancestor); err == nil {
			resolved := eval
			for i := len(rest) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, rest[i])
			}
			if !inside(resolved) {
				return "", "", fmt.Errorf("path outside web root (symlink escape blocked)")
			}
			break
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			return "", "", fmt.Errorf("path outside web root")
		}
		rest = append(rest, filepath.Base(ancestor))
		ancestor = parent
	}
	return candidate, rel, nil
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func displayPath(rel string) string {
	if rel == "" {
		return "/"
	}
	return "/" + rel
}

// filesRoot handles GET (list) and DELETE on /api/files.
func (a *App) filesRoot(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		a.listFiles(w, r)
	case "DELETE":
		a.deleteFile(w, r)
	default:
		errOut(w, 405, "method not allowed")
	}
}

func (a *App) listFiles(w http.ResponseWriter, r *http.Request) {
	full, rel, err := a.resolvePath(r.URL.Query().Get("path"), true)
	if err != nil {
		errOut(w, 400, err.Error())
		return
	}
	info, err := os.Stat(full)
	if err != nil {
		errOut(w, 404, "folder not found")
		return
	}
	if !info.IsDir() {
		errOut(w, 400, "not a folder")
		return
	}
	ents, err := os.ReadDir(full)
	if err != nil {
		errOut(w, 500, "could not read folder")
		return
	}
	out := []Record{}
	for _, e := range ents {
		rec := Record{"name": e.Name(), "dir": false, "size": int64(0), "symlink": false}
		if li, err := e.Info(); err == nil { // Lstat info for DirEntry
			rec["size"] = li.Size()
			rec["modified"] = li.ModTime().Format(time.RFC3339)
			rec["symlink"] = li.Mode()&os.ModeSymlink != 0
			rec["dir"] = li.IsDir()
		}
		if rec["symlink"] == true {
			// Show as folder only if the link target stays in the root.
			childRel := e.Name()
			if rel != "" {
				childRel = rel + "/" + e.Name()
			}
			if target, _, err := a.resolvePath(childRel, true); err == nil {
				if ti, err := os.Stat(target); err == nil && ti.IsDir() {
					rec["dir"] = true
				}
			}
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		di, dj := out[i]["dir"] == true, out[j]["dir"] == true
		if di != dj {
			return di
		}
		return strings.ToLower(recStr(out[i], "name")) < strings.ToLower(recStr(out[j], "name"))
	})
	jsonOut(w, 200, map[string]any{"path": displayPath(rel), "items": out})
}

func (a *App) readFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		errOut(w, 405, "method not allowed")
		return
	}
	full, rel, err := a.resolvePath(r.URL.Query().Get("path"), true)
	if err != nil {
		errOut(w, 400, err.Error())
		return
	}
	info, err := os.Stat(full)
	if err != nil {
		errOut(w, 404, "file not found")
		return
	}
	if !info.Mode().IsRegular() {
		errOut(w, 400, "not a regular file")
		return
	}
	if info.Size() > maxTextBytes {
		errOut(w, 413, "file is larger than 512KB and cannot be edited here")
		return
	}
	b, err := os.ReadFile(full)
	if err != nil {
		errOut(w, 500, "could not read file")
		return
	}
	if bytes.IndexByte(b, 0) >= 0 {
		errOut(w, 415, "binary file cannot be edited here")
		return
	}
	jsonOut(w, 200, map[string]any{"path": displayPath(rel), "content": string(b)})
}

func (a *App) writeFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		errOut(w, 405, "method not allowed")
		return
	}
	var in struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if !decodeJSONLimit(w, r, &in, maxFileJSONBytes) {
		return
	}
	if len(in.Content) > maxTextBytes {
		errOut(w, 413, "content is larger than 512KB")
		return
	}
	full, rel, err := a.resolvePath(in.Path, true)
	if err != nil {
		errOut(w, 400, err.Error())
		return
	}
	if rel == "" {
		errOut(w, 400, "file path required")
		return
	}
	dir := filepath.Dir(full)
	if di, err := os.Stat(dir); err != nil || !di.IsDir() {
		errOut(w, 400, "parent folder does not exist")
		return
	}
	perm := os.FileMode(0644)
	if info, err := os.Stat(full); err == nil {
		if info.IsDir() {
			errOut(w, 400, "path is a folder")
			return
		}
		perm = info.Mode().Perm()
	}
	// Atomic write: temp file in the same folder, then rename. This
	// also replaces a symlink itself instead of writing through it.
	tmp, err := os.CreateTemp(dir, ".ce-tmp-*")
	if err != nil {
		errOut(w, 500, "could not write file")
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(in.Content); err != nil {
		tmp.Close()
		errOut(w, 500, "could not write file")
		return
	}
	tmp.Chmod(perm)
	if err := tmp.Close(); err != nil {
		errOut(w, 500, "could not write file")
		return
	}
	if err := os.Rename(tmpName, full); err != nil {
		errOut(w, 500, "could not write file")
		return
	}
	a.auditSave("file_write", displayPath(rel))
	jsonOut(w, 200, map[string]any{"ok": "saved", "path": displayPath(rel)})
}

func (a *App) mkdir(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		errOut(w, 405, "method not allowed")
		return
	}
	var in struct {
		Path string `json:"path"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	full, rel, err := a.resolvePath(in.Path, false)
	if err != nil {
		errOut(w, 400, err.Error())
		return
	}
	if rel == "" {
		errOut(w, 400, "folder path required")
		return
	}
	if err := os.Mkdir(full, 0755); err != nil {
		if os.IsExist(err) {
			errOut(w, 409, "already exists")
		} else {
			errOut(w, 400, "could not create folder (parent folder must exist)")
		}
		return
	}
	a.auditSave("file_mkdir", displayPath(rel))
	jsonOut(w, 201, map[string]any{"ok": "created", "path": displayPath(rel)})
}

func (a *App) renameFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		errOut(w, 405, "method not allowed")
		return
	}
	var in struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	from, fromRel, err := a.resolvePath(in.From, false)
	if err != nil {
		errOut(w, 400, err.Error())
		return
	}
	to, toRel, err := a.resolvePath(in.To, false)
	if err != nil {
		errOut(w, 400, err.Error())
		return
	}
	if fromRel == "" || toRel == "" {
		errOut(w, 400, "cannot rename the web root")
		return
	}
	if _, err := os.Lstat(from); err != nil {
		errOut(w, 404, "source not found")
		return
	}
	if exists(to) {
		errOut(w, 409, "destination already exists")
		return
	}
	if toRel == fromRel || strings.HasPrefix(toRel, fromRel+"/") {
		errOut(w, 400, "cannot move a folder into itself")
		return
	}
	if di, err := os.Stat(filepath.Dir(to)); err != nil || !di.IsDir() {
		errOut(w, 400, "destination folder does not exist")
		return
	}
	if err := os.Rename(from, to); err != nil {
		errOut(w, 500, "could not rename")
		return
	}
	a.auditSave("file_rename", displayPath(fromRel)+" -> "+displayPath(toRel))
	jsonOut(w, 200, map[string]any{"ok": "renamed", "path": displayPath(toRel)})
}

func (a *App) deleteFile(w http.ResponseWriter, r *http.Request) {
	full, rel, err := a.resolvePath(r.URL.Query().Get("path"), false)
	if err != nil {
		errOut(w, 400, err.Error())
		return
	}
	if rel == "" {
		errOut(w, 400, "cannot delete the web root")
		return
	}
	info, err := os.Lstat(full)
	if err != nil {
		errOut(w, 404, "not found")
		return
	}
	recursive := r.URL.Query().Get("recursive") == "1"
	if info.IsDir() && recursive {
		err = os.RemoveAll(full)
	} else {
		// os.Remove deletes a file, a symlink itself, or an empty folder.
		err = os.Remove(full)
	}
	if err != nil {
		if info.IsDir() && !recursive {
			errOut(w, 409, "folder is not empty; use recursive delete to remove it with its contents")
		} else {
			errOut(w, 500, "could not delete")
		}
		return
	}
	a.auditSave("file_delete", displayPath(rel))
	jsonOut(w, 200, map[string]any{"ok": "deleted", "path": displayPath(rel)})
}

func (a *App) uploadFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		errOut(w, 405, "method not allowed")
		return
	}
	// 32MB file plus multipart overhead.
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes+(1<<20))
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		errOut(w, 400, "upload failed or file larger than 32MB")
		return
	}
	defer r.MultipartForm.RemoveAll()
	dir, rel, err := a.resolvePath(r.FormValue("path"), true)
	if err != nil {
		errOut(w, 400, err.Error())
		return
	}
	if di, err := os.Stat(dir); err != nil || !di.IsDir() {
		errOut(w, 400, "destination folder does not exist")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		errOut(w, 400, "file field required")
		return
	}
	defer file.Close()
	// Basename only: strip any directory parts, Unix or Windows style.
	name := path.Base(strings.ReplaceAll(hdr.Filename, "\\", "/"))
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, 0) {
		errOut(w, 400, "invalid file name")
		return
	}
	dest := filepath.Join(dir, name)
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		if os.IsExist(err) {
			errOut(w, 409, "file already exists: "+name)
		} else {
			errOut(w, 500, "could not save upload")
		}
		return
	}
	written, err := io.Copy(out, io.LimitReader(file, maxUploadBytes+1))
	closeErr := out.Close()
	if err != nil || closeErr != nil {
		os.Remove(dest)
		errOut(w, 500, "could not save upload")
		return
	}
	if written > maxUploadBytes {
		os.Remove(dest)
		errOut(w, 413, "file is larger than 32MB")
		return
	}
	destRel := name
	if rel != "" {
		destRel = rel + "/" + name
	}
	a.auditSave("file_upload", displayPath(destRel))
	jsonOut(w, 201, map[string]any{
		"ok": "uploaded", "name": name, "size": written, "path": displayPath(destRel),
	})
}

// ---- Settings / routing / main ------------------------------------------

func (a *App) settings(w http.ResponseWriter, r *http.Request) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	if r.Method == "POST" {
		var in map[string]any
		if !decodeJSONLimit(w, r, &in, maxAuthJSONBytes) {
			return
		}
		for k, v := range in {
			switch k {
			case "panel_name":
				if name, ok := v.(string); ok {
					a.s.Settings[k] = name
				}
			case "panel_port":
				n, ok := validPanelPort(v)
				if !ok {
					errOut(w, 400, "panel_port must be a whole number 1-65535")
					return
				}
				a.s.Settings[k] = n
			}
		}
		a.s.audit("settings", "panel settings updated")
		if !a.persist(w) {
			return
		}
	}
	jsonOut(w, 200, a.s.Settings)
}

func (a *App) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/setup", a.setup)
	mux.HandleFunc("/api/login", a.login)
	mux.HandleFunc("/api/logout", a.logout)
	mux.HandleFunc("/api/stats", a.auth(func(w http.ResponseWriter, r *http.Request) { jsonOut(w, 200, SystemStats()) }))
	mux.HandleFunc("/api/services", a.auth(a.services))
	mux.HandleFunc("/api/websites", a.auth(a.websites))
	mux.HandleFunc("/api/websites/ssl", a.auth(a.issueSSL))
	mux.HandleFunc("/api/databases", a.auth(a.databases))
	mux.HandleFunc("/api/emails", a.auth(a.crud("emails")))
	mux.HandleFunc("/api/dns", a.auth(a.crud("dns")))
	mux.HandleFunc("/api/files", a.auth(a.filesRoot))
	mux.HandleFunc("/api/files/read", a.auth(a.readFile))
	mux.HandleFunc("/api/files/write", a.auth(a.writeFile))
	mux.HandleFunc("/api/files/mkdir", a.auth(a.mkdir))
	mux.HandleFunc("/api/files/rename", a.auth(a.renameFile))
	mux.HandleFunc("/api/files/upload", a.auth(a.uploadFile))
	mux.HandleFunc("/api/settings", a.auth(a.settings))
	mux.HandleFunc("/api/audit", a.auth(func(w http.ResponseWriter, r *http.Request) {
		a.s.mu.Lock()
		defer a.s.mu.Unlock()
		audit := a.s.Audit
		if audit == nil {
			audit = []Record{}
		}
		jsonOut(w, 200, audit)
	}))
	sub, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(sub))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("ETag", indexETag)
			if r.Header.Get("If-None-Match") == indexETag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(indexPage)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=86400")
		files.ServeHTTP(w, r)
	}))
	return gzipHandler(a.idempotency(mux))
}

// validateBind refuses every bind except loopback and Tailscale
// (check-3, 2026-12-29). Login is plain HTTP with no panel TLS yet,
// so a private LAN address is no longer accepted either: anyone on
// the LAN could reach the login page. Allowed: "localhost",
// loopback IPs, Tailscale CGNAT 100.64.0.0/10, and the Tailscale
// IPv6 ULA range fd7a:115c:a1e0::/48. 0.0.0.0, ::, LAN, link-local,
// public IPs and hostnames are refused outright — put a TLS reverse
// proxy on loopback if public access is ever needed.
func validateBind(bind string) error {
	if bind == "localhost" {
		return nil
	}
	ip := net.ParseIP(bind)
	if ip == nil {
		return fmt.Errorf("bad CE_BIND %q: use 127.0.0.1, a Tailscale IP, or localhost (hostnames and public/LAN binds are refused; panel login is plain HTTP)", bind)
	}
	if ip.IsLoopback() {
		return nil
	}
	// Tailscale IPv4 uses CGNAT 100.64.0.0/10.
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return nil
	}
	// Tailscale IPv6 uses fd7a:115c:a1e0::/48.
	if ip16 := ip.To16(); ip16 != nil && ip.To4() == nil &&
		ip16[0] == 0xfd && ip16[1] == 0x7a && ip16[2] == 0x11 &&
		ip16[3] == 0x5c && ip16[4] == 0xa1 && ip16[5] == 0xe0 {
		return nil
	}
	return fmt.Errorf("refusing CE_BIND=%s: panel login is plain HTTP; use 127.0.0.1, a Tailscale IP, or a TLS reverse proxy on loopback", bind)
}

// validPanelPort accepts a stored/settings port as int, float64
// (JSON), json.Number or numeric string, whole and in range.
func validPanelPort(v any) (int, bool) {
	var n int
	switch t := v.(type) {
	case int:
		n = t
	case float64:
		if t != float64(int(t)) {
			return 0, false
		}
		n = int(t)
	case json.Number:
		i, err := t.Int64()
		if err != nil {
			return 0, false
		}
		n = int(i)
	case string:
		i, err := strconv.Atoi(strings.TrimSpace(t))
		if err != nil {
			return 0, false
		}
		n = i
	default:
		return 0, false
	}
	if n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

// resolvePanelPort is the port main() listens on: the stored
// Settings panel_port wins (the UI promises "applies on restart", and
// the installer seeds it from CE_PORT on first run), then CE_PORT,
// then the default 12321. An invalid stored value falls back instead
// of bricking startup.
func resolvePanelPort(settings map[string]any, env string) string {
	if n, ok := validPanelPort(settings["panel_port"]); ok {
		return strconv.Itoa(n)
	}
	if n, err := strconv.Atoi(env); err == nil && n >= 1 && n <= 65535 {
		return strconv.Itoa(n)
	}
	return "12321"
}

func main() {
	// Root agent mode: `ce-panel agent` runs the privileged agent
	// (agent.go) instead of the web panel.
	for _, arg := range os.Args[1:] {
		if arg == "agent" {
			if err := RunAgent(); err != nil {
				log.Fatalf("CE Panel agent: %v", err)
			}
			return
		}
	}
	dataDir := os.Getenv("CE_DATA_DIR")
	if dataDir == "" {
		dataDir = "data"
	}
	a := newApp(dataDir)
	port := resolvePanelPort(a.s.Settings, os.Getenv("CE_PORT"))
	bind := os.Getenv("CE_BIND")
	if bind == "" {
		bind = "127.0.0.1"
	}
	if err := validateBind(bind); err != nil {
		log.Fatal(err)
	}
	if a.s.Admin.User == "" {
		log.Printf("first-run setup required: open the panel and set the admin username and password (12+ characters)")
	}
	log.Printf("CE Panel %s by codEEnum listening on %s:%s (data=%s, www=%s)", version, bind, port, dataDir, a.wwwRoot())
	srv := &http.Server{
		Addr:    net.JoinHostPort(bind, port),
		Handler: a.handler(),
		// Slowloris guard on headers; generous read/write for 32MB
		// uploads and certbot-backed SSL requests on slow links.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Minute,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}
	log.Fatal(srv.ListenAndServe())
}
