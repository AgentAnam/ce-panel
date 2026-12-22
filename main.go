// CE Panel MVP v0.1 — codEEnum. Own code, AGPL-3.0.
// Single Go binary, stdlib only, embedded UI, JSON store (TODO: SQLite).
package main

import (
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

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

var collections = []string{"websites", "databases", "emails", "dns"}
var domainRe = regexp.MustCompile(`^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$`)

func hashPw(salt, pw string) string {
	h := sha256.Sum256([]byte(salt + ":" + pw))
	return hex.EncodeToString(h[:])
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
		s.Settings = map[string]any{"panel_name": "CE Panel", "panel_port": 12321}
	}
	if s.Admin.User == "" {
		// Optional env path: CE_ADMIN_PASSWORD (12+ chars) creates the admin
		// on first run. Without it the panel starts in first-run setup mode
		// and the user sets the password directly in the UI (POST /api/setup),
		// so the password never travels via env or chat. No default password.
		if pw := os.Getenv("CE_ADMIN_PASSWORD"); pw != "" {
			if len(pw) < 12 {
				log.Fatal("CE_ADMIN_PASSWORD is set but under 12 characters; use a strong password (12+) or unset it and use first-run setup")
			}
			s.Admin.User, s.Admin.Salt = "Agent", randHex(16)
			s.Admin.Hash = hashPw(s.Admin.Salt, pw)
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
func (s *Store) audit(action, detail string) {
	s.Audit = append([]Record{{"time": time.Now().Format(time.RFC3339), "action": action, "detail": detail}}, s.Audit...)
	if len(s.Audit) > 200 {
		s.Audit = s.Audit[:200]
	}
}

type App struct {
	s       *Store
	dataDir string
	agent   *Agent
}

func jsonOut(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// persist saves the store and reports failure to the client instead of
// claiming success for a change that would vanish on restart.
func (a *App) persist(w http.ResponseWriter) bool {
	if err := a.s.save(); err != nil {
		log.Printf("store save failed: %v", err)
		jsonOut(w, 500, map[string]string{"error": "could not save panel data; check data dir permissions"})
		return false
	}
	return true
}
func (a *App) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("ce_session")
		a.s.mu.Lock()
		exp, ok := a.s.sessions[cValue(c, err)]
		a.s.mu.Unlock()
		if err != nil || !ok || time.Now().After(exp) {
			jsonOut(w, 401, map[string]string{"error": "login required"})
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

// setup handles first-run admin creation. GET reports whether setup is
// required; POST creates the admin (username fixed to "Agent") with a
// 12+ character password entered twice. Once an admin exists, POST is 409.
func (a *App) setup(w http.ResponseWriter, r *http.Request) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	exists := a.s.Admin.User != ""
	if r.Method == "GET" {
		jsonOut(w, 200, map[string]any{"setup_required": !exists, "user": "Agent"})
		return
	}
	if r.Method != "POST" {
		jsonOut(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	if exists {
		jsonOut(w, 409, map[string]string{"error": "admin already set up"})
		return
	}
	var in struct{ User, Password, Confirm string }
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		jsonOut(w, 400, map[string]string{"error": "bad json"})
		return
	}
	if in.User != "" && in.User != "Agent" {
		jsonOut(w, 400, map[string]string{"error": "username is fixed to Agent"})
		return
	}
	if len(in.Password) < 12 {
		jsonOut(w, 400, map[string]string{"error": "password must be 12+ characters"})
		return
	}
	if in.Confirm != "" && in.Confirm != in.Password {
		jsonOut(w, 400, map[string]string{"error": "passwords do not match"})
		return
	}
	a.s.Admin.User, a.s.Admin.Salt = "Agent", randHex(16)
	a.s.Admin.Hash = hashPw(a.s.Admin.Salt, in.Password)
	a.s.audit("setup", "admin created")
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
	jsonOut(w, 201, map[string]string{"ok": "Agent created and logged in", "user": "Agent"})
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ User, Password string }
	json.NewDecoder(r.Body).Decode(&in)
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	if a.s.Admin.User == "" {
		jsonOut(w, 409, map[string]string{"error": "first-run setup required"})
		return
	}
	ok := in.User == a.s.Admin.User &&
		subtle.ConstantTimeCompare([]byte(hashPw(a.s.Admin.Salt, in.Password)), []byte(a.s.Admin.Hash)) == 1
	if !ok {
		a.s.audit("login_failed", in.User)
		_ = a.s.save()
		jsonOut(w, 401, map[string]string{"error": "invalid credentials"})
		return
	}
	tok := randHex(32)
	a.s.sessions[tok] = time.Now().Add(12 * time.Hour)
	a.s.audit("login", in.User)
	if !a.persist(w) {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "ce_session", Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 43200})
	jsonOut(w, 200, map[string]string{"ok": "logged in", "user": in.User})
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

// Generic CRUD for websites/databases/emails/dns
func (a *App) crud(coll string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a.s.mu.Lock()
		defer a.s.mu.Unlock()
		items := a.s.Data[coll]
		switch r.Method {
		case "GET":
			if items == nil {
				items = []Record{}
			}
			jsonOut(w, 200, items)
		case "POST":
			var rec Record
			if json.NewDecoder(r.Body).Decode(&rec) != nil {
				jsonOut(w, 400, map[string]string{"error": "bad json"})
				return
			}
			if err := validate(coll, rec); err != "" {
				jsonOut(w, 400, map[string]string{"error": err})
				return
			}
			rec["id"] = randHex(6)
			rec["created"] = time.Now().Format(time.RFC3339)
			if rec["status"] == nil {
				rec["status"] = "active"
			}
			a.s.Data[coll] = append(items, rec)
			a.s.audit("create_"+coll, fmt.Sprint(rec["domain"], rec["name"], rec["address"]))
			if !a.persist(w) {
				return
			}
			// Dry-run vhost for websites
			if coll == "websites" {
				if p, err := a.agent.GenerateVhost(fmt.Sprint(rec["domain"]), fmt.Sprint(rec["root"])); err == nil {
					rec["vhost_dry_run"] = p
				}
			}
			jsonOut(w, 201, rec)
		case "DELETE":
			id := r.URL.Query().Get("id")
			out := items[:0]
			found := false
			for _, it := range items {
				if it["id"] == id {
					found = true
					continue
				}
				out = append(out, it)
			}
			if !found {
				jsonOut(w, 404, map[string]string{"error": "not found"})
				return
			}
			a.s.Data[coll] = out
			a.s.audit("delete_"+coll, id)
			if !a.persist(w) {
				return
			}
			jsonOut(w, 200, map[string]string{"ok": "deleted"})
		default:
			jsonOut(w, 405, map[string]string{"error": "method not allowed"})
		}
	}
}
func validate(coll string, r Record) string {
	get := func(k string) string { return strings.TrimSpace(fmt.Sprint(r[k])) }
	switch coll {
	case "websites":
		if !domainRe.MatchString(get("domain")) {
			return "valid domain required"
		}
		if get("root") == "" || strings.Contains(get("root"), "..") {
			return "safe root path required"
		}
	case "databases", "dns":
		if get("name") == "" {
			return "name required"
		}
		if coll == "dns" && (get("type") == "" || get("value") == "") {
			return "dns type and value required"
		}
	case "emails":
		if !strings.Contains(get("address"), "@") {
			return "valid email address required"
		}
	}
	return ""
}

func (a *App) files(w http.ResponseWriter, r *http.Request) {
	root := filepath.Join(a.dataDir, "www")
	rel := filepath.Clean("/" + r.URL.Query().Get("path"))
	full := filepath.Join(root, rel)
	if !strings.HasPrefix(full, root) {
		jsonOut(w, 400, map[string]string{"error": "path outside web root"})
		return
	}
	ents, err := os.ReadDir(full)
	if err != nil {
		jsonOut(w, 404, map[string]string{"error": "folder not found"})
		return
	}
	out := []Record{}
	for _, e := range ents {
		info, _ := e.Info()
		sz := int64(0)
		if info != nil {
			sz = info.Size()
		}
		out = append(out, Record{"name": e.Name(), "dir": e.IsDir(), "size": sz})
	}
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["name"]) < fmt.Sprint(out[j]["name"]) })
	jsonOut(w, 200, map[string]any{"path": rel, "items": out})
}

func (a *App) settings(w http.ResponseWriter, r *http.Request) {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	if r.Method == "POST" {
		var in map[string]any
		json.NewDecoder(r.Body).Decode(&in)
		for k, v := range in {
			if k == "panel_name" || k == "panel_port" {
				a.s.Settings[k] = v
			}
		}
		a.s.audit("settings", fmt.Sprint(in))
		if !a.persist(w) {
			return
		}
	}
	jsonOut(w, 200, a.s.Settings)
}

func main() {
	dataDir := os.Getenv("CE_DATA_DIR")
	if dataDir == "" {
		dataDir = "data"
	}
	os.MkdirAll(filepath.Join(dataDir, "www"), 0755)
	os.MkdirAll(filepath.Join(dataDir, "generated"), 0755)
	a := &App{s: loadStore(dataDir), dataDir: dataDir, agent: NewAgent(dataDir)}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/setup", a.setup)
	mux.HandleFunc("/api/login", a.login)
	mux.HandleFunc("/api/logout", a.logout)
	mux.HandleFunc("/api/stats", a.auth(func(w http.ResponseWriter, r *http.Request) { jsonOut(w, 200, SystemStats()) }))
	mux.HandleFunc("/api/services", a.auth(func(w http.ResponseWriter, r *http.Request) { jsonOut(w, 200, a.agent.Services()) }))
	mux.HandleFunc("/api/files", a.auth(a.files))
	mux.HandleFunc("/api/settings", a.auth(a.settings))
	mux.HandleFunc("/api/audit", a.auth(func(w http.ResponseWriter, r *http.Request) {
		a.s.mu.Lock()
		defer a.s.mu.Unlock()
		jsonOut(w, 200, a.s.Audit)
	}))
	for _, c := range collections {
		mux.HandleFunc("/api/"+c, a.auth(a.crud(c)))
	}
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
	port := os.Getenv("CE_PORT")
	if port == "" {
		port = "12321"
	}
	if _, err := strconv.Atoi(port); err != nil {
		log.Fatal("bad CE_PORT")
	}
	bind := os.Getenv("CE_BIND")
	if bind == "" {
		bind = "127.0.0.1"
	}
	if a.s.Admin.User == "" {
		log.Printf("first-run setup required: open the panel and set the Agent password (12+ characters)")
	}
	log.Printf("CE Panel v0.1 by codEEnum listening on %s:%s (data=%s)", bind, port, dataDir)
	log.Fatal(http.ListenAndServe(bind+":"+port, gzipHandler(mux)))
}
