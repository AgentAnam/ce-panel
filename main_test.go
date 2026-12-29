package main

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests run against a temp data dir with CE_AGENT_LOCAL unset, so the
// agent stays in dry-run mode: no nginx/MariaDB/systemd is touched.

type testClient struct {
	t    *testing.T
	base string
	hc   *http.Client
}

func newTestClient(t *testing.T, base string) *testClient {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &testClient{t: t, base: base, hc: &http.Client{Jar: jar}}
}

// do sends a JSON request (body may be nil) and returns status + decoded body.
func (c *testClient) do(method, path string, body any) (int, map[string]any) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (c *testClient) doList(method, path string) (int, []map[string]any) {
	c.t.Helper()
	req, err := http.NewRequest(method, c.base+path, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out []map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func wantStatus(t *testing.T, got, want int, what string, body any) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: status %d, want %d (body %v)", what, got, want, body)
	}
}

func TestPanelFlow(t *testing.T) {
	// Dry-run agent: CE_AGENT_LOCAL must be unset.
	if v, ok := os.LookupEnv("CE_AGENT_LOCAL"); ok {
		os.Unsetenv("CE_AGENT_LOCAL")
		t.Cleanup(func() { os.Setenv("CE_AGENT_LOCAL", v) })
	}
	dataDir := t.TempDir()
	wwwDir := filepath.Join(dataDir, "www")
	t.Setenv("CE_WWW_DIR", wwwDir)
	t.Setenv("CE_ADMIN_PASSWORD", "")

	srv := httptest.NewServer(newApp(dataDir).handler())
	defer srv.Close()
	anon := newTestClient(t, srv.URL)
	c := newTestClient(t, srv.URL)

	// Auth required everywhere, including the SSL endpoint.
	for _, p := range []string{"/api/websites", "/api/databases", "/api/files", "/api/services"} {
		code, body := anon.do("GET", p, nil)
		wantStatus(t, code, 401, "anon GET "+p, body)
	}
	code, body := anon.do("POST", "/api/websites/ssl", map[string]any{"id": "x", "email": "a@example.com"})
	wantStatus(t, code, 401, "anon POST ssl", body)

	// First-run setup: chosen username, 12+ password, auto-login.
	code, body = c.do("GET", "/api/setup", nil)
	wantStatus(t, code, 200, "setup status", body)
	if body["setup_required"] != true || body["user"] != "" {
		t.Fatalf("setup status = %v, want setup_required=true user empty", body)
	}
	const adminPw = "correct-horse-battery"
	for _, badUser := range []string{"", "   ", "bad user", "bad/user", "bad@user", strings.Repeat("a", 65)} {
		code, body = c.do("POST", "/api/setup", map[string]any{
			"User": badUser, "Password": adminPw, "Confirm": adminPw})
		wantStatus(t, code, 400, "setup invalid username "+badUser, body)
	}
	code, body = c.do("POST", "/api/setup", map[string]any{
		"User": "AgentAnam", "Password": "short", "Confirm": "short"})
	wantStatus(t, code, 400, "setup short password", body)
	code, body = c.do("POST", "/api/setup", map[string]any{
		"User": "  AgentAnam  ", "Password": adminPw, "Confirm": adminPw})
	wantStatus(t, code, 201, "setup", body)
	if body["user"] != "AgentAnam" {
		t.Fatalf("setup user = %v, want trimmed AgentAnam", body)
	}
	code, body = c.do("GET", "/api/setup", nil)
	if body["setup_required"] != false || body["user"] != "AgentAnam" {
		t.Fatalf("after setup = %v, want setup_required=false user=AgentAnam", body)
	}
	// Login with a fresh client: wrong password and old fixed username
	// rejected, chosen username with the right password works.
	c2 := newTestClient(t, srv.URL)
	code, body = c2.do("POST", "/api/login", map[string]any{"User": "AgentAnam", "Password": "wrong-password-1"})
	wantStatus(t, code, 401, "login wrong password", body)
	code, body = c2.do("POST", "/api/login", map[string]any{"User": "Agent", "Password": adminPw})
	wantStatus(t, code, 401, "login old fixed username", body)
	code, body = c2.do("POST", "/api/login", map[string]any{"User": "AgentAnam", "Password": adminPw})
	wantStatus(t, code, 200, "login", body)

	// Websites: validation, create (dry-run agent), duplicate, SSL, delete.
	code, body = c.do("POST", "/api/websites", map[string]any{"domain": "not a domain"})
	wantStatus(t, code, 400, "website invalid domain", body)
	// Dry-run agent + SSL email + client-sent ssl/status: the record
	// must be pending (dry-run) with ssl=false. An SSL email is not a
	// certificate, and ssl/status are never taken from client input.
	code, site := c.do("POST", "/api/websites", map[string]any{
		"domain": "Example.COM", "email": "admin@example.com",
		"ssl": true, "status": "active"})
	wantStatus(t, code, 201, "website create", site)
	if site["domain"] != "example.com" || site["status"] != pendingDryRunStatus ||
		site["ssl"] != false || site["applied"] != false || site["provisioned"] != false {
		t.Fatalf("dry-run website record = %v, want pending (dry-run), ssl=false, not provisioned", site)
	}
	wantRoot := filepath.Join(wwwDir, "example.com", "public_html")
	if site["root"] != wantRoot {
		t.Fatalf("website root = %v, want %v", site["root"], wantRoot)
	}
	if _, ok := site["agent_detail"]; !ok {
		t.Fatalf("website record missing agent_detail: %v", site)
	}
	siteID, _ := site["id"].(string)
	code, body = c.do("POST", "/api/websites", map[string]any{"domain": "example.com"})
	wantStatus(t, code, 409, "website duplicate", body)

	code, body = c.do("POST", "/api/websites/ssl", map[string]any{"id": siteID, "email": "bad-email"})
	wantStatus(t, code, 400, "ssl invalid email", body)
	code, body = c.do("POST", "/api/websites/ssl", map[string]any{"id": "missing", "email": "admin@example.com"})
	wantStatus(t, code, 404, "ssl unknown website", body)
	// Dry-run SSL: no certificate is issued, so the endpoint must say
	// so (503) and the record must stay pending with ssl=false.
	code, body = c.do("POST", "/api/websites/ssl", map[string]any{"id": siteID, "email": "admin@example.com"})
	wantStatus(t, code, 503, "ssl issue dry-run", body)
	if msg, _ := body["error"].(string); !strings.Contains(msg, "SSL not issued") {
		t.Fatalf("ssl dry-run error = %v, want SSL not issued", body)
	}
	code, sites := c.doList("GET", "/api/websites")
	wantStatus(t, code, 200, "website list after dry-run ssl", sites)
	if len(sites) != 1 || sites[0]["status"] != pendingDryRunStatus ||
		sites[0]["ssl"] != false || sites[0]["provisioned"] != false {
		t.Fatalf("websites after dry-run ssl = %v, want pending (dry-run), ssl=false", sites)
	}

	// Databases in dry-run: pending (dry-run), never active, and no
	// db_password is shown for a database that was not created.
	code, db := c.do("POST", "/api/databases", map[string]any{"name": "appdb", "user": "appuser"})
	wantStatus(t, code, 201, "database create", db)
	if db["status"] != pendingDryRunStatus || db["applied"] != false ||
		db["provisioned"] != false {
		t.Fatalf("dry-run database record = %v, want pending (dry-run), not provisioned", db)
	}
	if _, ok := db["db_password"]; ok {
		t.Fatalf("dry-run database returned a db_password: %v", db)
	}
	if _, ok := db["password"]; ok {
		t.Fatalf("database record leaks password field: %v", db)
	}
	storeBytes, err := os.ReadFile(filepath.Join(dataDir, "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	// A user-supplied password must not be stored either.
	const suppliedPw = "Supplied-Pass-123!"
	code, db2 := c.do("POST", "/api/databases", map[string]any{
		"name": "shopdb", "user": "shopuser", "password": suppliedPw})
	wantStatus(t, code, 201, "database create with password", db2)
	storeBytes, _ = os.ReadFile(filepath.Join(dataDir, "store.json"))
	if strings.Contains(string(storeBytes), suppliedPw) {
		t.Fatal("supplied database password was stored in store.json")
	}
	code, dbs := c.doList("GET", "/api/databases")
	wantStatus(t, code, 200, "database list", dbs)
	if len(dbs) != 2 {
		t.Fatalf("database list len = %d, want 2", len(dbs))
	}
	for _, d := range dbs {
		if _, ok := d["db_password"]; ok {
			t.Fatalf("database list leaks db_password: %v", d)
		}
		if d["status"] != pendingDryRunStatus || d["provisioned"] != false {
			t.Fatalf("dry-run database in list = %v, want pending (dry-run)", d)
		}
	}
	code, body = c.do("POST", "/api/databases", map[string]any{"name": "bad-name!"})
	wantStatus(t, code, 400, "database invalid name", body)
	dbID, _ := db["id"].(string)
	code, body = c.do("DELETE", "/api/databases?id="+url.QueryEscape(dbID), nil)
	wantStatus(t, code, 200, "database delete", body)
	code, body = c.do("DELETE", "/api/databases?id="+url.QueryEscape(dbID), nil)
	wantStatus(t, code, 404, "database delete again", body)

	// Services: list from agent, valid action (dry-run), invalid rejected.
	code, svcs := c.doList("GET", "/api/services")
	wantStatus(t, code, 200, "services list", svcs)
	code, body = c.do("POST", "/api/services", map[string]any{"name": "nginx", "op": "restart"})
	wantStatus(t, code, 200, "service restart dry-run", body)
	code, body = c.do("POST", "/api/services", map[string]any{"name": "nginx", "op": "destroy"})
	wantStatus(t, code, 400, "service invalid op", body)
	code, body = c.do("POST", "/api/services", map[string]any{"name": "", "op": "restart"})
	wantStatus(t, code, 400, "service empty name", body)
	code, body = c.do("POST", "/api/services", map[string]any{"name": "nginx;rm -rf /", "op": "restart"})
	wantStatus(t, code, 400, "service injection name", body)

	// File manager: mkdir/write/read/list/rename/upload/delete.
	// The dry-run agent may or may not have created the site folders,
	// so tolerate "already exists" while building the path.
	for _, p := range []string{"example.com", "example.com/public_html"} {
		code, body = c.do("POST", "/api/files/mkdir", map[string]any{"path": p})
		if code != 201 && code != 409 {
			t.Fatalf("mkdir %s: status %d (body %v)", p, code, body)
		}
	}
	code, body = c.do("POST", "/api/files/write", map[string]any{
		"path": "example.com/public_html/hello.txt", "content": "hello codEEnum"})
	wantStatus(t, code, 200, "file write", body)
	code, body = c.do("GET", "/api/files/read?path="+url.QueryEscape("example.com/public_html/hello.txt"), nil)
	wantStatus(t, code, 200, "file read", body)
	if body["content"] != "hello codEEnum" {
		t.Fatalf("file content = %v", body["content"])
	}
	code, body = c.do("GET", "/api/files?path="+url.QueryEscape("example.com/public_html"), nil)
	wantStatus(t, code, 200, "file list", body)
	items, _ := body["items"].([]any)
	found := false
	for _, it := range items {
		if m, ok := it.(map[string]any); ok && m["name"] == "hello.txt" {
			found = true
		}
	}
	if !found {
		t.Fatalf("hello.txt not in listing %v", body)
	}
	code, body = c.do("POST", "/api/files/rename", map[string]any{
		"from": "example.com/public_html/hello.txt",
		"to":   "example.com/public_html/index.txt"})
	wantStatus(t, code, 200, "file rename", body)

	// Upload: directory parts in the filename are stripped (basename only).
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("path", "example.com/public_html")
	fw, err := mw.CreateFormFile("file", "../../evil-upload.txt")
	if err != nil {
		t.Fatal(err)
	}
	fw.Write([]byte("uploaded"))
	mw.Close()
	req, err := http.NewRequest("POST", srv.URL+"/api/files/upload", &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	upBody := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&upBody)
	resp.Body.Close()
	wantStatus(t, resp.StatusCode, 201, "file upload", upBody)
	if upBody["name"] != "evil-upload.txt" {
		t.Fatalf("upload name = %v, want basename only", upBody["name"])
	}
	if _, err := os.Stat(filepath.Join(wwwDir, "example.com", "public_html", "evil-upload.txt")); err != nil {
		t.Fatalf("uploaded file not inside web root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "evil-upload.txt")); !os.IsNotExist(err) {
		t.Fatal("upload escaped the web root")
	}

	// Traversal is blocked for read and write.
	code, body = c.do("GET", "/api/files/read?path="+url.QueryEscape("../store.json"), nil)
	wantStatus(t, code, 400, "file read traversal", body)
	code, body = c.do("POST", "/api/files/write", map[string]any{
		"path": "../../evil.txt", "content": "x"})
	wantStatus(t, code, 400, "file write traversal", body)
	if _, err := os.Stat(filepath.Join(dataDir, "evil.txt")); !os.IsNotExist(err) {
		t.Fatal("traversal write escaped the web root")
	}
	// Symlink escape is blocked.
	link := filepath.Join(wwwDir, "escape-link")
	if err := os.Symlink(dataDir, link); err == nil {
		code, body = c.do("GET", "/api/files/read?path="+url.QueryEscape("escape-link/store.json"), nil)
		wantStatus(t, code, 400, "file read symlink escape", body)
		code, body = c.do("GET", "/api/files?path="+url.QueryEscape("escape-link"), nil)
		wantStatus(t, code, 400, "file list symlink escape", body)
		// But the symlink itself can be deleted.
		code, body = c.do("DELETE", "/api/files?path=escape-link", nil)
		wantStatus(t, code, 200, "delete symlink itself", body)
	}
	// Root cannot be deleted; non-empty folder needs recursive=1.
	code, body = c.do("DELETE", "/api/files?path=", nil)
	wantStatus(t, code, 400, "delete web root", body)
	code, body = c.do("DELETE", "/api/files?path="+url.QueryEscape("example.com/public_html"), nil)
	wantStatus(t, code, 409, "delete non-empty folder", body)
	code, body = c.do("DELETE", "/api/files?path="+url.QueryEscape("example.com/public_html/index.txt"), nil)
	wantStatus(t, code, 200, "delete file", body)
	code, body = c.do("DELETE", "/api/files?path="+url.QueryEscape("example.com")+"&recursive=1", nil)
	wantStatus(t, code, 200, "recursive delete folder", body)

	// Website delete goes through the agent, then the record is gone.
	code, body = c.do("DELETE", "/api/websites?id="+url.QueryEscape(siteID), nil)
	wantStatus(t, code, 200, "website delete", body)
	code, sites = c.doList("GET", "/api/websites")
	wantStatus(t, code, 200, "website list after delete", sites)
	if len(sites) != 0 {
		t.Fatalf("websites after delete = %v, want empty", sites)
	}
	code, body = c.do("DELETE", "/api/websites?id="+url.QueryEscape(siteID), nil)
	wantStatus(t, code, 404, "website delete again", body)
}

// Email/DNS are not live until real provisioning exists: POST, GET
// and DELETE all return 501 with a not-live error and store/list
// nothing, so legacy records (and any legacy email password) are
// never returned.
func TestEmailDNSRecordsNeverActive(t *testing.T) {
	t.Setenv("CE_ADMIN_PASSWORD", "")
	app := newApp(t.TempDir())
	// Seed pre-existing records as an older build left them: "active".
	app.s.Data["emails"] = []Record{
		{"id": "seed-email", "address": "old@example.com", "status": "active", "password": "legacy-plain-secret"},
	}
	app.s.Data["dns"] = []Record{
		{"id": "seed-dns", "name": "www", "type": "A", "value": "192.0.2.1", "status": "active"},
	}
	srv := httptest.NewServer(app.handler())
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	code, body := c.do("POST", "/api/setup", map[string]any{
		"User": "Agent", "Password": "correct-horse-battery", "Confirm": "correct-horse-battery"})
	wantStatus(t, code, 201, "setup", body)

	for _, tc := range []struct {
		path, seedID string
		rec          map[string]any
	}{
		{"/api/emails", "seed-email", map[string]any{"address": "hello@example.com", "quota_mb": "100", "status": "active"}},
		{"/api/dns", "seed-dns", map[string]any{"name": "www", "type": "A", "value": "192.0.2.1", "ttl": "3600", "status": "active"}},
	} {
		code, body = c.do("POST", tc.path, tc.rec)
		wantStatus(t, code, 501, "create blocked "+tc.path, body)
		errMsg, _ := body["error"].(string)
		if !strings.Contains(errMsg, "not live") ||
			body["status"] != notLiveStatus || body["provisioned"] != false {
			t.Fatalf("%s create error/status/provisioned = %v/%v/%v, want not-live error, %q, false",
				tc.path, body["error"], body["status"], body["provisioned"], notLiveStatus)
		}
		// GET and DELETE are 501 too (settled decision): legacy
		// records are never listed, so a legacy email password can
		// never be returned.
		for _, method := range []string{"GET", "DELETE"} {
			code, body = c.do(method, tc.path+"?id="+tc.seedID, nil)
			wantStatus(t, code, 501, method+" blocked "+tc.path, body)
			if body["status"] != notLiveStatus || body["provisioned"] != false {
				t.Fatalf("%s %s status/provisioned = %v/%v, want %q/false",
					method, tc.path, body["status"], body["provisioned"], notLiveStatus)
			}
		}
	}
}

// Records saved by the old build claimed active + ssl=true for a
// dry-run create (SSL email given, agent socket not present).
// Listing must repair them to pending (dry-run) with ssl=false,
// while a really-applied site keeps active + ssl=true.
func TestLegacyDryRunWebsiteAndDatabaseNormalised(t *testing.T) {
	t.Setenv("CE_ADMIN_PASSWORD", "")
	app := newApp(t.TempDir())
	app.s.Data["websites"] = []Record{
		{"id": "seed-dry", "domain": "example.com", "root": "/var/www/example.com/public_html",
			"email": "admin@example.com", "ssl": true, "status": "active",
			"agent_detail": "agent socket not present at /run/ce-panel/agent.sock; dry-run only, no changes applied"},
		{"id": "seed-real", "domain": "real.example.com", "root": "/var/www/real.example.com/public_html",
			"email": "admin@example.com", "ssl": true, "status": "active",
			"agent_detail": "certificate issued for real.example.com and www.real.example.com"},
	}
	app.s.Data["databases"] = []Record{
		{"id": "seed-db", "name": "appdb", "user": "appuser", "status": "active",
			"agent_detail": "agent socket not present at /run/ce-panel/agent.sock; dry-run only, no changes applied"},
	}
	srv := httptest.NewServer(app.handler())
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	code, body := c.do("POST", "/api/setup", map[string]any{
		"User": "Agent", "Password": "correct-horse-battery", "Confirm": "correct-horse-battery"})
	wantStatus(t, code, 201, "setup", body)

	code, sites := c.doList("GET", "/api/websites")
	wantStatus(t, code, 200, "legacy website list", sites)
	if len(sites) != 2 {
		t.Fatalf("legacy websites = %v, want 2", sites)
	}
	if sites[0]["status"] != pendingDryRunStatus || sites[0]["ssl"] != false ||
		sites[0]["provisioned"] != false {
		t.Fatalf("legacy dry-run website = %v, want pending (dry-run), ssl=false", sites[0])
	}
	if sites[1]["status"] != "active" || sites[1]["ssl"] != true ||
		sites[1]["provisioned"] != true {
		t.Fatalf("legacy real website = %v, want active, ssl=true", sites[1])
	}
	code, dbs := c.doList("GET", "/api/databases")
	wantStatus(t, code, 200, "legacy database list", dbs)
	if len(dbs) != 1 || dbs[0]["status"] != pendingDryRunStatus ||
		dbs[0]["provisioned"] != false {
		t.Fatalf("legacy dry-run database = %v, want pending (dry-run)", dbs)
	}
}

func TestPasswordHashingPBKDF2AndLegacy(t *testing.T) {
	salt, stored := hashPw("correct-password-1")
	if !strings.HasPrefix(stored, "pbkdf2-sha256$600000$") {
		t.Fatalf("stored hash not versioned PBKDF2: %q", stored)
	}
	if ok, rehash := verifyPw(stored, salt, "correct-password-1"); !ok || rehash {
		t.Fatalf("pbkdf2 verify ok=%v rehash=%v, want true/false", ok, rehash)
	}
	if ok, _ := verifyPw(stored, salt, "wrong-password-1"); ok {
		t.Fatal("pbkdf2 verify accepted wrong password")
	}
	// A hash stored at the old 210000 iterations must still verify and
	// be flagged for transparent rehash up to 600000 on login.
	oldSalt := []byte("0123456789abcdef")
	oldKey, err := pbkdf2.Key(sha256.New, "correct-password-1", oldSalt, 210000, 32)
	if err != nil {
		t.Fatal(err)
	}
	oldStored := fmt.Sprintf("pbkdf2-sha256$210000$%s$%s",
		hex.EncodeToString(oldSalt), hex.EncodeToString(oldKey))
	if ok, rehash := verifyPw(oldStored, "", "correct-password-1"); !ok || !rehash {
		t.Fatalf("210k verify ok=%v rehash=%v, want true/true", ok, rehash)
	}
	if ok, _ := verifyPw(oldStored, "", "wrong-password-1"); ok {
		t.Fatal("210k verify accepted wrong password")
	}
	// Legacy sha256(salt:pw) must still verify, flagged for rehash.
	legacySalt := "0123456789abcdef0123456789abcdef"
	legacy := legacyHashPw(legacySalt, "correct-password-1")
	if ok, rehash := verifyPw(legacy, legacySalt, "correct-password-1"); !ok || !rehash {
		t.Fatalf("legacy verify ok=%v rehash=%v, want true/true", ok, rehash)
	}
	if ok, _ := verifyPw(legacy, legacySalt, "wrong-password-1"); ok {
		t.Fatal("legacy verify accepted wrong password")
	}
	// Malformed stored hashes never verify.
	for _, bad := range []string{"pbkdf2-sha256$abc$x$y", "pbkdf2-sha256$99999999$00$00", ""} {
		if ok, _ := verifyPw(bad, legacySalt, "correct-password-1"); ok {
			t.Fatalf("malformed hash %q verified", bad)
		}
	}
}

func TestLoginThrottle(t *testing.T) {
	a := &App{}
	key := "203.0.113.7|agent"
	for i := 0; i < loginMaxFails; i++ {
		if a.loginLocked(key) != 0 {
			t.Fatalf("locked early after %d failures", i)
		}
		a.loginFailed(key)
	}
	if a.loginLocked(key) <= 0 {
		t.Fatal("not locked after max failures")
	}
	a.loginSucceeded(key)
	if a.loginLocked(key) != 0 {
		t.Fatal("success did not clear lockout")
	}
}

// Password verification must not hold the store lock: PBKDF2 at a high
// iteration count takes long enough to observe that another goroutine
// can take a.s.mu while the login is still verifying.
func TestLoginVerifyOutsideStoreLock(t *testing.T) {
	t.Setenv("CE_ADMIN_PASSWORD", "")
	dataDir := t.TempDir()
	t.Setenv("CE_WWW_DIR", filepath.Join(dataDir, "www"))
	a := newApp(dataDir)
	salt := []byte("0123456789abcdef")
	key, err := pbkdf2.Key(sha256.New, "correct-password-1", salt, 1500000, 32)
	if err != nil {
		t.Fatal(err)
	}
	a.s.mu.Lock()
	a.s.Admin.User = "Agent"
	a.s.Admin.Salt = hex.EncodeToString(salt)
	a.s.Admin.Hash = fmt.Sprintf("pbkdf2-sha256$1500000$%s$%s",
		hex.EncodeToString(salt), hex.EncodeToString(key))
	a.s.mu.Unlock()

	req := httptest.NewRequest("POST", "/api/login",
		strings.NewReader(`{"User":"Agent","Password":"correct-password-1"}`))
	req.RemoteAddr = "203.0.113.7:12345"
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.login(rec, req)
	}()
	storeFreeDuringVerify := false
	deadline := time.Now().Add(10 * time.Second)
	for !storeFreeDuringVerify && time.Now().Before(deadline) {
		select {
		case <-done:
			t.Fatal("login finished before the store lock was observed free")
		default:
		}
		if a.s.mu.TryLock() {
			// Confirm the login is still running while we hold it.
			select {
			case <-done:
			default:
				storeFreeDuringVerify = true
			}
			a.s.mu.Unlock()
		}
		time.Sleep(5 * time.Millisecond)
	}
	<-done
	if !storeFreeDuringVerify {
		t.Fatal("store lock was held during password verification")
	}
	if rec.Code != 200 {
		t.Fatalf("login status %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
}

// Concurrent logins against a legacy hash both succeed and the stored
// hash ends up upgraded to PBKDF2 (snapshot/re-lock must not reject
// the second login or trust stale credentials).
func TestConcurrentLegacyLogins(t *testing.T) {
	t.Setenv("CE_ADMIN_PASSWORD", "")
	dataDir := t.TempDir()
	t.Setenv("CE_WWW_DIR", filepath.Join(dataDir, "www"))
	a := newApp(dataDir)
	legacySalt := "0123456789abcdef0123456789abcdef"
	a.s.mu.Lock()
	a.s.Admin.User = "Agent"
	a.s.Admin.Salt = legacySalt
	a.s.Admin.Hash = legacyHashPw(legacySalt, "correct-password-1")
	a.s.mu.Unlock()

	codes := make([]int, 2)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := httptest.NewRequest("POST", "/api/login",
				strings.NewReader(`{"User":"Agent","Password":"correct-password-1"}`))
			req.RemoteAddr = fmt.Sprintf("203.0.113.%d:12345", 10+i)
			rec := httptest.NewRecorder()
			a.login(rec, req)
			codes[i] = rec.Code
		}(i)
	}
	wg.Wait()
	for i, code := range codes {
		if code != 200 {
			t.Fatalf("concurrent legacy login %d status %d, want 200", i, code)
		}
	}
	a.s.mu.Lock()
	stored := a.s.Admin.Hash
	a.s.mu.Unlock()
	if !strings.HasPrefix(stored, "pbkdf2-sha256$600000$") {
		t.Fatalf("stored hash not upgraded after legacy login: %q", stored)
	}
}

// CE_BIND (check-3): only loopback and Tailscale allowed; LAN,
// link-local, public, all-interface and hostname binds refused.
func TestValidateBind(t *testing.T) {
	for _, ok := range []string{"127.0.0.1", "localhost", "100.64.0.1",
		"100.64.1.1", "100.127.255.1", "::1", "fd7a:115c:a1e0::1"} {
		if err := validateBind(ok); err != nil {
			t.Fatalf("validateBind(%q) refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0", "::", "8.8.8.8", "203.0.113.7",
		"10.0.0.5", "172.16.0.5", "192.168.1.5", "fd00::1", "fe80::1",
		"100.63.0.1", "100.128.0.1", "172.32.0.1", "example.com",
		"panel.example.com", "", "999.1.1.1", "224.0.0.1"} {
		if err := validateBind(bad); err == nil {
			t.Fatalf("validateBind(%q) allowed, want refusal", bad)
		}
	}
}

// Setup-order evidence + body limits:
//   - login before setup is 409 even with an oversized body;
//   - unauthenticated Email/DNS is 401 (auth before 501), then 501;
//   - oversized setup/login/settings/API bodies are 413;
//   - second setup is 409 even with an oversized body.
func TestSetupOrderAndBodyLimits(t *testing.T) {
	t.Setenv("CE_ADMIN_PASSWORD", "")
	srv := httptest.NewServer(newApp(t.TempDir()).handler())
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	big := strings.Repeat("x", maxAuthJSONBytes+1024)
	raw := func(method, path, body string) int {
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	if code := raw("POST", "/api/login", `{"User":"Agent","Password":"`+big+`"}`); code != 409 {
		t.Fatalf("login before setup (oversized) = %d, want 409", code)
	}
	for _, p := range []string{"/api/emails", "/api/dns"} {
		code, body := c.do("POST", p, map[string]any{"x": "y"})
		wantStatus(t, code, 401, "anon POST "+p+" auth before 501", body)
	}
	if code := raw("POST", "/api/setup", `{"User":"Agent","Password":"`+big+`","Confirm":"`+big+`"}`); code != 413 {
		t.Fatalf("oversized setup = %d, want 413", code)
	}
	code, body := c.do("POST", "/api/setup", map[string]any{
		"User": "Agent", "Password": "correct-horse-battery", "Confirm": "correct-horse-battery"})
	wantStatus(t, code, 201, "setup", body)
	if code := raw("POST", "/api/setup", `{"User":"Agent","Password":"`+big+`"}`); code != 409 {
		t.Fatalf("second setup (oversized) = %d, want 409", code)
	}
	for _, p := range []string{"/api/emails", "/api/dns"} {
		code, body = c.do("POST", p, map[string]any{"x": "y"})
		wantStatus(t, code, 501, "auth POST "+p, body)
	}
	if code := raw("POST", "/api/login", `{"User":"Agent","Password":"`+big+`"}`); code != 413 {
		t.Fatalf("oversized login = %d, want 413", code)
	}
	if code := raw("POST", "/api/settings", `{"panel_name":"`+big+`"}`); code != 413 {
		t.Fatalf("oversized settings = %d, want 413", code)
	}
	bigAPI := strings.Repeat("y", maxJSONBytes+1024)
	if code := raw("POST", "/api/websites", `{"domain":"`+bigAPI+`.example.com"}`); code != 413 {
		t.Fatalf("oversized website create = %d, want 413", code)
	}
	if code := raw("POST", "/api/websites", `{"domain":"ok.example.com"} {"extra":1}`); code != 400 {
		t.Fatalf("trailing JSON = %d, want 400", code)
	}
}

// Legacy normalisation is persisted to store.json on load, not only
// applied to list responses.
func TestLegacyNormalisationPersistedOnLoad(t *testing.T) {
	t.Setenv("CE_ADMIN_PASSWORD", "")
	dir := t.TempDir()
	legacy := map[string]any{
		"admin":    map[string]any{"user": "", "salt": "", "hash": ""},
		"settings": map[string]any{"panel_name": "CE Panel", "panel_port": 12321},
		"data": map[string]any{
			"websites": []map[string]any{{"id": "w1", "domain": "example.com",
				"ssl": true, "status": "active",
				"agent_detail": "agent socket not present; dry-run only, no changes applied"}},
			"emails": []map[string]any{{"id": "e1", "address": "old@example.com", "status": "active", "password": "legacy-plain-secret", "passwd": "x"}},
			"dns":    []map[string]any{{"id": "d1", "name": "www", "type": "A", "value": "192.0.2.1", "status": "active"}},
		},
		"audit": []any{},
	}
	b, _ := json.Marshal(legacy)
	if err := os.WriteFile(filepath.Join(dir, "store.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	_ = newApp(dir) // load + verify-save must persist the repair
	out, err := os.ReadFile(filepath.Join(dir, "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	var store struct {
		Data map[string][]map[string]any `json:"data"`
	}
	if err := json.Unmarshal(out, &store); err != nil {
		t.Fatal(err)
	}
	w := store.Data["websites"][0]
	if w["status"] != pendingDryRunStatus || w["ssl"] != false || w["provisioned"] != false {
		t.Fatalf("persisted legacy website = %v, want pending (dry-run), ssl=false", w)
	}
	for _, coll := range []string{"emails", "dns"} {
		r := store.Data[coll][0]
		if r["status"] != notLiveStatus || r["provisioned"] != false {
			t.Fatalf("persisted legacy %s = %v, want %q, provisioned=false", coll, r, notLiveStatus)
		}
	}
	if _, ok := store.Data["emails"][0]["password"]; ok {
		t.Fatalf("legacy email password persisted: %v", store.Data["emails"][0])
	}
	if strings.Contains(string(out), "legacy-plain-secret") {
		t.Fatal("legacy email password still in store.json")
	}
}

// DNS GET is 501 (not live); website creation stops at its cap
// before any agent work.
func TestRecordCaps(t *testing.T) {
	t.Setenv("CE_ADMIN_PASSWORD", "")
	app := newApp(t.TempDir())
	for i := 0; i < maxDNSRecords+5; i++ {
		app.s.Data["dns"] = append(app.s.Data["dns"],
			Record{"id": fmt.Sprint(i), "name": "www", "type": "A", "value": "192.0.2.1", "status": "active"})
	}
	for i := 0; i < maxWebsites; i++ {
		app.s.Data["websites"] = append(app.s.Data["websites"],
			Record{"id": fmt.Sprint(i), "domain": fmt.Sprintf("s%d.example.com", i), "status": "active", "applied": true})
	}
	srv := httptest.NewServer(app.handler())
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	code, body := c.do("POST", "/api/setup", map[string]any{
		"User": "Agent", "Password": "correct-horse-battery", "Confirm": "correct-horse-battery"})
	wantStatus(t, code, 201, "setup", body)

	// DNS GET is 501 (not live), however many legacy records exist.
	code, body = c.do("GET", "/api/dns", nil)
	wantStatus(t, code, 501, "dns GET not live", body)
	code, body = c.do("POST", "/api/websites", map[string]any{"domain": "one-more.example.com"})
	wantStatus(t, code, 409, "website cap", body)
}

func TestResolvePanelPortStoredWins(t *testing.T) {
	cases := []struct {
		settings map[string]any
		env      string
		want     string
	}{
		{map[string]any{"panel_port": float64(23456)}, "12321", "23456"},
		{map[string]any{"panel_port": 23456}, "", "23456"},
		{map[string]any{}, "23456", "23456"},
		{map[string]any{}, "", "12321"},
		{map[string]any{"panel_port": float64(70000)}, "23456", "23456"},
		{map[string]any{"panel_port": "bad"}, "bad", "12321"},
	}
	for _, tc := range cases {
		if got := resolvePanelPort(tc.settings, tc.env); got != tc.want {
			t.Errorf("resolvePanelPort(%v, %q) = %s, want %s", tc.settings, tc.env, got, tc.want)
		}
	}
}
