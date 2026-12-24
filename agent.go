package main

// CE Panel root agent (codEEnum).
//
// The panel process never runs privileged commands itself. It sends typed
// JSON-lines requests over a Unix socket to this agent (RunAgent), which is
// the only component meant to run as root. Every external command is run
// with exec.Command and typed arguments — never a shell string — and every
// request is validated against an allowlist before anything is touched.
//
// Configuration is via environment variables so tests (and unusual installs)
// can redirect every path and binary:
//
//	CE_AGENT_SOCKET     socket path      (default /run/ce-panel/agent.sock)
//	CE_AGENT_LOCAL=1    execute in-process instead of dialling the socket
//	CE_AGENT_GROUP      optional group to chown the socket to
//	CE_WWW_DIR          web root base    (default /var/www)
//	CE_PHP_POOL_DIR     PHP-FPM pool dir (default: detect /etc/php/*/fpm/pool.d)
//	CE_PHP_SOCK_DIR     PHP-FPM sockets  (default /run/php)
//	CE_PHP_FPM_UNIT     PHP-FPM systemd unit (default: from pool dir version)
//	CE_NGINX_AVAILABLE  vhost dir        (default /etc/nginx/sites-available)
//	CE_NGINX_ENABLED    enabled dir      (default /etc/nginx/sites-enabled)
//	CE_NGINX_BIN        nginx binary     (default nginx)
//	CE_SYSTEMCTL_BIN    systemctl binary (default systemctl)
//	CE_MYSQL_BIN        mariadb/mysql    (default mariadb, fallback mysql)
//	CE_CERTBOT_BIN      certbot binary   (default certbot)
//	CE_LE_DIR           Let's Encrypt    (default /etc/letsencrypt)

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Agent socket messages are typed and small; cap reads both ways so a
// malformed peer cannot stream unbounded JSON into panel or agent.
const maxAgentMessageBytes = 1 << 20

// AgentRequest is one typed operation for the root agent.
type AgentRequest struct {
	Action   string `json:"action"`
	Domain   string `json:"domain,omitempty"`
	Root     string `json:"root,omitempty"`
	Name     string `json:"name,omitempty"`
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
	Email    string `json:"email,omitempty"`
	Service  string `json:"service,omitempty"`
	Op       string `json:"op,omitempty"`
	SSL      bool   `json:"ssl,omitempty"`
}

// AgentResponse is the agent's reply to one AgentRequest.
//
// Applied is true only when the agent actually applied the change
// (socket or in-process execution). A dry-run reply (no agent socket)
// always has Applied=false, so callers must not report the record as
// active/live. SSLIssued is true only when a certificate was really
// issued and the vhost rewritten; requesting SSL, or supplying an SSL
// email, never sets it.
type AgentResponse struct {
	OK        bool     `json:"ok"`
	Applied   bool     `json:"applied"`
	SSLIssued bool     `json:"ssl_issued"`
	Error     string   `json:"error,omitempty"`
	Detail    string   `json:"detail,omitempty"`
	Password  string   `json:"password,omitempty"`
	Services  []Record `json:"services,omitempty"`
}

type Agent struct{ dataDir string }

func NewAgent(d string) *Agent { return &Agent{d} }

// ---------------------------------------------------------------------------
// Environment / paths
// ---------------------------------------------------------------------------

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func agentSocketPath() string { return envOr("CE_AGENT_SOCKET", "/run/ce-panel/agent.sock") }
func wwwDir() string          { return filepath.Clean(envOr("CE_WWW_DIR", "/var/www")) }
func phpSockDir() string      { return filepath.Clean(envOr("CE_PHP_SOCK_DIR", "/run/php")) }
func nginxAvailableDir() string {
	return filepath.Clean(envOr("CE_NGINX_AVAILABLE", "/etc/nginx/sites-available"))
}
func nginxEnabledDir() string {
	return filepath.Clean(envOr("CE_NGINX_ENABLED", "/etc/nginx/sites-enabled"))
}
func leDir() string        { return filepath.Clean(envOr("CE_LE_DIR", "/etc/letsencrypt")) }
func nginxBin() string     { return envOr("CE_NGINX_BIN", "nginx") }
func systemctlBin() string { return envOr("CE_SYSTEMCTL_BIN", "systemctl") }
func certbotBin() string   { return envOr("CE_CERTBOT_BIN", "certbot") }
func phpSockPath(domain string) string {
	return filepath.Join(phpSockDir(), "ce-"+domain+".sock")
}
func vhostPath(domain string) string {
	return filepath.Join(nginxAvailableDir(), "ce-"+domain)
}
func vhostLinkPath(domain string) string {
	return filepath.Join(nginxEnabledDir(), "ce-"+domain)
}

// phpPoolDir returns the PHP-FPM pool directory, or "" when PHP-FPM is not
// installed (no /etc/php/*/fpm/pool.d) and CE_PHP_POOL_DIR is unset.
func phpPoolDir() string {
	if v := strings.TrimSpace(os.Getenv("CE_PHP_POOL_DIR")); v != "" {
		return filepath.Clean(v)
	}
	matches, _ := filepath.Glob("/etc/php/*/fpm/pool.d")
	if len(matches) == 0 {
		return ""
	}
	sort.Strings(matches)
	return matches[len(matches)-1] // highest version last
}

// phpFPMUnit derives the systemd unit (e.g. php8.3-fpm) from the pool dir
// version, honouring CE_PHP_FPM_UNIT when set.
func phpFPMUnit(poolDir string) string {
	if v := strings.TrimSpace(os.Getenv("CE_PHP_FPM_UNIT")); v != "" {
		return v
	}
	parts := strings.Split(filepath.ToSlash(poolDir), "/")
	for i, p := range parts {
		if p == "php" && i+1 < len(parts) && phpVersionRe.MatchString(parts[i+1]) {
			return "php" + parts[i+1] + "-fpm"
		}
	}
	return "php-fpm"
}

func mysqlBin() string {
	if v := strings.TrimSpace(os.Getenv("CE_MYSQL_BIN")); v != "" {
		return v
	}
	if p, err := exec.LookPath("mariadb"); err == nil {
		return p
	}
	if p, err := exec.LookPath("mysql"); err == nil {
		return p
	}
	return "mariadb"
}

// ---------------------------------------------------------------------------
// Validation (allowlist only)
// ---------------------------------------------------------------------------

var (
	agentDomainRe  = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	agentEmailRe   = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)
	agentDBIdentRe = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	phpServiceRe   = regexp.MustCompile(`^php([0-9]+(\.[0-9]+)?)?-fpm$`)
	phpVersionRe   = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
)

func agentValidDomain(domain string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(domain))
	if len(d) == 0 || len(d) > 253 || !agentDomainRe.MatchString(d) {
		return "", fmt.Errorf("invalid domain %q", domain)
	}
	return d, nil
}

func agentValidEmail(email string) (string, error) {
	e := strings.TrimSpace(email)
	if len(e) > 254 || !agentEmailRe.MatchString(e) {
		return "", fmt.Errorf("invalid email %q", email)
	}
	return e, nil
}

var allowedServices = map[string]bool{
	"nginx": true, "mariadb": true, "mysql": true, "ssh": true, "cron": true,
}

func agentValidService(service string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(service))
	if allowedServices[s] || phpServiceRe.MatchString(s) {
		return s, nil
	}
	return "", fmt.Errorf("service %q is not allowlisted", service)
}

var allowedOps = map[string]bool{
	"start": true, "stop": true, "restart": true, "reload": true, "status": true,
}

func agentValidOp(op string) (string, error) {
	o := strings.ToLower(strings.TrimSpace(op))
	if allowedOps[o] {
		return o, nil
	}
	return "", fmt.Errorf("operation %q is not allowlisted", op)
}

// resolveRoot returns the docroot for a domain, rejecting any root outside
// CE_WWW_DIR (including via symlinks in existing path components).
func resolveRoot(domain, root string) (string, error) {
	base := wwwDir()
	if !filepath.IsAbs(base) {
		return "", fmt.Errorf("CE_WWW_DIR must be an absolute path")
	}
	r := strings.TrimSpace(root)
	if r == "" {
		r = filepath.Join(base, domain, "public_html")
	}
	if !filepath.IsAbs(r) || strings.ContainsAny(r, "\n\r;{}") {
		return "", fmt.Errorf("unsafe root %q", root)
	}
	r = filepath.Clean(r)
	if !withinDir(base, r) {
		return "", fmt.Errorf("root %q is outside %s", root, base)
	}
	// Symlink check on the longest existing prefix of both paths.
	if realBase, err := filepath.EvalSymlinks(base); err == nil {
		if realRoot, ok := evalExistingPrefix(r); ok && !withinDir(realBase, realRoot) {
			return "", fmt.Errorf("root %q resolves outside %s", root, base)
		}
	}
	return r, nil
}

func withinDir(base, path string) bool {
	if path == base {
		return false
	}
	return strings.HasPrefix(path, base+string(filepath.Separator))
}

// evalExistingPrefix resolves symlinks in the longest existing prefix of
// path and re-appends the non-existing remainder.
func evalExistingPrefix(path string) (string, bool) {
	rest := ""
	p := path
	for {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			if rest == "" {
				return real, true
			}
			return filepath.Join(real, rest), true
		}
		parent := filepath.Dir(p)
		if parent == p {
			return "", false
		}
		rest = filepath.Join(filepath.Base(p), rest)
		p = parent
	}
}

// validateRequest checks a request against the allowlist without applying
// anything. It is used by dispatch and by dry-run calls alike.
func validateRequest(req AgentRequest) error {
	switch req.Action {
	case "website.create", "website.delete":
		domain, err := agentValidDomain(req.Domain)
		if err != nil {
			return err
		}
		if _, err := resolveRoot(domain, req.Root); err != nil {
			return err
		}
		if req.Action == "website.create" && req.SSL && req.Email != "" {
			if _, err := agentValidEmail(req.Email); err != nil {
				return err
			}
		}
	case "ssl.issue":
		domain, err := agentValidDomain(req.Domain)
		if err != nil {
			return err
		}
		if _, err := agentValidEmail(req.Email); err != nil {
			return err
		}
		if _, err := resolveRoot(domain, req.Root); err != nil {
			return err
		}
	case "database.create":
		if !agentDBIdentRe.MatchString(req.Name) {
			return fmt.Errorf("invalid database name %q", req.Name)
		}
		u := req.User
		if u == "" {
			u = req.Name
		}
		if !agentDBIdentRe.MatchString(u) {
			return fmt.Errorf("invalid database user %q", req.User)
		}
		if strings.ContainsAny(req.Password, "\x00\n\r") {
			return fmt.Errorf("invalid database password")
		}
	case "database.delete":
		if !agentDBIdentRe.MatchString(req.Name) {
			return fmt.Errorf("invalid database name %q", req.Name)
		}
		if req.User != "" && !agentDBIdentRe.MatchString(req.User) {
			return fmt.Errorf("invalid database user %q", req.User)
		}
	case "service.action":
		if _, err := agentValidService(req.Service); err != nil {
			return err
		}
		if _, err := agentValidOp(req.Op); err != nil {
			return err
		}
	case "service.status":
		if req.Service != "" {
			if _, err := agentValidService(req.Service); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("action %q is not allowlisted", req.Action)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Small helpers: atomic writes, backups, typed command execution
// ---------------------------------------------------------------------------

// atomicWriteFile writes data to path via a temp file in the same directory
// plus rename, with mode 0644.
func atomicWriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".ce-panel-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

type fileBackup struct {
	path       string
	exists     bool
	isSymlink  bool
	linkTarget string
	data       []byte
}

func captureFile(path string) fileBackup {
	b := fileBackup{path: path}
	info, err := os.Lstat(path)
	if err != nil {
		return b
	}
	b.exists = true
	if info.Mode()&os.ModeSymlink != 0 {
		b.isSymlink = true
		b.linkTarget, _ = os.Readlink(path)
		return b
	}
	b.data, _ = os.ReadFile(path)
	return b
}

func (b fileBackup) restore() error {
	if !b.exists {
		if err := os.Remove(b.path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if b.isSymlink {
		if err := os.MkdirAll(filepath.Dir(b.path), 0755); err != nil {
			return err
		}
		_ = os.Remove(b.path)
		return os.Symlink(b.linkTarget, b.path)
	}
	return atomicWriteFile(b.path, b.data)
}

func restoreAll(backups []fileBackup) string {
	var problems []string
	for _, b := range backups {
		if err := b.restore(); err != nil {
			problems = append(problems, fmt.Sprintf("restore %s: %v", b.path, err))
		}
	}
	if len(problems) > 0 {
		return "; rollback problems: " + strings.Join(problems, "; ")
	}
	return "; previous configuration restored"
}

// runCmd runs a typed command (never a shell) and returns trimmed
// output. Every command has a hard timeout so a hung systemctl/mysql/
// certbot cannot wedge the agent (and its serialised mutation queue).
func runCmd(name string, args ...string) (string, error) {
	return runCmdTimeout(2*time.Minute, name, args...)
}

func runCmdTimeout(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("%s timed out after %s", name, timeout)
	}
	s := strings.TrimSpace(string(out))
	if len(s) > 4000 {
		s = s[:4000] + "...(truncated)"
	}
	return s, err
}

func nginxTest() (string, error) { return runCmd(nginxBin(), "-t") }

// reloadService reloads a unit, returning a human-readable note. Failures
// are reported, not fatal: the config on disk is already valid.
func reloadService(unit string) string {
	out, err := runCmd(systemctlBin(), "reload", unit)
	if err != nil {
		if out != "" {
			return fmt.Sprintf("reload %s failed: %v (%s)", unit, err, out)
		}
		return fmt.Sprintf("reload %s failed: %v", unit, err)
	}
	return fmt.Sprintf("reloaded %s", unit)
}

func errResponse(format string, args ...any) AgentResponse {
	return AgentResponse{OK: false, Error: fmt.Sprintf(format, args...)}
}

// ---------------------------------------------------------------------------
// Config generation
// ---------------------------------------------------------------------------

func phpPoolConf(domain, root string) string {
	return fmt.Sprintf(`; CE Panel PHP-FPM pool for %s (codEEnum) — 1GB server budget
[ce-%s]
user = www-data
group = www-data
listen = %s
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 2
pm.process_idle_timeout = 10s
pm.max_requests = 500
chdir = /
php_admin_value[memory_limit] = 128M
php_admin_value[open_basedir] = %s:/tmp
php_admin_value[upload_tmp_dir] = /tmp
php_admin_value[session.save_path] = /tmp
`, domain, domain, phpSockPath(domain), root)
}

func nginxServerBlock(domain, root string, ssl bool) string {
	var b strings.Builder
	b.WriteString("# CE Panel vhost for " + domain + " (codEEnum)\n")
	if ssl {
		// Plain HTTP: keep ACME challenge, redirect everything else.
		fmt.Fprintf(&b, `server {
    listen 80;
    listen [::]:80;
    server_name %s www.%s;

    location /.well-known/acme-challenge/ {
        root %s;
        try_files $uri =404;
    }
    location / {
        return 301 https://$host$request_uri;
    }
}

`, domain, domain, root)
	}
	b.WriteString("server {\n")
	if ssl {
		certDir := filepath.Join(leDir(), "live", domain)
		fmt.Fprintf(&b, `    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
`, filepath.Join(certDir, "fullchain.pem"), filepath.Join(certDir, "privkey.pem"))
	} else {
		b.WriteString("    listen 80;\n    listen [::]:80;\n")
	}
	fmt.Fprintf(&b, `    server_name %s www.%s;
    root %s;
    index index.php index.html;
    client_max_body_size 32m;

    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;
`, domain, domain, root)
	if ssl {
		b.WriteString("    add_header Strict-Transport-Security \"max-age=31536000\" always;\n")
	}
	fmt.Fprintf(&b, `
    location / {
        try_files $uri $uri/ =404;
    }

    location /.well-known/acme-challenge/ {
        try_files $uri =404;
    }

    location ~ \.php$ {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_pass unix:%s;
        fastcgi_read_timeout 60s;
    }

    location ~ /\.ht {
        deny all;
    }
}
`, phpSockPath(domain))
	return b.String()
}

// GenerateVhost writes a dry-run Nginx vhost into data/generated. It applies
// nothing to a live Nginx; use Call with website.create for the real thing.
func (a *Agent) GenerateVhost(domain, root string) (string, error) {
	d, err := agentValidDomain(domain)
	if err != nil {
		return "", err
	}
	r := strings.TrimSpace(root)
	if r == "" {
		r = filepath.Join(wwwDir(), d, "public_html")
	}
	if strings.Contains(r, "..") || strings.ContainsAny(r, ";\n\r{}") {
		return "", fmt.Errorf("unsafe root")
	}
	conf := "# CE Panel dry-run vhost for " + d + " — not applied\n" +
		nginxServerBlock(d, filepath.Clean(r), false)
	p := filepath.Join(a.dataDir, "generated", d+".conf")
	if err := atomicWriteFile(p, []byte(conf)); err != nil {
		return "", err
	}
	return p, nil
}

// Services reports the status of the known services via systemctl
// is-active. Mail/DNS units are listed only as not live: CE Panel
// provisions no mail or DNS server yet, so postfix/dovecot/bind9 must
// never look like live, panel-managed services (no status probe, no
// actions — agentValidService does not allowlist them either).
func (a *Agent) Services() []Record {
	names := []string{"nginx", "php-fpm", "mariadb", "mysql", "ssh", "cron"}
	out := make([]Record, 0, len(names)+3)
	for _, n := range names {
		out = append(out, Record{"name": n, "status": serviceStatus(n), "provisioned": true})
	}
	for _, n := range []string{"postfix", "dovecot", "bind9"} {
		out = append(out, Record{"name": n, "status": "not live (not provisioned)", "provisioned": false})
	}
	return out
}

func serviceStatus(name string) string {
	if _, err := exec.LookPath(systemctlBin()); err != nil {
		// A configured path that does not exist also lands here.
		if _, statErr := os.Stat(systemctlBin()); statErr != nil {
			return "unknown"
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, _ := exec.CommandContext(ctx, systemctlBin(), "is-active", name).Output() // typed args, no shell
	status := strings.TrimSpace(string(b))
	if status == "" {
		status = "inactive"
	}
	return status
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

func (a *Agent) websiteCreate(req AgentRequest) AgentResponse {
	domain, err := agentValidDomain(req.Domain)
	if err != nil {
		return errResponse("%v", err)
	}
	root, err := resolveRoot(domain, req.Root)
	if err != nil {
		return errResponse("%v", err)
	}

	if err := os.MkdirAll(root, 0755); err != nil {
		return errResponse("create docroot: %v", err)
	}
	// Agent runs as root; PHP (www-data) must be able to write uploads/cache
	// and the panel file manager (cepanel) to edit. Best-effort chown of the
	// site dir + docroot to www-data when that user exists (real server);
	// silently skipped in local/test mode.
	if os.Geteuid() == 0 {
		if u, err := user.Lookup("www-data"); err == nil {
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(u.Gid)
			_ = os.Chown(filepath.Dir(root), uid, gid)
			_ = os.Chown(root, uid, gid)
		}
	}
	index := filepath.Join(root, "index.html")
	if _, err := os.Stat(index); os.IsNotExist(err) {
		page := "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>" + domain +
			"</title></head><body><h1>" + domain + "</h1><p>Site created by CE Panel (codEEnum).</p></body></html>\n"
		if err := atomicWriteFile(index, []byte(page)); err != nil {
			return errResponse("create index.html: %v", err)
		}
	}

	poolDir := phpPoolDir()
	poolPath := ""
	if poolDir != "" {
		poolPath = filepath.Join(poolDir, "ce-"+domain+".conf")
	}
	vhost := vhostPath(domain)
	link := vhostLinkPath(domain)

	backups := []fileBackup{captureFile(vhost), captureFile(link)}
	if poolPath != "" {
		backups = append(backups, captureFile(poolPath))
	}

	notes := []string{"docroot " + root}
	if poolPath != "" {
		if err := atomicWriteFile(poolPath, []byte(phpPoolConf(domain, root))); err != nil {
			return errResponse("write PHP-FPM pool: %v%s", err, restoreAll(backups))
		}
		notes = append(notes, "PHP-FPM pool "+poolPath)
	} else {
		notes = append(notes, "PHP-FPM pool skipped: no PHP-FPM pool directory found")
	}
	if err := atomicWriteFile(vhost, []byte(nginxServerBlock(domain, root, false))); err != nil {
		return errResponse("write vhost: %v%s", err, restoreAll(backups))
	}
	if err := os.MkdirAll(filepath.Dir(link), 0755); err != nil {
		return errResponse("create enabled dir: %v%s", err, restoreAll(backups))
	}
	_ = os.Remove(link)
	if err := os.Symlink(vhost, link); err != nil {
		return errResponse("enable vhost: %v%s", err, restoreAll(backups))
	}
	notes = append(notes, "vhost "+vhost+" enabled")

	if out, err := nginxTest(); err != nil {
		return errResponse("nginx -t failed: %v (%s)%s", err, out, restoreAll(backups))
	}
	notes = append(notes, reloadService("nginx"))
	if poolPath != "" {
		notes = append(notes, reloadService(phpFPMUnit(poolDir)))
	}

	resp := AgentResponse{OK: true, Detail: strings.Join(notes, "; ")}
	if req.SSL {
		if strings.TrimSpace(req.Email) == "" {
			resp.Detail += "; SSL requested but not issued: email is required"
		} else {
			sslResp := a.sslIssue(AgentRequest{Action: "ssl.issue", Domain: domain, Root: root, Email: req.Email})
			if !sslResp.OK {
				// The website itself was applied; only SSL failed.
				// Say so explicitly so the panel records the site as
				// active with ssl=false instead of losing it.
				return AgentResponse{OK: false, Applied: true, SSLIssued: false,
					Error: "website created but SSL failed: " + sslResp.Error, Detail: resp.Detail}
			}
			resp.SSLIssued = true
			resp.Detail += "; " + sslResp.Detail
		}
	}
	return resp
}

func (a *Agent) websiteDelete(req AgentRequest) AgentResponse {
	domain, err := agentValidDomain(req.Domain)
	if err != nil {
		return errResponse("%v", err)
	}
	root, err := resolveRoot(domain, req.Root)
	if err != nil {
		return errResponse("%v", err)
	}
	poolDir := phpPoolDir()
	poolPath := ""
	if poolDir != "" {
		poolPath = filepath.Join(poolDir, "ce-"+domain+".conf")
	}
	paths := []string{vhostPath(domain), vhostLinkPath(domain)}
	if poolPath != "" {
		paths = append(paths, poolPath)
	}
	backups := make([]fileBackup, 0, len(paths))
	for _, p := range paths {
		backups = append(backups, captureFile(p))
	}
	removed := []string{}
	for _, p := range paths {
		if err := os.Remove(p); err == nil {
			removed = append(removed, p)
		} else if !os.IsNotExist(err) {
			return errResponse("remove %s: %v%s", p, err, restoreAll(backups))
		}
	}
	if out, err := nginxTest(); err != nil {
		return errResponse("nginx -t failed: %v (%s)%s", err, out, restoreAll(backups))
	}
	notes := []string{}
	if len(removed) > 0 {
		notes = append(notes, "removed "+strings.Join(removed, ", "))
	} else {
		notes = append(notes, "no vhost/pool files found for "+domain)
	}
	notes = append(notes, reloadService("nginx"))
	if poolPath != "" {
		notes = append(notes, reloadService(phpFPMUnit(poolDir)))
	}
	notes = append(notes, "docroot files kept at "+root)
	return AgentResponse{OK: true, Detail: strings.Join(notes, "; ")}
}

// sqlEscape escapes a string literal for MariaDB/MySQL: backslashes doubled,
// single quotes doubled (standard SQL, safe under any sql_mode).
func sqlEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `''`)
	return s
}

func generatePassword(n int) (string, error) {
	const charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	var b strings.Builder
	for i := 0; i < n; i++ {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		if err != nil {
			return "", err
		}
		b.WriteByte(charset[idx.Int64()])
	}
	return b.String(), nil
}

func (a *Agent) databaseCreate(req AgentRequest) AgentResponse {
	name, user := req.Name, req.User
	if user == "" {
		user = name
	}
	if !agentDBIdentRe.MatchString(name) {
		return errResponse("invalid database name %q", req.Name)
	}
	if !agentDBIdentRe.MatchString(user) {
		return errResponse("invalid database user %q", req.User)
	}
	password := req.Password
	if password == "" {
		generated, err := generatePassword(24)
		if err != nil {
			return errResponse("generate password: %v", err)
		}
		password = generated
	}
	if strings.ContainsAny(password, "\x00\n\r") {
		return errResponse("invalid database password")
	}
	// Identifiers are regex-validated above; the password is escaped.
	// The whole SQL is one typed argument, never a shell string.
	sql := fmt.Sprintf(
		"CREATE DATABASE IF NOT EXISTS `%s`; "+
			"CREATE USER IF NOT EXISTS '%s'@'localhost' IDENTIFIED BY '%s'; "+
			"ALTER USER '%s'@'localhost' IDENTIFIED BY '%s'; "+
			"GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'localhost'; "+
			"FLUSH PRIVILEGES;",
		name, user, sqlEscape(password), user, sqlEscape(password), name, user)
	if out, err := runCmd(mysqlBin(), "-uroot", "-e", sql); err != nil {
		return errResponse("create database: %v (%s)", err, out)
	}
	return AgentResponse{
		OK:       true,
		Detail:   fmt.Sprintf("database %s created, user %s@localhost granted all privileges on %s.*", name, user, name),
		Password: password,
	}
}

func (a *Agent) databaseDelete(req AgentRequest) AgentResponse {
	if !agentDBIdentRe.MatchString(req.Name) {
		return errResponse("invalid database name %q", req.Name)
	}
	if req.User != "" && !agentDBIdentRe.MatchString(req.User) {
		return errResponse("invalid database user %q", req.User)
	}
	sql := fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;", req.Name)
	detail := "database " + req.Name + " dropped"
	if req.User != "" {
		sql += fmt.Sprintf(" DROP USER IF EXISTS '%s'@'localhost';", req.User)
		detail += ", user " + req.User + "@localhost dropped"
	}
	sql += " FLUSH PRIVILEGES;"
	if out, err := runCmd(mysqlBin(), "-uroot", "-e", sql); err != nil {
		return errResponse("delete database: %v (%s)", err, out)
	}
	return AgentResponse{OK: true, Detail: detail}
}

func (a *Agent) sslIssue(req AgentRequest) AgentResponse {
	domain, err := agentValidDomain(req.Domain)
	if err != nil {
		return errResponse("%v", err)
	}
	email, err := agentValidEmail(req.Email)
	if err != nil {
		return errResponse("%v", err)
	}
	root, err := resolveRoot(domain, req.Root)
	if err != nil {
		return errResponse("%v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".well-known", "acme-challenge"), 0755); err != nil {
		return errResponse("create ACME challenge dir: %v", err)
	}
	out, err := runCmdTimeout(5*time.Minute, certbotBin(),
		"certonly", "--webroot", "-w", root,
		"-d", domain, "-d", "www."+domain,
		"--non-interactive", "--agree-tos", "-m", email)
	if err != nil {
		return errResponse("certbot failed: %v (%s)", err, out)
	}

	vhost := vhostPath(domain)
	link := vhostLinkPath(domain)
	backups := []fileBackup{captureFile(vhost), captureFile(link)}
	if err := atomicWriteFile(vhost, []byte(nginxServerBlock(domain, root, true))); err != nil {
		return errResponse("write SSL vhost: %v%s", err, restoreAll(backups))
	}
	if err := os.MkdirAll(filepath.Dir(link), 0755); err != nil {
		return errResponse("create enabled dir: %v%s", err, restoreAll(backups))
	}
	_ = os.Remove(link)
	if err := os.Symlink(vhost, link); err != nil {
		return errResponse("enable SSL vhost: %v%s", err, restoreAll(backups))
	}
	if out, err := nginxTest(); err != nil {
		return errResponse("nginx -t failed after SSL rewrite: %v (%s)%s", err, out, restoreAll(backups))
	}
	certDir := filepath.Join(leDir(), "live", domain)
	return AgentResponse{OK: true, Detail: fmt.Sprintf(
		"certificate issued for %s and www.%s (%s); vhost rewritten for 443 ssl with HTTP redirect; %s",
		domain, domain, certDir, reloadService("nginx"))}
}

func (a *Agent) serviceAction(req AgentRequest) AgentResponse {
	service, err := agentValidService(req.Service)
	if err != nil {
		return errResponse("%v", err)
	}
	op, err := agentValidOp(req.Op)
	if err != nil {
		return errResponse("%v", err)
	}
	args := []string{op, service}
	if op == "status" {
		args = append(args, "--no-pager")
	}
	out, err := runCmd(systemctlBin(), args...)
	if err != nil {
		// systemctl status exits non-zero for inactive units; that is
		// still a successful status report.
		if op == "status" && out != "" {
			return AgentResponse{OK: true, Detail: out,
				Services: []Record{{"name": service, "status": serviceStatus(service)}}}
		}
		return errResponse("systemctl %s %s failed: %v (%s)", op, service, err, out)
	}
	detail := fmt.Sprintf("%s %s ok", service, op)
	if out != "" {
		detail += ": " + out
	}
	resp := AgentResponse{OK: true, Detail: detail}
	if op == "status" {
		resp.Services = []Record{{"name": service, "status": serviceStatus(service)}}
	}
	return resp
}

func (a *Agent) serviceStatusAction(req AgentRequest) AgentResponse {
	if req.Service != "" {
		service, err := agentValidService(req.Service)
		if err != nil {
			return errResponse("%v", err)
		}
		return AgentResponse{OK: true, Detail: service + " status",
			Services: []Record{{"name": service, "status": serviceStatus(service)}}}
	}
	return AgentResponse{OK: true, Detail: "service status", Services: a.Services()}
}

// execute validates and applies one request in-process. Mutations are
// serialised so concurrent socket clients cannot interleave config writes.
var agentMu sync.Mutex

func (a *Agent) execute(req AgentRequest) AgentResponse {
	if err := validateRequest(req); err != nil {
		return errResponse("%v", err)
	}
	if req.Action != "service.status" {
		agentMu.Lock()
		defer agentMu.Unlock()
	}
	var resp AgentResponse
	switch req.Action {
	case "website.create":
		resp = a.websiteCreate(req)
	case "website.delete":
		resp = a.websiteDelete(req)
	case "database.create":
		resp = a.databaseCreate(req)
	case "database.delete":
		resp = a.databaseDelete(req)
	case "ssl.issue":
		resp = a.sslIssue(req)
	case "service.action":
		resp = a.serviceAction(req)
	case "service.status":
		resp = a.serviceStatusAction(req)
	default:
		return errResponse("action %q is not allowlisted", req.Action)
	}
	if resp.OK && req.Action != "service.status" {
		// Real execution path (socket or CE_AGENT_LOCAL): a successful
		// mutating action was actually applied. Dry-run replies never
		// pass through here, so they keep Applied=false.
		resp.Applied = true
		if req.Action == "ssl.issue" {
			resp.SSLIssued = true
		}
	}
	if !resp.OK && req.Action != "website.create" {
		resp.SSLIssued = false
	}
	return resp
}

// ---------------------------------------------------------------------------
// Client (panel side) and server (root side)
// ---------------------------------------------------------------------------

// Call sends req to the root agent over its Unix socket when present,
// executes in-process when CE_AGENT_LOCAL=1, and otherwise reports a
// dry-run. A dry-run never claims a real change was applied.
func (a *Agent) Call(req AgentRequest) AgentResponse {
	socket := agentSocketPath()
	if info, err := os.Stat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
		return a.callSocket(socket, req)
	}
	if os.Getenv("CE_AGENT_LOCAL") == "1" {
		return a.execute(req)
	}
	if err := validateRequest(req); err != nil {
		return errResponse("%v", err)
	}
	// Applied/SSLIssued stay false: nothing was applied and no
	// certificate was issued, whatever the request asked for.
	resp := AgentResponse{OK: true, Applied: false, SSLIssued: false,
		Detail: "agent socket not present; dry-run only, no changes applied"}
	if req.Action == "service.status" {
		// Read-only: safe to answer locally even without the agent.
		if req.Service != "" {
			service, _ := agentValidService(req.Service)
			resp.Services = []Record{{"name": service, "status": serviceStatus(service)}}
		} else {
			resp.Services = a.Services()
		}
	}
	return resp
}

func (a *Agent) callSocket(socket string, req AgentRequest) AgentResponse {
	conn, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return errResponse("connect agent socket %s: %v", socket, err)
	}
	defer conn.Close()
	// SSL issuance can take a while; allow generous time.
	_ = conn.SetDeadline(time.Now().Add(15 * time.Minute))
	line, err := json.Marshal(req)
	if err != nil {
		return errResponse("encode agent request: %v", err)
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return errResponse("send agent request: %v", err)
	}
	var resp AgentResponse
	if err := json.NewDecoder(io.LimitReader(bufio.NewReader(conn), maxAgentMessageBytes)).Decode(&resp); err != nil {
		return errResponse("read agent response: %v", err)
	}
	return resp
}

// RunAgent serves typed JSON-lines requests on the Unix socket
// CE_AGENT_SOCKET (default /run/ce-panel/agent.sock, mode 0660).
// It blocks until the listener fails.
func RunAgent() error {
	socket := agentSocketPath()
	if err := os.MkdirAll(filepath.Dir(socket), 0755); err != nil {
		return fmt.Errorf("create agent socket dir: %w", err)
	}
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("agent socket path %s exists and is not a socket", socket)
		}
		// Stale socket from a previous run? If a live agent answers,
		// refuse to start a second one.
		if conn, err := net.DialTimeout("unix", socket, time.Second); err == nil {
			conn.Close()
			return fmt.Errorf("agent already running on %s", socket)
		}
		if err := os.Remove(socket); err != nil {
			return fmt.Errorf("remove stale agent socket: %w", err)
		}
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return fmt.Errorf("listen on agent socket %s: %w", socket, err)
	}
	defer listener.Close()
	defer os.Remove(socket)
	if err := os.Chmod(socket, 0660); err != nil {
		return fmt.Errorf("chmod agent socket: %w", err)
	}
	if group := strings.TrimSpace(os.Getenv("CE_AGENT_GROUP")); group != "" {
		if g, err := user.LookupGroup(group); err == nil {
			if gid, err := strconv.Atoi(g.Gid); err == nil {
				_ = os.Chown(socket, -1, gid)
			}
		}
	}
	agent := NewAgent(envOr("CE_DATA_DIR", "data"))
	for {
		conn, err := listener.Accept()
		if err != nil {
			return fmt.Errorf("accept agent connection: %w", err)
		}
		go handleAgentConn(conn, agent)
	}
}

func handleAgentConn(conn net.Conn, agent *Agent) {
	defer conn.Close()
	decoder := json.NewDecoder(io.LimitReader(bufio.NewReader(conn), maxAgentMessageBytes))
	encoder := json.NewEncoder(conn)
	for {
		var req AgentRequest
		if err := decoder.Decode(&req); err != nil {
			return // client closed or sent invalid JSON; nothing to apply
		}
		if err := encoder.Encode(agent.execute(req)); err != nil {
			return
		}
	}
}
