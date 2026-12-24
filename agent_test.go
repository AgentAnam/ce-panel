package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// setupAgentEnv points every agent path/binary at temp dirs and fake
// scripts that log their arguments. Fake behaviour is toggled with
// FAKE_NGINX_FAIL / FAKE_CERTBOT_FAIL / FAKE_MYSQL_FAIL env vars.
func setupAgentEnv(t *testing.T) (base, logDir string) {
	t.Helper()
	base = t.TempDir()
	logDir = filepath.Join(base, "logs")
	binDir := filepath.Join(base, "bin")
	for _, d := range []string{logDir, binDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	fakes := map[string]string{
		"nginx": "#!/bin/sh\n" +
			"echo \"nginx $@\" >> \"$FAKE_LOG_DIR/nginx.log\"\n" +
			"if [ \"$FAKE_NGINX_FAIL\" = \"1\" ]; then echo 'nginx: configuration test failed' >&2; exit 1; fi\n" +
			"exit 0\n",
		"systemctl": "#!/bin/sh\n" +
			"echo \"systemctl $@\" >> \"$FAKE_LOG_DIR/systemctl.log\"\n" +
			"if [ \"$1\" = \"is-active\" ]; then echo active; fi\n" +
			"if [ \"$1\" = \"status\" ]; then echo \"$2 - fake service\"; fi\n" +
			"exit 0\n",
		"mariadb": "#!/bin/sh\n" +
			"printf '%s\\n' \"$@\" >> \"$FAKE_LOG_DIR/mysql.log\"\n" +
			"if [ \"$FAKE_MYSQL_FAIL\" = \"1\" ]; then echo 'ERROR 1045' >&2; exit 1; fi\n" +
			"exit 0\n",
		"certbot": "#!/bin/sh\n" +
			"echo \"certbot $@\" >> \"$FAKE_LOG_DIR/certbot.log\"\n" +
			"if [ \"$FAKE_CERTBOT_FAIL\" = \"1\" ]; then echo 'certbot failed' >&2; exit 1; fi\n" +
			"exit 0\n",
	}
	for name, script := range fakes {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{
		"CE_AGENT_SOCKET":    filepath.Join(base, "run", "agent.sock"),
		"CE_AGENT_LOCAL":     "1",
		"CE_WWW_DIR":         filepath.Join(base, "www"),
		"CE_PHP_POOL_DIR":    filepath.Join(base, "php", "8.3", "fpm", "pool.d"),
		"CE_PHP_SOCK_DIR":    filepath.Join(base, "run", "php"),
		"CE_NGINX_AVAILABLE": filepath.Join(base, "nginx", "sites-available"),
		"CE_NGINX_ENABLED":   filepath.Join(base, "nginx", "sites-enabled"),
		"CE_LE_DIR":          filepath.Join(base, "letsencrypt"),
		"CE_NGINX_BIN":       filepath.Join(binDir, "nginx"),
		"CE_SYSTEMCTL_BIN":   filepath.Join(binDir, "systemctl"),
		"CE_MYSQL_BIN":       filepath.Join(binDir, "mariadb"),
		"CE_CERTBOT_BIN":     filepath.Join(binDir, "certbot"),
		"FAKE_LOG_DIR":       logDir,
		"FAKE_NGINX_FAIL":    "",
		"FAKE_CERTBOT_FAIL":  "",
		"FAKE_MYSQL_FAIL":    "",
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	return base, logDir
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func mustContain(t *testing.T, haystack string, needles ...string) {
	t.Helper()
	for _, n := range needles {
		if !strings.Contains(haystack, n) {
			t.Errorf("expected %q in:\n%s", n, haystack)
		}
	}
}

func TestWebsiteCreateAndDelete(t *testing.T) {
	base, logDir := setupAgentEnv(t)
	agent := NewAgent(filepath.Join(base, "data"))

	resp := agent.Call(AgentRequest{Action: "website.create", Domain: "example.com"})
	if !resp.OK {
		t.Fatalf("create failed: %+v", resp)
	}
	if !resp.Applied || resp.SSLIssued {
		t.Fatalf("real create applied=%v ssl_issued=%v, want true/false", resp.Applied, resp.SSLIssued)
	}
	root := filepath.Join(base, "www", "example.com", "public_html")
	mustContain(t, readFile(t, filepath.Join(root, "index.html")), "example.com")

	vhostPath := filepath.Join(base, "nginx", "sites-available", "ce-example.com")
	vhost := readFile(t, vhostPath)
	mustContain(t, vhost,
		"listen 80;",
		"server_name example.com www.example.com;",
		"root "+root+";",
		"client_max_body_size 32m;",
		"X-Content-Type-Options",
		"X-Frame-Options",
		"fastcgi_pass unix:"+filepath.Join(base, "run", "php", "ce-example.com.sock")+";",
	)
	link := filepath.Join(base, "nginx", "sites-enabled", "ce-example.com")
	target, err := os.Readlink(link)
	if err != nil || target != vhostPath {
		t.Fatalf("enabled symlink = %q, err %v; want %q", target, err, vhostPath)
	}
	pool := readFile(t, filepath.Join(base, "php", "8.3", "fpm", "pool.d", "ce-example.com.conf"))
	mustContain(t, pool,
		"[ce-example.com]",
		"user = www-data",
		"listen = "+filepath.Join(base, "run", "php", "ce-example.com.sock"),
		"pm = ondemand",
		"pm.max_children = 2",
		"pm.process_idle_timeout = 10s",
		"php_admin_value[memory_limit] = 128M",
		"php_admin_value[open_basedir] = "+root+":/tmp",
	)
	mustContain(t, readFile(t, filepath.Join(logDir, "nginx.log")), "nginx -t")
	systemctlLog := readFile(t, filepath.Join(logDir, "systemctl.log"))
	mustContain(t, systemctlLog, "systemctl reload nginx", "systemctl reload php8.3-fpm")

	// Existing index.html must not be overwritten on re-create.
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("mine"), 0644); err != nil {
		t.Fatal(err)
	}
	if resp := agent.Call(AgentRequest{Action: "website.create", Domain: "example.com"}); !resp.OK {
		t.Fatalf("re-create failed: %+v", resp)
	}
	if got := readFile(t, filepath.Join(root, "index.html")); got != "mine" {
		t.Fatalf("index.html overwritten: %q", got)
	}

	resp = agent.Call(AgentRequest{Action: "website.delete", Domain: "example.com"})
	if !resp.OK {
		t.Fatalf("delete failed: %+v", resp)
	}
	mustContain(t, resp.Detail, "kept")
	for _, p := range []string{vhostPath, link,
		filepath.Join(base, "php", "8.3", "fpm", "pool.d", "ce-example.com.conf")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s still exists after delete", p)
		}
	}
	if got := readFile(t, filepath.Join(root, "index.html")); got != "mine" {
		t.Fatalf("docroot files not kept after delete: %q", got)
	}
}

func TestNginxTestFailureRollback(t *testing.T) {
	base, _ := setupAgentEnv(t)
	agent := NewAgent(filepath.Join(base, "data"))

	if resp := agent.Call(AgentRequest{Action: "website.create", Domain: "example.com"}); !resp.OK {
		t.Fatalf("create failed: %+v", resp)
	}
	vhostPath := filepath.Join(base, "nginx", "sites-available", "ce-example.com")
	original := readFile(t, vhostPath)

	// Re-create with a different root while nginx -t fails: the previous
	// vhost must be restored, not the new one left behind.
	t.Setenv("FAKE_NGINX_FAIL", "1")
	otherRoot := filepath.Join(base, "www", "example.com", "other")
	resp := agent.Call(AgentRequest{Action: "website.create", Domain: "example.com", Root: otherRoot})
	if resp.OK {
		t.Fatalf("create should fail when nginx -t fails: %+v", resp)
	}
	if got := readFile(t, vhostPath); got != original {
		t.Fatalf("vhost not rolled back:\n%s", got)
	}

	// Fresh domain with failing nginx -t: nothing may be left behind.
	resp = agent.Call(AgentRequest{Action: "website.create", Domain: "new.example.com"})
	if resp.OK {
		t.Fatalf("create should fail when nginx -t fails: %+v", resp)
	}
	for _, p := range []string{
		filepath.Join(base, "nginx", "sites-available", "ce-new.example.com"),
		filepath.Join(base, "nginx", "sites-enabled", "ce-new.example.com"),
		filepath.Join(base, "php", "8.3", "fpm", "pool.d", "ce-new.example.com.conf"),
	} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s left behind after rollback", p)
		}
	}
}

func TestDatabaseCreateEscapingAndDelete(t *testing.T) {
	base, logDir := setupAgentEnv(t)
	agent := NewAgent(filepath.Join(base, "data"))

	password := `p'a\ss"; DROP TABLE users; --`
	resp := agent.Call(AgentRequest{
		Action: "database.create", Name: "shop_db", User: "shop_user", Password: password,
	})
	if !resp.OK {
		t.Fatalf("database.create failed: %+v", resp)
	}
	if resp.Password != password {
		t.Fatalf("returned password %q, want supplied password", resp.Password)
	}
	sql := readFile(t, filepath.Join(logDir, "mysql.log"))
	mustContain(t, sql,
		"-uroot",
		"CREATE DATABASE IF NOT EXISTS `shop_db`;",
		"CREATE USER IF NOT EXISTS 'shop_user'@'localhost' IDENTIFIED BY 'p''a\\\\ss\"; DROP TABLE users; --';",
		"GRANT ALL PRIVILEGES ON `shop_db`.* TO 'shop_user'@'localhost';",
		"FLUSH PRIVILEGES;",
	)

	// Generated password: 24 chars, returned to the caller.
	resp = agent.Call(AgentRequest{Action: "database.create", Name: "blog", User: "blog"})
	if !resp.OK || len(resp.Password) != 24 {
		t.Fatalf("generated password: ok=%v len=%d resp=%+v", resp.OK, len(resp.Password), resp)
	}

	resp = agent.Call(AgentRequest{Action: "database.delete", Name: "shop_db", User: "shop_user"})
	if !resp.OK {
		t.Fatalf("database.delete failed: %+v", resp)
	}
	mustContain(t, readFile(t, filepath.Join(logDir, "mysql.log")),
		"DROP DATABASE IF EXISTS `shop_db`;",
		"DROP USER IF EXISTS 'shop_user'@'localhost';",
	)
}

func TestSSLRewrite(t *testing.T) {
	base, logDir := setupAgentEnv(t)
	agent := NewAgent(filepath.Join(base, "data"))

	if resp := agent.Call(AgentRequest{Action: "website.create", Domain: "example.com"}); !resp.OK {
		t.Fatalf("create failed: %+v", resp)
	}
	resp := agent.Call(AgentRequest{
		Action: "ssl.issue", Domain: "example.com", Email: "admin@example.com",
	})
	if !resp.OK {
		t.Fatalf("ssl.issue failed: %+v", resp)
	}
	if !resp.Applied || !resp.SSLIssued {
		t.Fatalf("real ssl.issue applied=%v ssl_issued=%v, want true/true", resp.Applied, resp.SSLIssued)
	}
	root := filepath.Join(base, "www", "example.com", "public_html")
	mustContain(t, readFile(t, filepath.Join(logDir, "certbot.log")),
		"certonly --webroot -w "+root+" -d example.com -d www.example.com "+
			"--non-interactive --agree-tos -m admin@example.com")

	vhost := readFile(t, filepath.Join(base, "nginx", "sites-available", "ce-example.com"))
	certDir := filepath.Join(base, "letsencrypt", "live", "example.com")
	mustContain(t, vhost,
		"listen 443 ssl http2;",
		"ssl_certificate "+filepath.Join(certDir, "fullchain.pem")+";",
		"ssl_certificate_key "+filepath.Join(certDir, "privkey.pem")+";",
		"return 301 https://$host$request_uri;",
		"location /.well-known/acme-challenge/",
		"Strict-Transport-Security",
	)
	if _, err := os.Stat(filepath.Join(root, ".well-known", "acme-challenge")); err != nil {
		t.Fatalf("ACME challenge dir missing: %v", err)
	}
}

func TestInvalidRequestsRejected(t *testing.T) {
	base, _ := setupAgentEnv(t)
	agent := NewAgent(filepath.Join(base, "data"))

	cases := []AgentRequest{
		{Action: "website.create", Domain: "bad_domain"},
		{Action: "website.create", Domain: "example.com; rm -rf /"},
		{Action: "website.create", Domain: "-example.com"},
		{Action: "website.create", Domain: "example.com", Root: "/etc/nginx"},
		{Action: "website.create", Domain: "example.com", Root: filepath.Join(base, "www", "..", "escape")},
		{Action: "website.delete", Domain: "../etc"},
		{Action: "ssl.issue", Domain: "example.com", Email: "not-an-email"},
		{Action: "database.create", Name: "db;DROP", User: "u"},
		{Action: "database.create", Name: "db", User: "u'@'%'"},
		{Action: "database.delete", Name: "db-name"},
		{Action: "service.action", Service: "sshd", Op: "restart"},
		{Action: "service.action", Service: "../../etc/passwd", Op: "restart"},
		{Action: "service.action", Service: "nginx", Op: "reboot"},
		{Action: "service.action", Service: "php8.3-fpm;id", Op: "restart"},
		{Action: "shell.exec", Domain: "example.com"},
	}
	for _, req := range cases {
		if resp := agent.Call(req); resp.OK {
			t.Errorf("request %+v should be rejected, got %+v", req, resp)
		}
	}

	// Allowlisted service + op goes through with typed args.
	resp := agent.Call(AgentRequest{Action: "service.action", Service: "php8.3-fpm", Op: "restart"})
	if !resp.OK {
		t.Fatalf("php8.3-fpm restart should be allowed: %+v", resp)
	}
	resp = agent.Call(AgentRequest{Action: "service.status"})
	if !resp.OK || len(resp.Services) == 0 {
		t.Fatalf("service.status: %+v", resp)
	}
	for _, s := range resp.Services {
		switch s["name"] {
		case "postfix", "dovecot", "bind9":
			// Mail/DNS are not provisioned: never look live.
			if s["status"] != "not live (not provisioned)" || s["provisioned"] != false {
				t.Errorf("service %v = %v, want not live, provisioned=false", s["name"], s)
			}
		default:
			if s["status"] != "active" {
				t.Errorf("service %v status = %v, want active (fake systemctl)", s["name"], s["status"])
			}
		}
	}
}

func TestDryRunWhenNoSocket(t *testing.T) {
	base, _ := setupAgentEnv(t)
	t.Setenv("CE_AGENT_LOCAL", "")
	agent := NewAgent(filepath.Join(base, "data"))

	// Even with SSL requested + email, a dry-run applies nothing and
	// issues no certificate.
	resp := agent.Call(AgentRequest{Action: "website.create", Domain: "example.com",
		Email: "admin@example.com", SSL: true})
	if !resp.OK {
		t.Fatalf("dry-run should be OK: %+v", resp)
	}
	if resp.Applied || resp.SSLIssued {
		t.Fatalf("dry-run applied=%v ssl_issued=%v, want false/false", resp.Applied, resp.SSLIssued)
	}
	mustContain(t, resp.Detail, "dry-run", "not present")
	if resp.Detail != "agent socket not present; dry-run only, no changes applied" {
		t.Fatalf("dry-run detail = %q, want short wording without socket path", resp.Detail)
	}
	for _, req := range []AgentRequest{
		{Action: "ssl.issue", Domain: "example.com", Email: "admin@example.com", SSL: true},
		{Action: "database.create", Name: "appdb", User: "appuser"},
	} {
		r := agent.Call(req)
		if !r.OK || r.Applied || r.SSLIssued {
			t.Fatalf("dry-run %s = %+v, want ok, applied=false, ssl_issued=false", req.Action, r)
		}
	}
	if _, err := os.Stat(filepath.Join(base, "www", "example.com")); !os.IsNotExist(err) {
		t.Fatal("dry-run created files")
	}
	// Invalid requests are still rejected in dry-run.
	if resp := agent.Call(AgentRequest{Action: "website.create", Domain: "bad_domain"}); resp.OK {
		t.Fatalf("invalid domain accepted in dry-run: %+v", resp)
	}
}

func TestSocketRoundTrip(t *testing.T) {
	base, _ := setupAgentEnv(t)
	t.Setenv("CE_AGENT_LOCAL", "") // force the socket path
	socket := os.Getenv("CE_AGENT_SOCKET")

	go func() { _ = RunAgent() }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if info, err := os.Stat(socket); err == nil {
			if info.Mode().Perm() != 0660 {
				t.Fatalf("socket mode = %o, want 0660", info.Mode().Perm())
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agent socket never appeared")
		}
		time.Sleep(10 * time.Millisecond)
	}

	agent := NewAgent(filepath.Join(base, "data"))
	resp := agent.Call(AgentRequest{Action: "website.create", Domain: "socket.example.com"})
	if !resp.OK {
		t.Fatalf("socket website.create failed: %+v", resp)
	}
	if strings.Contains(resp.Detail, "dry-run") {
		t.Fatalf("socket call reported dry-run: %+v", resp)
	}
	if !resp.Applied || resp.SSLIssued {
		t.Fatalf("socket create applied=%v ssl_issued=%v, want true/false", resp.Applied, resp.SSLIssued)
	}
	vhost := readFile(t, filepath.Join(base, "nginx", "sites-available", "ce-socket.example.com"))
	mustContain(t, vhost, "server_name socket.example.com www.socket.example.com;")

	resp = agent.Call(AgentRequest{Action: "service.status", Service: "nginx"})
	if !resp.OK || len(resp.Services) != 1 || resp.Services[0]["status"] != "active" {
		t.Fatalf("socket service.status: %+v", resp)
	}
	// Invalid request over the socket is rejected by the agent.
	if resp := agent.Call(AgentRequest{Action: "service.action", Service: "sshd", Op: "stop"}); resp.OK {
		t.Fatalf("invalid service accepted over socket: %+v", resp)
	}
}

func TestGenerateVhostStillWorks(t *testing.T) {
	base, _ := setupAgentEnv(t)
	agent := NewAgent(filepath.Join(base, "data"))
	path, err := agent.GenerateVhost("example.com", filepath.Join(base, "www", "example.com", "public_html"))
	if err != nil {
		t.Fatalf("GenerateVhost: %v", err)
	}
	mustContain(t, readFile(t, path), "server_name example.com www.example.com;")
	if _, err := agent.GenerateVhost("bad_domain", "/var/www/x"); err == nil {
		t.Fatal("GenerateVhost accepted invalid domain")
	}
}
