package main

// Agent stub: typed operations only, never shell strings.
// MVP: dry-run config generation into data/generated.
// TODO v1: separate root agent over Unix socket, apply + nginx -t + rollback.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type Agent struct{ dataDir string }

func NewAgent(d string) *Agent { return &Agent{d} }

// GenerateVhost writes a dry-run Nginx vhost. Rollback: delete the file;
// nothing is applied to a live Nginx in MVP.
func (a *Agent) GenerateVhost(domain, root string) (string, error) {
	if !domainRe.MatchString(domain) {
		return "", fmt.Errorf("invalid domain")
	}
	if strings.Contains(root, "..") || strings.ContainsAny(root, ";\n\r{}") {
		return "", fmt.Errorf("unsafe root")
	}
	conf := fmt.Sprintf(`# CE Panel dry-run vhost for %s — not applied
server {
    listen 80;
    listen [::]:80;
    server_name %s www.%s;
    root %s;
    index index.php index.html;
    location / { try_files $uri $uri/ =404; }
    location ~ \.php$ {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_pass unix:/run/php/php-fpm-%s.sock;
    }
}
`, domain, domain, domain, root, domain)
	p := filepath.Join(a.dataDir, "generated", domain+".conf")
	return p, os.WriteFile(p, []byte(conf), 0644)
}

func (a *Agent) Services() []Record {
	names := []string{"nginx", "php-fpm", "mariadb", "mysql", "postfix", "dovecot", "bind9", "ssh", "cron"}
	out := []Record{}
	for _, n := range names {
		status := "unknown"
		if _, err := exec.LookPath("systemctl"); err == nil {
			b, _ := exec.Command("systemctl", "is-active", n).Output() // typed args, no shell
			status = strings.TrimSpace(string(b))
			if status == "" {
				status = "inactive"
			}
		}
		out = append(out, Record{"name": n, "status": status})
	}
	return out
}
