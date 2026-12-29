package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Idempotency-Key v0.3.1: scope (user, method, concrete path, key).
func TestIdempotencyScopeReplayConflict(t *testing.T) {
	a := &App{s: &Store{}}
	a.s.Admin.User = "Agent"
	calls := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		jsonOut(w, 201, map[string]any{"ok": true, "calls": calls, "password": "one-time"})
	})
	h := a.idempotency(next)
	do := func(method, path, body, key string) (int, string, http.Header) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String(), rec.Header()
	}

	code, body, _ := do("POST", "/api/databases/12/rotate-password", `{"x":1}`, "k1")
	if code != 201 || calls != 1 || !strings.Contains(body, "one-time") {
		t.Fatalf("first call: %d %s calls=%d", code, body, calls)
	}
	// Same scope+body: replay, no re-execute, password omitted.
	code, body, hdr := do("POST", "/api/databases/12/rotate-password", `{"x":1}`, "k1")
	if code != 201 || calls != 1 || strings.Contains(body, "one-time") ||
		hdr.Get("Idempotency-Replayed") != "true" {
		t.Fatalf("replay: %d %s calls=%d hdr=%v", code, body, calls, hdr)
	}
	// /api/v1 alias + trailing slash share the canonical scope.
	code, _, hdr = do("POST", "/api/v1/databases/12/rotate-password/", `{"x":1}`, "k1")
	if code != 201 || calls != 1 || hdr.Get("Idempotency-Replayed") != "true" {
		t.Fatalf("alias replay: %d calls=%d", code, calls)
	}
	// Same scope, different body: 409, no execute.
	code, _, _ = do("POST", "/api/databases/12/rotate-password", `{"x":2}`, "k1")
	if code != 409 || calls != 1 {
		t.Fatalf("conflict: %d calls=%d", code, calls)
	}
	// Same key, different concrete path: independent call.
	code, _, _ = do("POST", "/api/databases/34/rotate-password", `{"x":1}`, "k1")
	if code != 201 || calls != 2 {
		t.Fatalf("different resource: %d calls=%d", code, calls)
	}
	// No key: always executes.
	do("POST", "/api/databases/12/rotate-password", `{"x":1}`, "")
	if calls != 3 {
		t.Fatalf("no-key calls=%d", calls)
	}
}

func TestAuditSanitiseAndCaps(t *testing.T) {
	s := &Store{}
	s.audit("login_failed", "bad\nuser\r\ninjected\x00"+strings.Repeat("x", 500))
	got := s.Audit[0]["detail"].(string)
	if strings.ContainsAny(got, "\n\r\x00") || len([]rune(got)) > 303 {
		t.Fatalf("audit detail not sanitised/truncated: %q", got)
	}
}

func TestAuthInputCaps(t *testing.T) {
	a := newApp(t.TempDir())
	srv := httptest.NewServer(a.handler())
	defer srv.Close()
	post := func(path string, body map[string]any) int {
		b, _ := json.Marshal(body)
		resp, err := http.Post(srv.URL+path, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	long := strings.Repeat("a", 300)
	if code := post("/api/setup", map[string]any{"user": "Agent", "password": long, "confirm": long}); code != 400 {
		t.Fatalf("setup long password: %d, want 400", code)
	}
	if code := post("/api/setup", map[string]any{"user": "Agent", "password": "correct horse battery", "confirm": "correct horse battery"}); code != 201 {
		t.Fatalf("setup ok: %d, want 201", code)
	}
	if code := post("/api/login", map[string]any{"user": strings.Repeat("u", 100), "password": "x"}); code != 400 {
		t.Fatalf("login long user: %d, want 400", code)
	}
	if code := post("/api/login", map[string]any{"user": "Agent", "password": long}); code != 400 {
		t.Fatalf("login long password: %d, want 400", code)
	}
}
