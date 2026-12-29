package main

// Idempotency-Key support (API contract v0.3.1, approved 2026-12-24).
//
// Scope is (user, method, concrete path, key): the concrete path
// includes any resource id, so the same key on two different
// resources is two independent calls. Same scope + same body replays
// the first result; same scope + different body is 409. Entries
// expire after 24h. The /api/v1 alias and a trailing slash normalise
// to the canonical /api path so they share one scope.
//
// Storage is in-memory (single-admin basic panel): a restart clears
// entries, which only means a retried request re-executes once.
// Replay bodies have any "password" field removed, so a one-time
// password is never shown twice.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	idempotencyTTL       = 24 * time.Hour
	idempotencyMaxKeyLen = 128
	idempotencyMaxBody   = 1 << 20
	idempotencyMaxStored = 1000
)

type idempotencyEntry struct {
	bodyHash string
	status   int
	header   http.Header
	body     []byte
	expires  time.Time
}

type idempotencyStore struct {
	mu      sync.Mutex
	entries map[string]*idempotencyEntry
}

func canonicalAPIPath(p string) string {
	if p == "/api/v1" {
		p = "/api"
	} else if strings.HasPrefix(p, "/api/v1/") {
		p = "/api/" + strings.TrimPrefix(p, "/api/v1/")
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func stripPasswordFields(body []byte) []byte {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return body
	}
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			delete(t, "password")
			for _, vv := range t {
				walk(vv)
			}
		case []any:
			for _, vv := range t {
				walk(vv)
			}
		}
	}
	walk(v)
	out, err := json.Marshal(v)
	if err != nil {
		return body
	}
	return append(out, '\n')
}

type captureWriter struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (c *captureWriter) WriteHeader(code int) {
	c.status = code
	c.ResponseWriter.WriteHeader(code)
}

func (c *captureWriter) Write(b []byte) (int, error) {
	c.body.Write(b)
	return c.ResponseWriter.Write(b)
}

// idempotency wraps the mux. It only applies to authenticated
// mutating /api/* requests carrying an Idempotency-Key header with a
// small non-multipart body; everything else passes through untouched
// (uploads keep their own size handling). Keyed requests serialise
// so a concurrent duplicate cannot execute twice.
func (a *App) idempotency(next http.Handler) http.Handler {
	if a.idem == nil {
		a.idem = &idempotencyStore{entries: map[string]*idempotencyEntry{}}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		mutating := r.Method == "POST" || r.Method == "PUT" ||
			r.Method == "PATCH" || r.Method == "DELETE"
		if key == "" || !mutating || !strings.HasPrefix(r.URL.Path, "/api/") ||
			strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
			next.ServeHTTP(w, r)
			return
		}
		if len(key) > idempotencyMaxKeyLen {
			errOut(w, 400, "Idempotency-Key too long (max 128 characters)")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, idempotencyMaxBody+1))
		if err != nil {
			errOut(w, 400, "could not read request body")
			return
		}
		if len(body) > idempotencyMaxBody {
			errOut(w, 413, "request body too large for Idempotency-Key handling")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		sum := sha256.Sum256(body)
		bodyHash := hex.EncodeToString(sum[:])

		a.s.mu.Lock()
		user := a.s.Admin.User
		a.s.mu.Unlock()
		scope := user + "\x00" + r.Method + "\x00" +
			canonicalAPIPath(r.URL.Path) + "\x00" + key

		a.idem.mu.Lock()
		defer a.idem.mu.Unlock()
		now := time.Now()
		if e, ok := a.idem.entries[scope]; ok && now.Before(e.expires) {
			if e.bodyHash != bodyHash {
				errOut(w, 409, "Idempotency-Key already used with a different body for this method and path")
				return
			}
			for k, vs := range e.header {
				for _, v := range vs {
					w.Header().Add(k, v)
				}
			}
			w.Header().Set("Idempotency-Replayed", "true")
			w.WriteHeader(e.status)
			w.Write(stripPasswordFields(e.body))
			return
		}
		cw := &captureWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(cw, r)
		if cw.status < 500 && cw.status != 401 && cw.status != 429 {
			if len(a.idem.entries) >= idempotencyMaxStored {
				for k, e := range a.idem.entries {
					if now.After(e.expires) {
						delete(a.idem.entries, k)
					}
				}
			}
			if len(a.idem.entries) < idempotencyMaxStored {
				a.idem.entries[scope] = &idempotencyEntry{
					bodyHash: bodyHash,
					status:   cw.status,
					header:   w.Header().Clone(),
					body:     append([]byte(nil), cw.body.Bytes()...),
					expires:  now.Add(idempotencyTTL),
				}
			}
		}
	})
}
