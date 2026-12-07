package site

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tree создаёт каталог сайта с файлами (пути — через слэш).
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestNew(t *testing.T) {
	good := tree(t, map[string]string{"index.html": "ok"})
	noIndex := tree(t, map[string]string{"style.css": "body{}"})
	file := filepath.Join(t.TempDir(), "index.html")
	if err := os.WriteFile(file, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		dir  string
		ok   bool
	}{
		{"каталог с index.html", good, true},
		{"нет каталога", filepath.Join(t.TempDir(), "absent"), false},
		{"путь — файл", file, false},
		{"нет index.html", noIndex, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := New(tc.dir); (err == nil) != tc.ok {
				t.Fatalf("New(%q) error = %v, want ok=%v", tc.dir, err, tc.ok)
			}
		})
	}
}

func TestServe(t *testing.T) {
	dir := tree(t, map[string]string{
		"index.html":               "<h1>главная</h1>",
		"about/index.html":         "<h1>о нас</h1>",
		"assets/app.css":           "body{}",
		".env":                     "SECRET=1",
		".git/config":              "[core]",
		".well-known/security.txt": "Contact: mailto:abuse@example.com",
		"listing/file.txt":         "txt",
	})
	h, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		method string
		path   string
		code   int
		body   string // подстрока тела; пусто — не проверяем
		absent string // подстрока, которой быть не должно
	}{
		{name: "главная", method: http.MethodGet, path: "/", code: http.StatusOK, body: "главная"},
		{name: "главная с query", method: http.MethodGet, path: "/?utm=1", code: http.StatusOK, body: "главная"},
		{name: "подкаталог со слэшем", method: http.MethodGet, path: "/about/", code: http.StatusOK, body: "о нас"},
		{name: "подкаталог без слэша", method: http.MethodGet, path: "/about", code: http.StatusOK, body: "о нас"},
		{name: "файл", method: http.MethodGet, path: "/assets/app.css", code: http.StatusOK, body: "body{}"},
		{name: "нет файла", method: http.MethodGet, path: "/nope.html", code: http.StatusNotFound},
		{name: "нет index в подкаталоге", method: http.MethodGet, path: "/listing/", code: http.StatusNotFound, absent: "file.txt"},
		{name: "well-known", method: http.MethodGet, path: "/.well-known/security.txt", code: http.StatusOK, body: "abuse@example.com"},
		{name: "скрытый файл", method: http.MethodGet, path: "/.env", code: http.StatusNotFound, absent: "SECRET"},
		{name: "скрытый каталог", method: http.MethodGet, path: "/.git/config", code: http.StatusNotFound, absent: "core"},
		{name: "выход за корень", method: http.MethodGet, path: "/../../etc/passwd", code: http.StatusNotFound},
		{name: "выход за корень %2e%2e", method: http.MethodGet, path: "/%2e%2e/%2e%2e/etc/passwd", code: http.StatusNotFound},
		{name: "точка в конце", method: http.MethodGet, path: "/about/..", code: http.StatusOK, body: "главная"},
		{name: "HEAD", method: http.MethodHead, path: "/", code: http.StatusOK},
		{name: "POST", method: http.MethodPost, path: "/", code: http.StatusMethodNotAllowed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequestWithContext(context.Background(), tc.method, tc.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.code {
				t.Fatalf("%s %s: код %d, want %d", tc.method, tc.path, rec.Code, tc.code)
			}
			body := rec.Body.String()
			if tc.body != "" && !strings.Contains(body, tc.body) {
				t.Fatalf("%s %s: тело %q не содержит %q", tc.method, tc.path, body, tc.body)
			}
			if tc.absent != "" && strings.Contains(body, tc.absent) {
				t.Fatalf("%s %s: тело содержит %q", tc.method, tc.path, tc.absent)
			}
			if tc.code == http.StatusOK {
				if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
					t.Fatalf("nosniff = %q", got)
				}
			}
			if tc.code == http.StatusMethodNotAllowed && rec.Header().Get("Allow") == "" {
				t.Fatal("405 без Allow")
			}
			if tc.method == http.MethodHead && rec.Body.Len() != 0 {
				t.Fatalf("HEAD вернул тело %q", body)
			}
		})
	}
}

func TestContentType(t *testing.T) {
	dir := tree(t, map[string]string{"index.html": "<h1>ok</h1>", "a.css": "body{}"})
	h, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/":      "text/html; charset=utf-8",
		"/a.css": "text/css; charset=utf-8",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil))
		if got := rec.Header().Get("Content-Type"); got != want {
			t.Fatalf("%s: Content-Type = %q, want %q", path, got, want)
		}
	}
}
