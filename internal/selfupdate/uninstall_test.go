package selfupdate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRequestUninstall(t *testing.T) {
	cases := []struct {
		name, body string
		wantErr    bool
	}{
		{"agent", "{\"component\":\"agent\",\"action\":\"uninstall\"}", false},
		{"version", "{\"version\":\"1.2.3\",\"component\":\"agent\",\"action\":\"uninstall\"}", false},
		{"empty component", "{\"action\":\"uninstall\"}", false},
		{"server", "{\"component\":\"server\",\"action\":\"uninstall\"}", true},
		{"bad action", "{\"component\":\"agent\",\"action\":\"rm -rf\"}", true},
		{"bad version", "{\"version\":\"dev\",\"component\":\"agent\",\"action\":\"uninstall\"}", true},
		{"extra field", "{\"component\":\"agent\",\"action\":\"uninstall\",\"x\":1}", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseRequest(strings.NewReader(c.body))
			if (err != nil) != c.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, c.wantErr)
			}
		})
	}
}

func TestApplyUninstallPurges(t *testing.T) {
	e := newEnv(t)
	e.write("updates/staged/request", []byte("{\"version\":\"1.2.3\",\"component\":\"agent\",\"action\":\"uninstall\"}"), 0o600)
	a := e.applier()
	a.c.Component = ComponentAgent
	a.c.CurrentVersion = "1.2.3" // версия в request должна совпадать с установленной
	if err := a.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(e.ex.calls) != 1 || e.ex.calls[0] != "dpkg --purge tgproxy" {
		t.Fatalf("calls=%v", e.ex.calls)
	}
	if !e.requestGone() {
		t.Fatal("request не удалён")
	}
	if _, err := os.Stat(filepath.Join(e.data, "updates/result.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("result.json: %v", err)
	}
}

func TestApplyUninstallDpkgFailure(t *testing.T) {
	e := newEnv(t)
	e.write("updates/staged/request", []byte("{\"component\":\"agent\",\"action\":\"uninstall\"}"), 0o600)
	e.ex.fail["dpkg --purge"] = errors.New("dpkg failed")
	a := e.applier()
	a.c.Component = ComponentAgent
	if err := a.Apply(context.Background()); err == nil {
		t.Fatal("want error")
	}
	if !e.requestGone() {
		t.Fatal("request не удалён")
	}
}

func TestWriteUninstallRequest(t *testing.T) {
	data := t.TempDir()
	if err := os.MkdirAll(filepath.Join(data, "updates", "staged"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "updates", "staged", "deb"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteUninstallRequest(data, "1.2.3"); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(data, "updates", "staged", "request"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%v", fi.Mode())
	}
	req, err := ParseRequest(f)
	if err != nil {
		t.Fatal(err)
	}
	if req.Action != ActionUninstall || req.Component != ComponentAgent || req.Version != "1.2.3" {
		t.Fatalf("req=%+v", req)
	}
	if _, err := os.Stat(filepath.Join(data, "updates", "staged", "deb")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("старый deb не удалён")
	}
}

func TestWriteUninstallRequestDevVersion(t *testing.T) {
	data := t.TempDir()
	if err := WriteUninstallRequest(data, "dev"); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(data, "updates", "staged", "request"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	req, err := ParseRequest(f)
	if err != nil {
		t.Fatal(err)
	}
	if req.Version != "" {
		t.Fatalf("version=%q", req.Version)
	}
}

// Предохранитель: пакет один на две роли, и purge на серверном хосте сносит
// сервер вместе с БД и KEK (инцидент на tgfarm). Проверки дублируют агентские
// намеренно: request мог поставить старый агент или он мог полежать.

func TestApplyUninstallRefusedWhenHostRunsServer(t *testing.T) {
	e := newEnv(t)
	e.write("updates/staged/request", []byte(`{"component":"agent","action":"uninstall"}`), 0o600)
	marker := filepath.Join(e.data, "multi-user.target.wants/tgproxy-server.service")
	if err := os.MkdirAll(filepath.Dir(marker), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a := e.applier()
	a.c.Component = ComponentAgent
	a.c.ServerRolePaths = []string{filepath.Join(e.data, "absent.service"), marker}
	err := a.Apply(context.Background())
	var refused ErrUninstallRefused
	if !errors.As(err, &refused) {
		t.Fatalf("err=%v, ожидался ErrUninstallRefused", err)
	}
	if len(e.ex.calls) != 0 {
		t.Fatalf("dpkg вызван при отказе: %v", e.ex.calls)
	}
	if !e.requestGone() {
		t.Fatal("request не удалён — path-юнит зациклится")
	}
	if r := e.result(); r.OK || !strings.Contains(r.Error, "сервер") {
		t.Fatalf("result=%+v", r)
	}
}

func TestUninstallRefusedForServerApplier(t *testing.T) {
	// В обычном пути такой request до uninstall не доходит: readRequest ловит
	// несовпадение component. Предохранитель — второй слой, проверяем напрямую.
	e := newEnv(t)
	a := e.applier()
	a.c.Component = ComponentServer
	err := a.uninstall(context.Background(), Request{Component: ComponentAgent, Action: ActionUninstall})
	var refused ErrUninstallRefused
	if !errors.As(err, &refused) || !strings.Contains(refused.Reason, "component=server") {
		t.Fatalf("err=%v", err)
	}
	if len(e.ex.calls) != 0 {
		t.Fatalf("dpkg вызван: %v", e.ex.calls)
	}
}

func TestApplyUninstallRefusedOnVersionMismatch(t *testing.T) {
	e := newEnv(t)
	e.write("updates/staged/request", []byte(`{"version":"9.9.9","component":"agent","action":"uninstall"}`), 0o600)
	a := e.applier()
	a.c.Component = ComponentAgent
	err := a.Apply(context.Background())
	var refused ErrUninstallRefused
	if !errors.As(err, &refused) || !strings.Contains(refused.Reason, "9.9.9") {
		t.Fatalf("err=%v", err)
	}
	if len(e.ex.calls) != 0 {
		t.Fatalf("dpkg вызван: %v", e.ex.calls)
	}
}

func TestHostRunsServerDefaults(t *testing.T) {
	if len(ServerRolePaths) == 0 {
		t.Fatal("нет маркеров серверной роли")
	}
	for _, p := range ServerRolePaths {
		if filepath.Base(p) != "tgproxy-server.service" && !strings.HasSuffix(p, "tgproxy-server.service.d") {
			t.Fatalf("маркер %q не про серверный юнит", p)
		}
	}
	if _, ok := hostRunsServerIn([]string{filepath.Join(t.TempDir(), "nope")}); ok {
		t.Fatal("несуществующий маркер посчитан сервером")
	}
}
