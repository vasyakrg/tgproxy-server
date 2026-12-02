package agent

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/vasyakrg/tgproxy-server/internal/selfupdate"
)

func TestUninstallStagesRequest(t *testing.T) {
	e, _ := startUpdateAgent(t, UpdateConfig{})
	resp := e.do(t, http.MethodPost, "/_agent/uninstall", nil, nil) //nolint:bodyclose // закрывается в e.do
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	f, err := os.Open(filepath.Join(e.cfg.DataDir, "updates", "staged", "request"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	req, err := selfupdate.ParseRequest(f)
	if err != nil {
		t.Fatal(err)
	}
	if req.Action != selfupdate.ActionUninstall || req.Component != selfupdate.ComponentAgent {
		t.Fatalf("req=%+v", req)
	}
	if req.Version != "1.0.0" {
		t.Fatalf("version=%q", req.Version)
	}
}

func TestUninstallIdempotent(t *testing.T) {
	e, _ := startUpdateAgent(t, UpdateConfig{})
	for range 2 {
		if resp := e.do(t, http.MethodPost, "/_agent/uninstall", nil, nil); resp.StatusCode != http.StatusAccepted { //nolint:bodyclose // см. выше
			t.Fatalf("status=%d", resp.StatusCode)
		}
	}
}

// Предохранитель: на хосте включён сервер — отказываем до постановки команды,
// чтобы purge не снёс сервер вместе с агентом (инцидент на tgfarm).
func TestUninstallRefusedWhenHostRunsServer(t *testing.T) {
	e, _ := startUpdateAgent(t, UpdateConfig{})
	orig := hostRunsServer
	hostRunsServer = func() (string, bool) {
		return "/etc/systemd/system/multi-user.target.wants/tgproxy-server.service", true
	}
	t.Cleanup(func() { hostRunsServer = orig })
	resp := e.do(t, http.MethodPost, "/_agent/uninstall", nil, nil) //nolint:bodyclose // закрывается в e.do
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status=%d, ожидался 409", resp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(e.cfg.DataDir, "updates", "staged", "request")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("request поставлен при отказе: %v", err)
	}
}
