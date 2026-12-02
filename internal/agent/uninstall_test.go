package agent

import (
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
