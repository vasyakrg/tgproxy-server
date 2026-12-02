package agents

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/vasyakrg/tgproxy-server/internal/transport"
)

type fakeAgentTransport struct {
	status int
	err    error
	path   string
	method string
	body   string
}

func (f *fakeAgentTransport) RoundTrip(_ context.Context, _ transport.AgentRef, req *http.Request) (*http.Response, error) {
	f.path, f.method = req.URL.Path, req.Method
	if f.err != nil {
		return nil, f.err
	}
	return &http.Response{StatusCode: f.status, Body: io.NopCloser(strings.NewReader(f.body))}, nil
}

func (*fakeAgentTransport) Status(context.Context, transport.AgentRef) (*transport.AgentStatus, error) {
	return &transport.AgentStatus{}, nil
}

func TestRemoteUninstallAccepted(t *testing.T) {
	tr := &fakeAgentTransport{status: http.StatusAccepted}
	if err := (RemoteUninstall{Tr: tr}).Uninstall(context.Background(), transport.AgentRef{ID: "a1"}); err != nil {
		t.Fatal(err)
	}
	if tr.path != transport.UninstallPath || tr.method != http.MethodPost {
		t.Fatalf("request: %s %s", tr.method, tr.path)
	}
}

func TestRemoteUninstallUnsupported(t *testing.T) {
	tr := &fakeAgentTransport{status: http.StatusNotFound}
	err := (RemoteUninstall{Tr: tr}).Uninstall(context.Background(), transport.AgentRef{ID: "a1"})
	if !errors.Is(err, ErrUninstallUnsupported) {
		t.Fatalf("got %v", err)
	}
}

func TestRemoteUninstallErrorStatusAndTransport(t *testing.T) {
	tr := &fakeAgentTransport{status: http.StatusInternalServerError}
	if err := (RemoteUninstall{Tr: tr}).Uninstall(context.Background(), transport.AgentRef{ID: "a1"}); err == nil {
		t.Fatal("want error")
	}
	tr = &fakeAgentTransport{err: errors.New("dial failed")}
	if err := (RemoteUninstall{Tr: tr}).Uninstall(context.Background(), transport.AgentRef{ID: "a1"}); err == nil {
		t.Fatal("want transport error")
	}
	if err := (RemoteUninstall{}).Uninstall(context.Background(), transport.AgentRef{ID: "a1"}); err == nil {
		t.Fatal("want no-transport error")
	}
}

// 409 — предохранитель на хосте: причина отказа должна доехать до UI и аудита
// без служебного префикса.
func TestRemoteUninstallRefusedReason(t *testing.T) {
	tr := &fakeAgentTransport{
		status: http.StatusConflict,
		body:   `{"ok":false,"error_code":409,"description":"tgproxy: uninstall: refused: на хосте работает сервер tgproxy (/etc/systemd/system/multi-user.target.wants/tgproxy-server.service)"}`,
	}
	err := (RemoteUninstall{Tr: tr}).Uninstall(context.Background(), transport.AgentRef{ID: "a1"})
	if err == nil {
		t.Fatal("want error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "на хосте работает сервер") {
		t.Fatalf("нет причины отказа: %q", msg)
	}
	if strings.Contains(msg, "refused:") {
		t.Fatalf("служебный префикс не срезан: %q", msg)
	}
}

// Тело не JSON — причину всё равно показываем, а не глотаем.
func TestRemoteUninstallRefusedRawBody(t *testing.T) {
	tr := &fakeAgentTransport{status: http.StatusConflict, body: "busy" + "\n"}
	err := (RemoteUninstall{Tr: tr}).Uninstall(context.Background(), transport.AgentRef{ID: "a1"})
	if err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("err=%v", err)
	}
}
