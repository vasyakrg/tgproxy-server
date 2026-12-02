package agents

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/vasyakrg/tgproxy-server/internal/transport"
)

// ErrUninstallUnsupported — агент старой версии не знает /_agent/uninstall.
// Удаление записи это не блокирует: хост придётся почистить вручную.
var ErrUninstallUnsupported = errors.New("агент старой версии: удалённая деинсталляция не поддерживается")

// maxUninstallBody — ответ агента не несёт полезных данных; читаем ограниченно,
// чтобы не держать соединение.
const maxUninstallBody = 4 << 10

// Uninstaller просит агента снять пакет tgproxy со своего хоста.
type Uninstaller interface {
	Uninstall(ctx context.Context, ref transport.AgentRef) error
}

// RemoteUninstall реализует Uninstaller поверх AgentTransport (dial или reverse):
// POST /_agent/uninstall. Агент отвечает 202 и ставит root-oneshot в очередь,
// поэтому успех означает «команда принята», а не «пакет уже удалён».
type RemoteUninstall struct {
	Tr transport.AgentTransport
}

var _ Uninstaller = RemoteUninstall{}

// Uninstall отправляет запрос. 404 — старая версия агента; прочие не-2xx —
// ошибка с кодом (тело не включаем: там нет секретов, но и пользы нет).
func (u RemoteUninstall) Uninstall(ctx context.Context, ref transport.AgentRef) error {
	if u.Tr == nil {
		return errors.New("agents: uninstaller has no transport")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://agent"+transport.UninstallPath, http.NoBody)
	if err != nil {
		return fmt.Errorf("agents: uninstall request: %w", err)
	}
	resp, err := u.Tr.RoundTrip(ctx, ref, req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxUninstallBody))
	switch resp.StatusCode {
	case http.StatusAccepted, http.StatusOK, http.StatusNoContent:
		return nil
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return ErrUninstallUnsupported
	default:
		return fmt.Errorf("agents: uninstall %s: status %d", ref.ID, resp.StatusCode)
	}
}
