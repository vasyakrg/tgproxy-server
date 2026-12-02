package agents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/vasyakrg/tgproxy-server/internal/transport"
)

// ErrUninstallUnsupported — агент старой версии не знает /_agent/uninstall.
// Удаление записи это не блокирует: хост придётся почистить вручную.
var ErrUninstallUnsupported = errors.New("агент старой версии: удалённая деинсталляция не поддерживается")

// maxUninstallBody — ответ агента не несёт полезных данных; читаем ограниченно,
// чтобы не держать соединение.
const maxUninstallBody = 4 << 10

// refusalPrefix — служебный префикс описания отказа агента; в UI он лишний.
const refusalPrefix = "tgproxy: uninstall: refused: "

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

// Uninstall отправляет запрос. 409 — предохранитель на хосте (там работает
// сервер): причину возвращаем текстом, чтобы она попала в UI и аудит. 404 —
// старая версия агента; прочие не-2xx — ошибка с кодом.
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
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxUninstallBody))
	switch resp.StatusCode {
	case http.StatusAccepted, http.StatusOK, http.StatusNoContent:
		return nil
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return ErrUninstallUnsupported
	case http.StatusConflict:
		return fmt.Errorf("agents: uninstall %s: %s", ref.ID, refusalReason(body))
	default:
		return fmt.Errorf("agents: uninstall %s: status %d", ref.ID, resp.StatusCode)
	}
}

// refusalReason достаёт причину отказа из тела ошибки агента (JSON-конверт
// tgapi). Если разобрать не удалось — возвращаем тело как есть: пусть лучше
// будет некрасивый текст, чем «отказ без причины».
func refusalReason(body []byte) string {
	var env struct {
		Description string `json:"description"`
	}
	if err := json.Unmarshal(body, &env); err == nil && env.Description != "" {
		return strings.TrimPrefix(env.Description, refusalPrefix)
	}
	if s := strings.TrimSpace(string(body)); s != "" {
		return s
	}
	return "агент отказался снимать пакет, причина не указана"
}
