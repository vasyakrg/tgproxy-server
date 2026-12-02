package agent

import (
	"net/http"

	"github.com/vasyakrg/tgproxy-server/internal/selfupdate"
)

// handleUninstall — POST /_agent/uninstall: сервер (единственный клиент с
// сертификатом SAN tgproxy-server) просит снять пакет tgproxy с этого хоста.
// Агент не может удалить себя сам (юнит без привилегий), поэтому кладёт
// request в updates/staged; root-oneshot tgproxy-update-agent.service выполнит
// dpkg --purge. Ответ 202 — команда принята и поставлена в очередь.
//
// Идемпотентен: повторный вызов перезаписывает staged. Если path-юнит
// самообновления на хосте не включён, запрос останется лежать без эффекта —
// это best-effort, сервер удаляет запись агента независимо.
func (a *Agent) handleUninstall(w http.ResponseWriter, _ *http.Request) {
	if err := selfupdate.WriteUninstallRequest(a.cfg.DataDir, a.currentVersion()); err != nil {
		a.logger.Error("agent uninstall: request not staged", "error", err)
		writeAgentError(w, http.StatusInternalServerError, "", "tgproxy: uninstall: cannot stage request")
		return
	}
	a.logger.Warn("agent uninstall: request staged, package will be purged by update apply")
	w.WriteHeader(http.StatusAccepted)
}
