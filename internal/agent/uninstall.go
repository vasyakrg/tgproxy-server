package agent

import (
	"net/http"

	"github.com/vasyakrg/tgproxy-server/internal/selfupdate"
)

// hostRunsServer — подменяется в тестах: на хосте включён серверный юнит.
var hostRunsServer = selfupdate.HostRunsServer

// handleUninstall — POST /_agent/uninstall: сервер (единственный клиент с
// сертификатом SAN tgproxy-server) просит снять пакет tgproxy с этого хоста.
// Агент не может удалить себя сам (юнит без привилегий), поэтому кладёт
// request в updates/staged; root-oneshot tgproxy-update-agent.service выполнит
// dpkg --purge. Ответ 202 — команда принята и поставлена в очередь.
//
// Предохранитель: если хост работает ещё и сервером, пакет не трогаем. Пакет
// один на две роли, и purge на серверном хосте сносит сервер вместе с БД и KEK;
// ровно это случилось на tgfarm, где рядом с сервером жил агент kz2. Отказ
// возвращается сразу (409) и доезжает до UI сервера как причина. Апплаер
// проверяет то же самое ещё раз, уже перед dpkg --purge.
//
// Идемпотентен: повторный вызов перезаписывает staged. Если path-юнит
// самообновления на хосте не включён, запрос останется лежать без эффекта —
// это best-effort, сервер удаляет запись агента независимо.
func (a *Agent) handleUninstall(w http.ResponseWriter, _ *http.Request) {
	if marker, ok := hostRunsServer(); ok {
		a.logger.Warn("agent uninstall: refused, host runs server", "marker", marker)
		writeAgentError(w, http.StatusConflict, "",
			"tgproxy: uninstall: refused: на хосте работает сервер tgproxy ("+marker+")")
		return
	}
	if err := selfupdate.WriteUninstallRequest(a.cfg.DataDir, a.currentVersion()); err != nil {
		a.logger.Error("agent uninstall: request not staged", "error", err)
		writeAgentError(w, http.StatusInternalServerError, "", "tgproxy: uninstall: cannot stage request")
		return
	}
	a.logger.Warn("agent uninstall: request staged, package will be purged by update apply")
	w.WriteHeader(http.StatusAccepted)
}
