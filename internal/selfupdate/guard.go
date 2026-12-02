package selfupdate

import (
	"fmt"
	"os"
)

// ServerRolePaths — маркеры того, что хост работает сервером: включённый юнит
// (wants-симлинк, который создаёт systemctl enable), ссылка/маска юнита и
// drop-in'ы.
//
// /etc/tgproxy/server.yaml сюда НЕ входит: deb кладёт шаблон server.yaml на
// любой хост, включая чистый агент, — по наличию файла роль не отличить.
var ServerRolePaths = []string{
	"/etc/systemd/system/tgproxy-server.service",
	"/etc/systemd/system/tgproxy-server.service.d",
	"/etc/systemd/system/multi-user.target.wants/tgproxy-server.service",
}

// ErrUninstallRefused — сработал предохранитель: пакет сознательно не снимаем.
// Это не ошибка dpkg: purge даже не начинался, и запись агента на сервере при
// этом удаляется как обычно.
type ErrUninstallRefused struct{ Reason string }

func (e ErrUninstallRefused) Error() string { return "удаление отменено: " + e.Reason }

// HostRunsServer сообщает, работает ли хост сервером tgproxy, и каким маркером
// это видно. Проверка не требует привилегий (юниты читаются всем), поэтому её
// делают обе стороны: непривилегированный агент — чтобы отказать сразу и
// вернуть причину серверу, root-апплаер — окончательно, перед dpkg --purge.
//
// Хост, где сервер запущен вручную и не включён в автозапуск, маркера не даёт:
// это осознанный компромисс в пользу простой проверки без D-Bus.
func HostRunsServer() (string, bool) { return hostRunsServerIn(nil) }

func hostRunsServerIn(paths []string) (string, bool) {
	if len(paths) == 0 {
		paths = ServerRolePaths
	}
	for _, p := range paths {
		if _, err := os.Lstat(p); err == nil {
			return p, true
		}
	}
	return "", false
}

// refuseUninstall — отказ с причиной для result.json и журнала.
func refuseUninstall(format string, args ...any) error {
	return ErrUninstallRefused{Reason: fmt.Sprintf(format, args...)}
}
