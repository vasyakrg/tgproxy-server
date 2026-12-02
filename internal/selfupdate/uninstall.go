package selfupdate

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// WriteUninstallRequest кладёт в <data_dir>/updates/staged/request команду на
// удаление пакета; её применит root-oneshot tgproxy-update-{component}.service.
// Вызывается непривилегированным процессом агента (владелец data_dir), поэтому
// файл создаётся атомарно с правами 0600 и проверяется Applier'ом повторно.
// Наличие version необязательно (dev-сборка): невалидная версия опускается.
func WriteUninstallRequest(dataDir, version string) error {
	if dataDir == "" {
		dataDir = "/var/lib/tgproxy"
	}
	updates := filepath.Join(dataDir, "updates")
	if err := os.MkdirAll(updates, 0o750); err != nil {
		return fmt.Errorf("uninstall: каталог updates: %w", err)
	}
	tmp, err := os.MkdirTemp(updates, ".uninstall-")
	if err != nil {
		return fmt.Errorf("uninstall: staging: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(tmp)
		}
	}()
	req := Request{Component: ComponentAgent, Action: ActionUninstall}
	if version != "" && versionRe.MatchString(version) {
		req.Version = version
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err //nolint:wrapcheck // фиксированная структура, ошибка невозможна
	}
	if err := writeFileAtomic(tmp, filepath.Join(tmp, "request"), 0o600, func(w io.Writer) error {
		_, err := w.Write(append(b, '\n'))
		return err
	}); err != nil {
		return fmt.Errorf("uninstall: request: %w", err)
	}
	staged := filepath.Join(updates, "staged")
	if err := os.RemoveAll(staged); err != nil {
		return fmt.Errorf("uninstall: старый staged: %w", err)
	}
	if err := os.Rename(tmp, staged); err != nil {
		return fmt.Errorf("uninstall: staged: %w", err)
	}
	ok = true
	return nil
}
