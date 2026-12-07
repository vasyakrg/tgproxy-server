// Package site отдаёт статический сайт-прикрытие на fallthrough
// dedicated-листенера MTProto (docs/mtproto.md §8): тот же домен и тот же
// сертификат, что у FakeTLS-входа, отвечают обычным HTTPS-сайтом, а не
// заглушкой 404. Активный зонд, доведший TLS-рукопожатие до конца, видит сайт.
//
// Каталог читается на каждый запрос, поэтому правка файлов подхватывается без
// рестарта. Листинг каталогов и скрытые файлы (сегмент пути с точки) не
// отдаются никогда, кроме стандартного .well-known/: сайт-прикрытие не должен
// раскрывать содержимое каталога.
package site

import (
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// indexFile — файл главной страницы; без него сайт-прикрытие бессмысленен.
const indexFile = "index.html"

// wellKnown — единственный скрытый каталог, который отдаётся: на нём держатся
// security.txt, assetlinks.json и прочие стандартные файлы правдоподобного сайта.
const wellKnown = ".well-known"

// Site — http.Handler статического сайта.
type Site struct {
	fsys fs.FS
}

// New проверяет каталог и возвращает обработчик. Ошибка — каталога нет, это не
// каталог или в нём нет index.html: сервер не должен стартовать с «сайтом»,
// который отвечает 404 на главной.
func New(dir string) (*Site, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("site: %q: %w", dir, err)
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("site: %w", err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("site: %q is not a directory", abs)
	}
	fsys := os.DirFS(abs)
	if _, err := fs.Stat(fsys, indexFile); err != nil {
		return nil, fmt.Errorf("site: %q has no %s: %w", abs, indexFile, err)
	}
	return &Site{fsys: fsys}, nil
}

// ServeHTTP отдаёт GET/HEAD; остальные методы — 405. Любая проблема с путём
// или файлом — 404 без деталей, как у обычного сайта.
func (s *Site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	name, ok := requestPath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	st, err := fs.Stat(s.fsys, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if st.IsDir() {
		name = path.Join(name, indexFile) // "." + index.html → index.html
		if st, err = fs.Stat(s.fsys, name); err != nil || st.IsDir() {
			http.NotFound(w, r)
			return
		}
	}
	f, err := s.fsys.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()
	rs, ok := f.(io.ReadSeeker)
	if !ok {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.ServeContent(w, r, path.Base(name), st.ModTime(), rs)
}

// requestPath превращает URL-путь в имя внутри fs.FS. ok=false — путь не
// может быть отдан: выход за корень (fs.ValidPath), скрытый сегмент или
// невалидное имя. ".." не проходит fs.ValidPath, а path.Clean схлопывает
// "/a/../../b" в "/b", поэтому выход за корень каталога невозможен.
func requestPath(p string) (name string, ok bool) {
	name = strings.TrimPrefix(path.Clean("/"+p), "/")
	if name == "" {
		return ".", true
	}
	if !fs.ValidPath(name) {
		return "", false
	}
	for i, seg := range strings.Split(name, "/") {
		if !strings.HasPrefix(seg, ".") || (i == 0 && seg == wellKnown) {
			continue
		}
		return "", false
	}
	return name, true
}
