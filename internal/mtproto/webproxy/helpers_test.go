package webproxy

import (
	"io"
	"log/slog"
)

// slogDiscard — тихий лог для тестов.
func slogDiscard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
