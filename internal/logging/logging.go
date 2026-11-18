// Package logging sets up the JSON logger shared by uptight and uptight-agent.
package logging

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
)

// Setup makes the default slog logger write JSON lines to stdout (the
// journal under systemd) and, when path is not empty, append them to path as
// well. The file is opened with O_APPEND, so logrotate's copytruncate works.
// If path cannot be opened, logging stays on stdout and the error is
// returned for the caller to log; a monitoring daemon should not refuse to
// start over its log file. close releases the file.
func Setup(stdout io.Writer, path string) (close func(), err error) {
	w := stdout
	close = func() {}
	if path != "" {
		// systemd's LogsDirectory creates the directory; without it (a
		// hand-run binary) create it here.
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		f, ferr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
		if ferr != nil {
			err = fmt.Errorf("open log file: %w", ferr)
		} else {
			w = io.MultiWriter(stdout, f)
			close = func() { _ = f.Close() }
		}
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(w, nil)))
	return close, err
}
