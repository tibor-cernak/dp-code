// Package logging sets up the process-wide slog default logger, writing to
// both stdout and a log file on disk.
package logging

import (
	"io"
	"log/slog"
	"os"
)

// Setup opens (or creates) "<name>.log" in the working directory, points the
// default slog logger at both it and stdout, and returns the file so the
// caller can defer its closure.
func Setup(name string) (*os.File, error) {
	f, err := os.OpenFile(name+".log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}

	handler := slog.NewTextHandler(io.MultiWriter(os.Stdout, f), nil)
	slog.SetDefault(slog.New(handler))

	return f, nil
}
