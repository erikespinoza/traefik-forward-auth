package tfa

import (
	"log/slog"
	"os"
)

var (
	log      *slog.Logger
	exitFunc = os.Exit
)

// NewDefaultLogger creates a new logger based on the current configuration.
func NewDefaultLogger() *slog.Logger {
	var level slog.Level
	switch config.LogLevel {
	case "trace", "debug":
		level = slog.LevelDebug
	case "info":
		level = slog.LevelInfo
	case "error", "fatal", "panic":
		level = slog.LevelError
	default:
		level = slog.LevelWarn
	}

	opts := &slog.HandlerOptions{Level: level}

	var handler slog.Handler
	if config.LogFormat == "json" {
		handler = slog.NewJSONHandler(os.Stdout, opts)
	} else {
		handler = slog.NewTextHandler(os.Stdout, opts)
	}

	log = slog.New(handler)
	slog.SetDefault(log)
	return log
}

func logFatal(msg string, args ...any) {
	log.Error(msg, args...)
	exitFunc(1)
}
