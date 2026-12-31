package main

import (
	"errors"
	"log/slog"
	"os"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/progamesigner/lofn/internal/cli"
)

var version = "dev"

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if err := cli.Run(os.Args[1:], version); err != nil {
		// pgx includes the input in parse errors, even for malformed credentials.
		if _, ok := errors.AsType[*pgconn.ParseConfigError](err); ok {
			err = errors.New("cannot parse database_url")
		}
		slog.Error("lofn failed", "error", err)
		os.Exit(1)
	}
}
