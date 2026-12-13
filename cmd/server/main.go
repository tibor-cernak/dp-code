package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"

	"dp/internal/logging"
	"dp/internal/server"
)

func main() {
	var secret string
	flag.StringVar(&secret, "secret", "", "shared secret - verifies probe reports via HMAC; must match each probe's -secret")
	flag.Parse()

	logFile, err := logging.Setup("server")
	if err != nil {
		fmt.Fprintln(os.Stderr, "logging setup:", err)
		os.Exit(1)
	}
	defer logFile.Close()

	srv, err := server.NewServer("dp.db", secret)
	if err != nil {
		slog.Error("new server", "err", err)
		return
	}

	go func() {
		if err := srv.ListenUDP(); err != nil {
			slog.Error("listen udp", "err", err)
		}
	}()

	go func() {
		if err := srv.ListenTCP(); err != nil {
			slog.Error("listen tcp", "err", err)
		}
	}()

	go srv.StartAlertLoop()
	go srv.StartCVESyncLoop()

	slog.Info("http listening", "addr", ":8080")
	if err := http.ListenAndServe(":8080", srv.Handler()); err != nil {
		slog.Error("http listen", "err", err)
	}
}
