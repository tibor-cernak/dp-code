package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"

	"dp/internal/protocol"
)

func (s *Server) ListenTCP() error {
	ln, err := net.Listen("tcp4", fmt.Sprintf(":%d", protocol.DiscoverPort))
	if err != nil {
		return fmt.Errorf("tcp listen: %w", err)
	}
	defer ln.Close()

	for {
		conn, err := ln.Accept()
		if err != nil {
			slog.Error("tcp accept", "err", err)
			continue
		}
		go s.handleTCP(conn)
	}
}

func (s *Server) handleTCP(conn net.Conn) {
	defer conn.Close()

	data, err := io.ReadAll(conn)
	if err != nil {
		slog.Error("tcp read", "err", err)
		return
	}

	sig, body, _ := strings.Cut(string(data), "\n")

	if s.secret != "" {
		h := hmac.New(sha256.New, []byte(s.secret))
		h.Write([]byte(body))
		expected := hex.EncodeToString(h.Sum(nil))
		if !hmac.Equal([]byte(sig), []byte(expected)) {
			slog.Warn("tcp: invalid signature", "addr", conn.RemoteAddr())
			return
		}
	}

	tag, body, _ := strings.Cut(body, "\n")

	switch tag {
	case protocol.AppInfo:
		address := conn.RemoteAddr().(*net.TCPAddr).IP.String()
		slog.Info("received app info", "address", address)
		name, rest, _ := strings.Cut(body, "\n")
		mac, rest, _ := strings.Cut(rest, "\n")
		osLine, appsBody, _ := strings.Cut(rest, "\n")
		osInfo, osRest, _ := strings.Cut(osLine, "\t")
		distroID, osRest, _ := strings.Cut(osRest, "\t")
		versionID, osRest, _ := strings.Cut(osRest, "\t")
		buildNumber, ubr, _ := strings.Cut(osRest, "\t")
		var apps []protocol.App
		if appsBody != "" {
			lines := strings.Split(appsBody, "\n")
			apps = make([]protocol.App, len(lines))
			for i, line := range lines {
				name, rest, _ := strings.Cut(line, "\t")
				version, source, _ := strings.Cut(rest, "\t")
				apps[i] = protocol.App{Name: name, Version: version, Source: source}
			}
		}
		if err := s.recordApps(address, name, mac, osInfo, distroID, versionID, buildNumber, ubr, apps); err != nil {
			slog.Error("record apps", "err", err)
		}
	default:
		slog.Warn("tcp: unknown message tag", "tag", tag)
	}
}
