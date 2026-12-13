package server

import (
	"fmt"
	"log/slog"
	"net"
	"strings"

	"dp/internal/protocol"
)

func (s *Server) ListenUDP() error {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: protocol.DiscoverPort})
	if err != nil {
		return fmt.Errorf("udp listen: %w", err)
	}
	defer conn.Close()

	slog.Info("udp listening", "port", conn.LocalAddr().(*net.UDPAddr).Port)

	buf := make([]byte, 1024)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			slog.Error("udp read", "err", err)
			continue
		}

		tag, _, _ := strings.Cut(string(buf[:n]), "\n")

		switch tag {
		case protocol.Discover:
			slog.Info("received discover packet", "addr", addr.String())
			if err := s.recordDevice(addr.IP.String()); err != nil {
				slog.Error("record device", "err", err)
			}
			reply := protocol.Welcome + "\n30"
			if _, err := conn.WriteToUDP([]byte(reply), addr); err != nil {
				slog.Error("udp write", "err", err)
			}
		default:
			slog.Warn("udp: unknown message tag", "tag", tag)
		}
	}
}
