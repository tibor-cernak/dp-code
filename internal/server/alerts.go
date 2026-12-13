package server

import (
	"log/slog"
	"time"
)

const unreachableThreshold = 24 * time.Hour
const alertCheckInterval = 1 * time.Hour

type AlertType string

const (
	AlertUnreachable AlertType = "unreachable"
	AlertSoftOffline AlertType = "soft_offline"
)

func (s *Server) StartAlertLoop() {
	ticker := time.NewTicker(alertCheckInterval)
	defer ticker.Stop()

	for {
		s.runChecks()
		<-ticker.C
	}
}

func (s *Server) runChecks() {
	if err := s.checkUnreachableDevices(); err != nil {
		slog.Error("check unreachable devices", "err", err)
	}
	if err := s.checkSoftOffline(); err != nil {
		slog.Error("check soft offline", "err", err)
	}
}

func (s *Server) checkUnreachableDevices() error {
	cutoff := time.Now().Add(-unreachableThreshold).Format(time.RFC3339)

	rows, err := s.db.Query(`
		SELECT address FROM devices
		WHERE last_seen < ?
		AND deleted_at IS NULL
		AND address NOT IN (
			SELECT address FROM alerts WHERE alert_type = ? AND resolved_at IS NULL
		)
	`, cutoff, AlertUnreachable)
	if err != nil {
		return err
	}
	defer rows.Close()

	var addresses []string
	for rows.Next() {
		var address string
		if err := rows.Scan(&address); err != nil {
			return err
		}
		addresses = append(addresses, address)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	for _, address := range addresses {
		if err := s.insertAlert(address, AlertUnreachable); err != nil {
			return err
		}
	}
	return nil
}

// ping devices that are unreachable and check whether they respond
func (s *Server) checkSoftOffline() error {
	rows, err := s.db.Query(`
		SELECT address FROM alerts
		WHERE alert_type = ? AND resolved_at IS NULL
		AND address NOT IN (
			SELECT address FROM alerts WHERE alert_type = ? AND resolved_at IS NULL
		)
	`, AlertUnreachable, AlertSoftOffline)
	if err != nil {
		return err
	}
	defer rows.Close()

	var addresses []string
	for rows.Next() {
		var address string
		if err := rows.Scan(&address); err != nil {
			return err
		}
		addresses = append(addresses, address)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	for _, address := range addresses {
		reachable, err := pingHost(address)
		if err != nil {
			slog.Error("ping", "address", address, "err", err)
			continue
		}
		if !reachable {
			continue
		}
		if err := s.insertAlert(address, AlertSoftOffline); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) insertAlert(address string, alertType AlertType) error {
	_, err := s.db.Exec(`
		INSERT INTO alerts (address, alert_type, triggered_at)
		VALUES (?, ?, ?)
	`, address, alertType, time.Now().Format(time.RFC3339))
	return err
}
