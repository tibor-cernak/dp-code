package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"dp/internal/protocol"
)

type Device struct {
	Address   string
	Name      string
	FirstSeen time.Time
	LastSeen  time.Time
	Apps      []protocol.App
	OS        string
	MAC       string
	DistroID    string
	VersionID   string
	BuildNumber string
	UBR         string
	Groups      []Group
	DeletedAt   *time.Time
}

type Server struct {
	db            *sql.DB
	secret        string
	curatedCPEs   []cpeRule
	curatedCPEsMu sync.RWMutex
}

func NewServer(dbPath string, secret string) (*Server, error) {
	db, err := openDB(dbPath)
	if err != nil {
		return nil, err
	}
	s := &Server{db: db, secret: secret}
	if err := s.reloadCuratedCPEs(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	addRoutes(mux, s)

	var handler http.Handler = mux
	handler = loggingMiddleware(handler)
	return handler
}

func (s *Server) recordDevice(address string) error {
	d := Device{Address: address, LastSeen: time.Now()}
	if err := s.saveDevice(d); err != nil {
		return err
	}
	return s.logEvent(address, "seen")
}

func (s *Server) recordApps(address string, name string, mac string, osInfo string, distroID string, versionID string, buildNumber string, ubr string, apps []protocol.App) error {
	existing, err := s.GetDevice(address)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	changed := errors.Is(err, sql.ErrNoRows) || !appsEqual(existing.Apps, apps)

	d := Device{Address: address, Name: name, LastSeen: time.Now(), MAC: mac, OS: osInfo, DistroID: distroID, VersionID: versionID, BuildNumber: buildNumber, UBR: ubr, Apps: apps}
	if err := s.saveDevice(d); err != nil {
		return err
	}
	if !changed {
		return nil
	}

	if err := s.saveAppSnapshot(address, apps); err != nil {
		return err
	}
	return s.logEvent(address, "apps_changed")
}

func appsEqual(a, b []protocol.App) bool {
	if len(a) != len(b) {
		return false
	}
	a, b = slices.Clone(a), slices.Clone(b)
	less := func(x, y protocol.App) int {
		if c := strings.Compare(x.Name, y.Name); c != 0 {
			return c
		}
		return strings.Compare(x.Version, y.Version)
	}
	slices.SortFunc(a, less)
	slices.SortFunc(b, less)
	return slices.Equal(a, b)
}

const devicesPageSize = 30

// ListDevices returns one page of non-deleted devices, optionally filtered
// by a substring match on name/address/os, along with the total number of
// matching devices (for computing page count).
func (s *Server) ListDevices(q string, page int) ([]Device, int, error) {
	if page < 1 {
		page = 1
	}

	where := "WHERE deleted_at IS NULL"
	var args []any
	if q != "" {
		where += " AND (name LIKE ? OR address LIKE ? OR os LIKE ?)"
		like := "%" + q + "%"
		args = append(args, like, like, like)
	}

	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM devices `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * devicesPageSize
	rows, err := s.db.Query(`
		SELECT address, name, first_seen, last_seen, apps, os, mac, distro_id, version_id, build_number, ubr
		FROM devices `+where+`
		ORDER BY last_seen DESC
		LIMIT ? OFFSET ?
	`, append(args, devicesPageSize, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var devices []Device
	for rows.Next() {
		var address, firstSeenStr, lastSeenStr string
		var name, appsJSON, osInfo, mac, distroID, versionID, buildNumber, ubr sql.NullString
		if err := rows.Scan(&address, &name, &firstSeenStr, &lastSeenStr, &appsJSON, &osInfo, &mac, &distroID, &versionID, &buildNumber, &ubr); err != nil {
			return nil, 0, err
		}

		d, err := deviceFromRow(address, name, firstSeenStr, lastSeenStr, appsJSON, osInfo, mac, distroID, versionID, buildNumber, ubr)
		if err != nil {
			return nil, 0, err
		}
		devices = append(devices, d)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	addresses := make([]string, len(devices))
	for i, d := range devices {
		addresses[i] = d.Address
	}
	groupsByAddress, err := s.ListGroupsForAddresses(addresses)
	if err != nil {
		return nil, 0, err
	}
	for i := range devices {
		devices[i].Groups = groupsByAddress[devices[i].Address]
	}

	return devices, total, nil
}

// GetDevice looks up a single device by address, including deleted ones
// (a device's detail page should still be reachable after deletion)
func (s *Server) GetDevice(address string) (Device, error) {
	var firstSeenStr, lastSeenStr string
	var name, appsJSON, osInfo, mac, distroID, versionID, buildNumber, ubr, deletedAtStr sql.NullString
	err := s.db.QueryRow(`
		SELECT address, name, first_seen, last_seen, apps, os, mac, distro_id, version_id, build_number, ubr, deleted_at
		FROM devices WHERE address = ?
	`, address).Scan(&address, &name, &firstSeenStr, &lastSeenStr, &appsJSON, &osInfo, &mac, &distroID, &versionID, &buildNumber, &ubr, &deletedAtStr)
	if err != nil {
		return Device{}, err
	}

	d, err := deviceFromRow(address, name, firstSeenStr, lastSeenStr, appsJSON, osInfo, mac, distroID, versionID, buildNumber, ubr)
	if err != nil {
		return Device{}, err
	}

	if deletedAtStr.Valid {
		deletedAt, err := time.Parse(time.RFC3339, deletedAtStr.String)
		if err != nil {
			return Device{}, err
		}
		d.DeletedAt = &deletedAt
	}
	return d, nil
}

func deviceFromRow(address string, name sql.NullString, firstSeenStr, lastSeenStr string, appsJSON, osInfo, mac, distroID, versionID, buildNumber, ubr sql.NullString) (Device, error) {
	firstSeen, err := time.Parse(time.RFC3339, firstSeenStr)
	if err != nil {
		return Device{}, err
	}
	lastSeen, err := time.Parse(time.RFC3339, lastSeenStr)
	if err != nil {
		return Device{}, err
	}

	var apps []protocol.App
	if appsJSON.Valid {
		if err := json.Unmarshal([]byte(appsJSON.String), &apps); err != nil {
			return Device{}, err
		}
	}

	return Device{Address: address, Name: name.String, FirstSeen: firstSeen, LastSeen: lastSeen, Apps: apps, OS: osInfo.String, MAC: mac.String, DistroID: distroID.String, VersionID: versionID.String, BuildNumber: buildNumber.String, UBR: ubr.String}, nil
}

type Alert struct {
	Address     string
	Name        string
	AlertType   AlertType
	TriggeredAt time.Time
	LastSeen    time.Time
}

// list open alerts, one row per device. soft_offline alerts only ever
// accompany an open unreachable alert for the same address, so the second
// row seen per address (ordered by triggered_at) just upgrades the status,
// keeping the original unreachable triggered_at as the "since" time.
func (s *Server) ListOpenAlerts() ([]Alert, error) {
	rows, err := s.db.Query(`
		SELECT alerts.address, devices.name, alerts.alert_type, alerts.triggered_at, devices.last_seen
		FROM alerts
		JOIN devices ON devices.address = alerts.address
		WHERE alerts.resolved_at IS NULL
		ORDER BY alerts.address, alerts.triggered_at
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var alerts []Alert
	byAddress := make(map[string]int)
	for rows.Next() {
		var address, triggeredAtStr, lastSeenStr string
		var name sql.NullString
		var alertType AlertType
		if err := rows.Scan(&address, &name, &alertType, &triggeredAtStr, &lastSeenStr); err != nil {
			return nil, err
		}

		triggeredAt, err := time.Parse(time.RFC3339, triggeredAtStr)
		if err != nil {
			return nil, err
		}
		lastSeen, err := time.Parse(time.RFC3339, lastSeenStr)
		if err != nil {
			return nil, err
		}

		if i, ok := byAddress[address]; ok {
			alerts[i].AlertType = alertType
			continue
		}

		byAddress[address] = len(alerts)
		alerts = append(alerts, Alert{
			Address:     address,
			LastSeen:    lastSeen,
			Name:        name.String,
			AlertType:   alertType,
			TriggeredAt: triggeredAt,
		})
	}
	return alerts, rows.Err()
}

type DeviceEvent struct {
	Address    string
	Name       string
	EventType  string
	OccurredAt time.Time
}

const eventsPageSize = 30

// ListDeviceEvents returns one page of device events (most recent first),
// optionally filtered by a substring match on device name/address/event
// type, along with the total number of matching events.
func (s *Server) ListDeviceEvents(q string, page int) ([]DeviceEvent, int, error) {
	if page < 1 {
		page = 1
	}

	where := ""
	var args []any
	if q != "" {
		where = "WHERE (devices.name LIKE ? OR device_events.address LIKE ? OR device_events.event_type LIKE ?)"
		like := "%" + q + "%"
		args = append(args, like, like, like)
	}

	var total int
	if err := s.db.QueryRow(`
		SELECT COUNT(*) FROM device_events
		JOIN devices ON devices.address = device_events.address
		`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * eventsPageSize
	rows, err := s.db.Query(`
		SELECT device_events.address, devices.name, device_events.event_type, device_events.occurred_at
		FROM device_events
		JOIN devices ON devices.address = device_events.address
		`+where+`
		ORDER BY device_events.occurred_at DESC
		LIMIT ? OFFSET ?
	`, append(args, eventsPageSize, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var events []DeviceEvent
	for rows.Next() {
		var address, eventType, occurredAtStr string
		var name sql.NullString
		if err := rows.Scan(&address, &name, &eventType, &occurredAtStr); err != nil {
			return nil, 0, err
		}

		occurredAt, err := time.Parse(time.RFC3339, occurredAtStr)
		if err != nil {
			return nil, 0, err
		}

		events = append(events, DeviceEvent{
			Address:    address,
			Name:       name.String,
			EventType:  eventType,
			OccurredAt: occurredAt,
		})
	}
	return events, total, rows.Err()
}
