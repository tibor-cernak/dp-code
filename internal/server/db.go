package server

import (
	"database/sql"
	"encoding/json"
	"time"

	_ "modernc.org/sqlite"

	"dp/internal/protocol"
)

func createTables(db *sql.DB) error {
	creators := []func(*sql.DB) error{
		createDeviceTable,
		createDeviceEventsTable,
		createDeviceAppSnapshotsTable,
		createAlertsTable,
		createGroupsTable,
		createGroupSubnetsTable,
		createDeviceGroupsTable,
		createCPECVECacheTable,
		createPackageCVECacheTable,
		createWindowsBuildCVECacheTable,
		createCuratedCPETable,
	}
	for _, creator := range creators {
		if err := creator(db); err != nil {
			return err
		}
	}
	if err := seedGroups(db); err != nil {
		return err
	}
	return seedCuratedCPEs(db)
}

func createDeviceTable(db *sql.DB) error {
	sqlStmt := `
	CREATE TABLE IF NOT EXISTS devices (
	    address TEXT PRIMARY KEY,
	    name TEXT,
	    first_seen TEXT,
	    last_seen TEXT,
	    apps TEXT,
	    os TEXT,
	    mac TEXT,
	    distro_id TEXT,
	    version_id TEXT,
	    build_number TEXT,
	    ubr TEXT,
	    notes TEXT,
	    deleted_at TEXT
	)
	`
	_, err := db.Exec(sqlStmt)
	return err
}

func createDeviceEventsTable(db *sql.DB) error {
	sqlStmt := `
	CREATE TABLE IF NOT EXISTS device_events (
    	id INTEGER PRIMARY KEY AUTOINCREMENT,
      	address TEXT,
      	occurred_at TEXT,
      	event_type TEXT,
    	FOREIGN KEY (address) REFERENCES devices(address)
	)`
	_, err := db.Exec(sqlStmt)
	if err != nil {
		return err
	}
	return nil
}

func createDeviceAppSnapshotsTable(db *sql.DB) error {
	sqlStmt := `
	CREATE TABLE IF NOT EXISTS device_app_snapshots (
	    id INTEGER PRIMARY KEY AUTOINCREMENT,
	    address TEXT,
	    occurred_at TEXT,
	    apps TEXT,
	    FOREIGN KEY (address) REFERENCES devices(address)
	)`
	_, err := db.Exec(sqlStmt)
	return err
}

func createAlertsTable(db *sql.DB) error {
	sqlStmt := `
	CREATE TABLE IF NOT EXISTS alerts (
	    id INTEGER PRIMARY KEY AUTOINCREMENT,
	    address TEXT,
	    alert_type TEXT,
	    triggered_at TEXT,
	    resolved_at TEXT,
	    FOREIGN KEY (address) REFERENCES devices(address)
	)`
	_, err := db.Exec(sqlStmt)
	if err != nil {
		return err
	}
	return nil
}

func createGroupsTable(db *sql.DB) error {
	sqlStmt := `
	CREATE TABLE IF NOT EXISTS groups (
	    id INTEGER PRIMARY KEY AUTOINCREMENT,
	    name TEXT NOT NULL,
	    category TEXT NOT NULL,
	    risk_coefficient INTEGER,
	    color TEXT,
	    UNIQUE(name, category)
	)`
	_, err := db.Exec(sqlStmt)
	return err
}

// group_subnets only ever gets rows for category='location' groups today -
// that's the one axis auto-assignment applies to (see autoAssignLocationGroup)
func createGroupSubnetsTable(db *sql.DB) error {
	sqlStmt := `
	CREATE TABLE IF NOT EXISTS group_subnets (
	    id INTEGER PRIMARY KEY AUTOINCREMENT,
	    group_id INTEGER NOT NULL,
	    cidr TEXT NOT NULL,
	    FOREIGN KEY (group_id) REFERENCES groups(id)
	)`
	_, err := db.Exec(sqlStmt)
	return err
}

func createDeviceGroupsTable(db *sql.DB) error {
	sqlStmt := `
	CREATE TABLE IF NOT EXISTS device_groups (
	    address TEXT NOT NULL,
	    group_id INTEGER NOT NULL,
	    PRIMARY KEY (address, group_id),
	    FOREIGN KEY (address) REFERENCES devices(address),
	    FOREIGN KEY (group_id) REFERENCES groups(id)
	)`
	_, err := db.Exec(sqlStmt)
	return err
}

func createCPECVECacheTable(db *sql.DB) error {
	sqlStmt := `
	CREATE TABLE IF NOT EXISTS cpe_cve_cache (
	    id INTEGER PRIMARY KEY AUTOINCREMENT,
	    cve_id TEXT NOT NULL,
	    vendor TEXT NOT NULL,
	    product TEXT NOT NULL,
	    description TEXT,
	    cvss_score REAL,
	    epss_score REAL,
	    kev INTEGER NOT NULL DEFAULT 0,
	    exact_version TEXT,
	    version_start_including TEXT,
	    version_start_excluding TEXT,
	    version_end_including TEXT,
	    version_end_excluding TEXT,
	    synced_at TEXT NOT NULL
	)`
	if _, err := db.Exec(sqlStmt); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_cpe_cve_cache_cve_id ON cpe_cve_cache(cve_id)`); err != nil {
		return err
	}
	_, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_cpe_cve_cache_vendor_product ON cpe_cve_cache(vendor, product)`)
	return err
}

// package_cve_cache is keyed by (distro, release, package_name), not CPE
// vendor/product - package names from a package manager are already clean
// identities, no curated matching needed (see cpe.go for the free-text side).
func createPackageCVECacheTable(db *sql.DB) error {
	sqlStmt := `
	CREATE TABLE IF NOT EXISTS package_cve_cache (
	    id INTEGER PRIMARY KEY AUTOINCREMENT,
	    cve_id TEXT NOT NULL,
	    distro TEXT NOT NULL,
	    release TEXT NOT NULL,
	    package_name TEXT NOT NULL,
	    fixed_version TEXT NOT NULL,
	    description TEXT,
	    cvss_score REAL NOT NULL DEFAULT 0,
	    epss_score REAL NOT NULL DEFAULT 0,
	    kev INTEGER NOT NULL DEFAULT 0,
	    synced_at TEXT NOT NULL
	)`
	if _, err := db.Exec(sqlStmt); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_package_cve_cache_lookup ON package_cve_cache(distro, release, package_name)`); err != nil {
		return err
	}
	_, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_package_cve_cache_cve_id ON package_cve_cache(cve_id)`)
	return err
}

func createWindowsBuildCVECacheTable(db *sql.DB) error {
	sqlStmt := `
	CREATE TABLE IF NOT EXISTS windows_build_cve_cache (
	    id INTEGER PRIMARY KEY AUTOINCREMENT,
	    cve_id TEXT NOT NULL,
	    build_number TEXT NOT NULL,
	    fixed_ubr INTEGER NOT NULL,
	    title TEXT,
	    cvss_score REAL NOT NULL DEFAULT 0,
	    kb_number TEXT,
	    kb_url TEXT,
	    synced_at TEXT NOT NULL
	)`
	if _, err := db.Exec(sqlStmt); err != nil {
		return err
	}
	_, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_windows_build_cve_cache_build ON windows_build_cve_cache(build_number)`)
	return err
}

func createCuratedCPETable(db *sql.DB) error {
	_, err := db.Exec(`
	CREATE TABLE IF NOT EXISTS curated_cpe (
	    id INTEGER PRIMARY KEY AUTOINCREMENT,
	    pattern TEXT NOT NULL,
	    vendor TEXT NOT NULL,
	    product TEXT NOT NULL
	)`)
	return err
}

// TODO ask what seed groups there will be
func seedGroups(db *sql.DB) error {
	seeds := []struct {
		name     string
		category string
		risk     any
		color    string
	}{
		{"Server", "hw_type", nil, "#6b7280"},
		{"PC", "hw_type", nil, "#6b7280"},
		{"Laptop", "hw_type", nil, "#6b7280"},
		{"Perimeter", "location", 8, "#dc2626"},
		{"Critical", "location", 10, "#b91c1c"},
		{"Internal", "location", 2, "#16a34a"},
	}
	for _, g := range seeds {
		if _, err := db.Exec(`
			INSERT OR IGNORE INTO groups (name, category, risk_coefficient, color)
			VALUES (?, ?, ?, ?)
		`, g.name, g.category, g.risk, g.color); err != nil {
			return err
		}
	}
	return nil
}

func openDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	for _, pragma := range []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA journal_mode = WAL",
		"PRAGMA busy_timeout = 5000",
	} {
		if _, err := db.Exec(pragma); err != nil {
			return nil, err
		}
	}
	if err := createTables(db); err != nil {
		return nil, err
	}
	return db, nil
}

// upsert into devices table
func (s *Server) saveDevice(d Device) error {
	var appsJSON any
	if d.Apps != nil {
		b, err := json.Marshal(d.Apps)
		if err != nil {
			return err
		}
		appsJSON = string(b)
	}

	var name any
	if d.Name != "" {
		name = d.Name
	}

	var osInfo any
	if d.OS != "" {
		osInfo = d.OS
	}

	var mac any
	if d.MAC != "" {
		mac = d.MAC
	}

	var distroID any
	if d.DistroID != "" {
		distroID = d.DistroID
	}

	var versionID any
	if d.VersionID != "" {
		versionID = d.VersionID
	}

	var buildNumber any
	if d.BuildNumber != "" {
		buildNumber = d.BuildNumber
	}

	var ubr any
	if d.UBR != "" {
		ubr = d.UBR
	}

	var isNew bool
	if err := s.db.QueryRow(`SELECT NOT EXISTS(SELECT 1 FROM devices WHERE address = ?)`, d.Address).Scan(&isNew); err != nil {
		return err
	}

	_, err := s.db.Exec(`
		INSERT INTO devices (address, name, first_seen, last_seen, apps, os, mac, distro_id, version_id, build_number, ubr)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(address) DO UPDATE SET
			name = COALESCE(excluded.name, devices.name),
			last_seen = excluded.last_seen,
			apps = COALESCE(excluded.apps, devices.apps),
			os = COALESCE(excluded.os, devices.os),
			mac = COALESCE(excluded.mac, devices.mac),
			distro_id = COALESCE(excluded.distro_id, devices.distro_id),
			version_id = COALESCE(excluded.version_id, devices.version_id),
			build_number = COALESCE(excluded.build_number, devices.build_number),
			ubr = COALESCE(excluded.ubr, devices.ubr)
	`, d.Address, name, d.LastSeen.Format(time.RFC3339), d.LastSeen.Format(time.RFC3339), appsJSON, osInfo, mac, distroID, versionID, buildNumber, ubr)
	if err != nil {
		return err
	}

	if isNew {
		if err := s.autoAssignLocationGroup(d.Address); err != nil {
			return err
		}
	}

	return s.resolveAlerts(d.Address, d.LastSeen)
}

func (s *Server) UpdateDeviceName(address, name string) error {
	if _, err := s.db.Exec(`UPDATE devices SET name = ? WHERE address = ?`, name, address); err != nil {
		return err
	}
	return s.logEvent(address, "renamed")
}

// DeleteDevice soft-deletes a device: it drops off the live devices list
// and stops generating alerts, but its history (device_events, past alerts)
// stays intact for later reporting.
func (s *Server) DeleteDevice(address string) error {
	now := time.Now()
	if _, err := s.db.Exec(`UPDATE devices SET deleted_at = ? WHERE address = ?`, now.Format(time.RFC3339), address); err != nil {
		return err
	}
	if err := s.logEvent(address, "deleted"); err != nil {
		return err
	}
	return s.resolveAlerts(address, now)
}

// close out any open alerts for address (called when a device checks in)
func (s *Server) resolveAlerts(address string, resolvedAt time.Time) error {
	_, err := s.db.Exec(`
		UPDATE alerts SET resolved_at = ?
		WHERE address = ? AND resolved_at IS NULL
	`, resolvedAt.Format(time.RFC3339), address)
	return err
}

// insert a row into device_events
func (s *Server) logEvent(address string, eventType string) error {
	_, err := s.db.Exec(`
		INSERT INTO device_events (address, occurred_at, event_type)
		VALUES (?, ?, ?)
	`, address, time.Now().Format(time.RFC3339), eventType)
	return err
}

// snapshot a device's installed apps into device_app_snapshots
func (s *Server) saveAppSnapshot(address string, apps []protocol.App) error {
	appsJSON, err := json.Marshal(apps)
	if err != nil {
		return err
	}

	_, err = s.db.Exec(`
		INSERT INTO device_app_snapshots (address, occurred_at, apps)
		VALUES (?, ?, ?)
	`, address, time.Now().Format(time.RFC3339), string(appsJSON))
	return err
}

// replaceCPECVECache swaps a product's cached CVEs in one transaction
// instead of one auto-committing statement per row - products with thousands
// of matches (e.g. Adobe Acrobat Reader) made the old row-at-a-time version
// take minutes.
func (s *Server) replaceCPECVECache(vendor, product string, matches []cveMatch) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM cpe_cve_cache WHERE vendor = ? AND product = ?`, vendor, product); err != nil {
		return err
	}

	now := time.Now().Format(time.RFC3339)
	for _, m := range matches {
		if _, err := tx.Exec(`
			INSERT INTO cpe_cve_cache (
				cve_id, vendor, product, description, cvss_score, epss_score, kev,
				exact_version, version_start_including, version_start_excluding,
				version_end_including, version_end_excluding, synced_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, m.cveID, m.vendor, m.product, m.description, m.cvssScore, 0, false,
			m.exactVersion, m.versionStartIncluding, m.versionStartExcluding,
			m.versionEndIncluding, m.versionEndExcluding, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const cveCacheBatchSize = 5000

func (s *Server) replacePackageCVECache(distro, release string, matches []linuxCVEMatch) error {
	if _, err := s.db.Exec(`DELETE FROM package_cve_cache WHERE distro = ? AND release = ?`, distro, release); err != nil {
		return err
	}

	now := time.Now().Format(time.RFC3339)
	for i := 0; i < len(matches); i += cveCacheBatchSize {
		end := min(i+cveCacheBatchSize, len(matches))
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		for _, m := range matches[i:end] {
			if _, err := tx.Exec(`
				INSERT INTO package_cve_cache (cve_id, distro, release, package_name, fixed_version, description, cvss_score, kev, synced_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, m.cveID, m.distro, m.release, m.packageName, m.fixedVersion, m.description, m.cvssScore, m.kev, now); err != nil {
				tx.Rollback()
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) replaceWindowsBuildCVECache(matches []windowsBuildCVEMatch) error {
	if _, err := s.db.Exec(`DELETE FROM windows_build_cve_cache`); err != nil {
		return err
	}

	now := time.Now().Format(time.RFC3339)
	for i := 0; i < len(matches); i += cveCacheBatchSize {
		end := min(i+cveCacheBatchSize, len(matches))
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		for _, m := range matches[i:end] {
			if _, err := tx.Exec(`
				INSERT INTO windows_build_cve_cache (cve_id, build_number, fixed_ubr, title, cvss_score, kb_number, kb_url, synced_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			`, m.cveID, m.buildNumber, m.fixedUBR, m.title, m.cvssScore, m.kbNumber, m.kbURL, now); err != nil {
				tx.Rollback()
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) updatePackageCVEEPSSBatch(scores map[string]float64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for cveID, score := range scores {
		if _, err := tx.Exec(`UPDATE package_cve_cache SET epss_score = ? WHERE cve_id = ?`, score, cveID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Server) updateCPECVEEPSSBatch(scores map[string]float64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for cveID, score := range scores {
		if _, err := tx.Exec(`UPDATE cpe_cve_cache SET epss_score = ? WHERE cve_id = ?`, score, cveID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Server) updateCPECVEKEVBatch(kevSet map[string]bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for cveID := range kevSet {
		if _, err := tx.Exec(`UPDATE cpe_cve_cache SET kev = 1 WHERE cve_id = ?`, cveID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
