package server

import (
	"database/sql"
	"embed"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
)

//go:embed cpe_data.json
var cpeDataFS embed.FS

type cpeRule struct {
	namePattern *regexp.Regexp
	vendor      string
	product     string
}

type cpeEntry struct {
	Pattern string `json:"pattern"`
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

// seedCuratedCPEs populates curated_cpe from the embedded defaults on first
// run only - once the table has any rows, the DB is the source of truth and
// this is a no-op.
func seedCuratedCPEs(db *sql.DB) error {
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM curated_cpe`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	data, err := cpeDataFS.ReadFile("cpe_data.json")
	if err != nil {
		return err
	}
	var entries []cpeEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return err
	}
	for _, e := range entries {
		if _, err := db.Exec(`INSERT INTO curated_cpe (pattern, vendor, product) VALUES (?, ?, ?)`, e.Pattern, e.Vendor, e.Product); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) reloadCuratedCPEs() error {
	rows, err := s.db.Query(`SELECT id, pattern, vendor, product FROM curated_cpe`)
	if err != nil {
		return err
	}
	defer rows.Close()

	var rules []cpeRule
	for rows.Next() {
		var id int64
		var pattern, vendor, product string
		if err := rows.Scan(&id, &pattern, &vendor, &product); err != nil {
			return err
		}
		re, err := regexp.Compile("(?i)" + pattern)
		if err != nil {
			slog.Warn("curated cpe: invalid pattern, skipping", "id", id, "pattern", pattern, "err", err)
			continue
		}
		rules = append(rules, cpeRule{re, vendor, product})
	}
	if err := rows.Err(); err != nil {
		return err
	}

	s.curatedCPEsMu.Lock()
	s.curatedCPEs = rules
	s.curatedCPEsMu.Unlock()
	return nil
}

type curatedCPERow struct {
	ID      int64
	Pattern string
	Vendor  string
	Product string
}

func (s *Server) ListCuratedCPEs() ([]curatedCPERow, error) {
	rows, err := s.db.Query(`SELECT id, pattern, vendor, product FROM curated_cpe ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []curatedCPERow
	for rows.Next() {
		var r curatedCPERow
		if err := rows.Scan(&r.ID, &r.Pattern, &r.Vendor, &r.Product); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Server) AddCuratedCPE(pattern, vendor, product string) error {
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("invalid pattern: %w", err)
	}
	if _, err := s.db.Exec(`INSERT INTO curated_cpe (pattern, vendor, product) VALUES (?, ?, ?)`, pattern, vendor, product); err != nil {
		return err
	}
	return s.reloadCuratedCPEs()
}

func (s *Server) DeleteCuratedCPE(id int64) error {
	if _, err := s.db.Exec(`DELETE FROM curated_cpe WHERE id = ?`, id); err != nil {
		return err
	}
	return s.reloadCuratedCPEs()
}

func (s *Server) matchCPE(appName string) (vendor, product string, ok bool) {
	s.curatedCPEsMu.RLock()
	defer s.curatedCPEsMu.RUnlock()
	for _, rule := range s.curatedCPEs {
		if rule.namePattern.MatchString(appName) {
			return rule.vendor, rule.product, true
		}
	}
	return "", "", false
}

type deviceVulnerability struct {
	AppName     string
	AppVersion  string
	CVEID       string
	Description string
	CVSSScore   float64
	EPSSScore   float64
	KEV         bool
	FixLabel    string
	FixURL      string
}

func (v deviceVulnerability) EPSSPercent() string {
	return strconv.FormatFloat(v.EPSSScore*100, 'f', 2, 64) + "%"
}

func (s *Server) DeviceVulnerabilities(address string) ([]deviceVulnerability, error) {
	device, err := s.GetDevice(address)
	if err != nil {
		return nil, err
	}

	if device.DistroID != "" {
		return s.linuxDeviceVulnerabilities(device)
	}
	return s.windowsDeviceVulnerabilities(device)
}

// UnmatchedWindowsApps returns installed apps with no entry in the curated
// CPE table (cpe_data.json), so no CVE lookup was even attempted for them.
// Empty (not nil) for Linux devices.
func (s *Server) UnmatchedWindowsApps(device Device) []string {
	if device.DistroID != "" {
		return nil
	}
	var unmatched []string
	for _, app := range device.Apps {
		if _, _, ok := s.matchCPE(app.Name); !ok {
			unmatched = append(unmatched, app.Name)
		}
	}
	return unmatched
}

// windowsFixLabel only returns a label when versionEndExcluding is set -
// that's the one NVD range field that names an actual safe version. Without
// it (versionEndIncluding or exactVersion only), NVD doesn't tell us what
// version actually fixes the CVE, so we say nothing rather than guess.
func windowsFixLabel(endExcl string) string {
	if endExcl == "" {
		return ""
	}
	return "Update to " + endExcl + " or newer"
}

func (s *Server) windowsDeviceVulnerabilities(device Device) ([]deviceVulnerability, error) {
	var vulns []deviceVulnerability
	for _, app := range device.Apps {
		vendor, product, ok := s.matchCPE(app.Name)
		if !ok {
			continue
		}

		rows, err := s.db.Query(`
			SELECT cve_id, description, cvss_score, epss_score, kev,
			       exact_version, version_start_including, version_start_excluding,
			       version_end_including, version_end_excluding
			FROM cpe_cve_cache WHERE vendor = ? AND product = ?
		`, vendor, product)
		if err != nil {
			return nil, err
		}

		seenCVE := make(map[string]bool)
		for rows.Next() {
			var cveID, description, exactVersion, startIncl, startExcl, endIncl, endExcl string
			var cvss, epss float64
			var kev bool
			if err := rows.Scan(&cveID, &description, &cvss, &epss, &kev, &exactVersion, &startIncl, &startExcl, &endIncl, &endExcl); err != nil {
				rows.Close()
				return nil, err
			}
			if !isVersionAffected(app.Version, exactVersion, startIncl, startExcl, endIncl, endExcl) {
				continue
			}
			// NVD sometimes carries multiple cpeMatch entries for the same
			// CVE with the same effective version range - only show it once.
			if seenCVE[cveID] {
				continue
			}
			seenCVE[cveID] = true
			vulns = append(vulns, deviceVulnerability{
				AppName:     app.Name,
				AppVersion:  app.Version,
				CVEID:       cveID,
				Description: description,
				CVSSScore:   cvss,
				EPSSScore:   epss,
				KEV:         kev,
				FixLabel:    windowsFixLabel(endExcl),
			})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	osVulns, err := s.windowsBuildVulnerabilities(device)
	if err != nil {
		return nil, err
	}
	vulns = append(vulns, osVulns...)

	return vulns, nil
}

func (s *Server) windowsBuildVulnerabilities(device Device) ([]deviceVulnerability, error) {
	if device.BuildNumber == "" || device.UBR == "" {
		return nil, nil
	}
	installedUBR, err := strconv.Atoi(device.UBR)
	if err != nil {
		return nil, nil
	}

	rows, err := s.db.Query(`
		SELECT cve_id, title, cvss_score, fixed_ubr, kb_number, kb_url
		FROM windows_build_cve_cache WHERE build_number = ?
	`, device.BuildNumber)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var vulns []deviceVulnerability
	seenCVE := make(map[string]bool)
	for rows.Next() {
		var cveID, title, kbNumber, kbURL string
		var cvss float64
		var fixedUBR int
		if err := rows.Scan(&cveID, &title, &cvss, &fixedUBR, &kbNumber, &kbURL); err != nil {
			return nil, err
		}
		if installedUBR >= fixedUBR || seenCVE[cveID] {
			continue
		}
		seenCVE[cveID] = true
		vulns = append(vulns, deviceVulnerability{
			AppName:     "Windows OS",
			AppVersion:  device.BuildNumber + "." + device.UBR,
			CVEID:       cveID,
			Description: title,
			CVSSScore:   cvss,
			FixLabel:    "KB" + kbNumber,
			FixURL:      kbURL,
		})
	}
	return vulns, rows.Err()
}

func (s *Server) linuxDeviceVulnerabilities(device Device) ([]deviceVulnerability, error) {
	var vulns []deviceVulnerability
	for _, app := range device.Apps {
		rows, err := s.db.Query(`
			SELECT cve_id, fixed_version, description, cvss_score, epss_score, kev
			FROM package_cve_cache WHERE distro = ? AND release = ? AND package_name = ?
		`, device.DistroID, device.VersionID, app.Name)
		if err != nil {
			return nil, err
		}

		seenCVE := make(map[string]bool)
		for rows.Next() {
			var cveID, fixedVersion, description string
			var cvss, epss float64
			var kev bool
			if err := rows.Scan(&cveID, &fixedVersion, &description, &cvss, &epss, &kev); err != nil {
				rows.Close()
				return nil, err
			}
			affected, err := isLinuxVersionAffected(device.DistroID, app.Version, fixedVersion)
			if err != nil {
				slog.Warn("compare linux version", "app", app.Name, "err", err)
				continue
			}
			if !affected {
				continue
			}
			if seenCVE[cveID] {
				continue
			}
			seenCVE[cveID] = true
			vulns = append(vulns, deviceVulnerability{
				AppName:     app.Name,
				AppVersion:  app.Version,
				CVEID:       cveID,
				Description: description,
				CVSSScore:   cvss,
				EPSSScore:   epss,
				KEV:         kev,
				FixLabel:    "Update to " + fixedVersion,
			})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return vulns, nil
}
