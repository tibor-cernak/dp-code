package server

import (
	"fmt"
	"log/slog"
	"time"
)

const cveSyncInterval = 24 * time.Hour

func (s *Server) StartCVESyncLoop() {
	ticker := time.NewTicker(cveSyncInterval)
	defer ticker.Stop()

	for {
		if err := s.syncCVEs(); err != nil {
			slog.Error("sync cves", "err", err)
		}
		if err := s.syncLinuxCVEs(); err != nil {
			slog.Error("sync linux cves", "err", err)
		}
		if err := s.syncWindowsBuildCVEs(); err != nil {
			slog.Error("sync windows build cves", "err", err)
		}
		<-ticker.C
	}
}

func (s *Server) distinctCuratedProducts() []struct{ vendor, product string } {
	s.curatedCPEsMu.RLock()
	defer s.curatedCPEsMu.RUnlock()

	seen := make(map[string]bool)
	var products []struct{ vendor, product string }
	for _, rule := range s.curatedCPEs {
		key := rule.vendor + ":" + rule.product
		if seen[key] {
			continue
		}
		seen[key] = true
		products = append(products, struct{ vendor, product string }{rule.vendor, rule.product})
	}
	return products
}

func (s *Server) anyWindowsDevices() (bool, error) {
	var count int
	err := s.db.QueryRow(`
		SELECT COUNT(*) FROM devices
		WHERE (distro_id = '' OR distro_id IS NULL) AND deleted_at IS NULL
	`).Scan(&count)
	return count > 0, err
}

func (s *Server) syncCVEs() error {
	hasWindows, err := s.anyWindowsDevices()
	if err != nil {
		return err
	}
	if !hasWindows {
		slog.Info("cve sync skipped: no windows devices")
		return nil
	}

	products := s.distinctCuratedProducts()
	wanted := make(map[string]bool, len(products))
	for _, p := range products {
		wanted[p.vendor+":"+p.product] = true
	}

	slog.Info("cve sync starting", "products", len(products))

	grouped, err := fetchBulkCVEMatches(wanted)
	if err != nil {
		return fmt.Errorf("fetch bulk cve feed: %w", err)
	}

	var allMatches []cveMatch
	for i, p := range products {
		matches := grouped[p.vendor+":"+p.product]
		if err := s.replaceCPECVECache(p.vendor, p.product, matches); err != nil {
			return err
		}
		allMatches = append(allMatches, matches...)

		slog.Info("cve sync progress",
			"done", i+1, "total", len(products),
			"vendor", p.vendor, "product", p.product, "cves", len(matches))
	}

	cveIDs := make([]string, 0, len(allMatches))
	seenIDs := make(map[string]bool)
	for _, m := range allMatches {
		if !seenIDs[m.cveID] {
			seenIDs[m.cveID] = true
			cveIDs = append(cveIDs, m.cveID)
		}
	}

	epssScores, err := fetchEPSSScores(cveIDs)
	if err != nil {
		slog.Error("fetch epss", "err", err)
		epssScores = map[string]float64{}
	}
	if err := s.updateCPECVEEPSSBatch(epssScores); err != nil {
		return err
	}

	kevSet, err := fetchKEVSet()
	if err != nil {
		slog.Error("fetch kev", "err", err)
		kevSet = map[string]bool{}
	}
	if err := s.updateCPECVEKEVBatch(kevSet); err != nil {
		return err
	}

	slog.Info("cve sync complete", "products", len(products), "cves", len(cveIDs))
	return nil
}

// distinctLinuxDistros returns the (distro_id, version_id) pairs actually
// present among known devices - unlike Windows' static curated table, this
// is dynamic: we only ever fetch a distro+release feed if some device
// actually needs it.
func (s *Server) distinctLinuxDistros() ([]struct{ distro, release string }, error) {
	rows, err := s.db.Query(`
		SELECT DISTINCT distro_id, version_id FROM devices
		WHERE distro_id != '' AND version_id != '' AND deleted_at IS NULL
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var distros []struct{ distro, release string }
	for rows.Next() {
		var distro, release string
		if err := rows.Scan(&distro, &release); err != nil {
			return nil, err
		}
		distros = append(distros, struct{ distro, release string }{distro, release})
	}
	return distros, rows.Err()
}

func dedupeLinuxCVEMatches(matches []linuxCVEMatch) []linuxCVEMatch {
	seen := make(map[string]bool, len(matches))
	out := make([]linuxCVEMatch, 0, len(matches))
	for _, m := range matches {
		key := m.cveID + "|" + m.packageName + "|" + m.fixedVersion
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, m)
	}
	return out
}

func (s *Server) syncLinuxCVEs() error {
	targets, err := s.distinctLinuxDistros()
	if err != nil {
		return err
	}

	slog.Info("linux cve sync starting", "targets", len(targets))

	seenIDs := make(map[string]bool)
	var allCVEIDs []string
	for i, t := range targets {
		if _, ok := linuxPackageTypes[t.distro]; !ok {
			slog.Warn("linux cve sync: unsupported distro, skipping", "distro", t.distro)
			continue
		}

		matches, err := fetchNotusMatches(t.distro, t.release)
		if err != nil {
			slog.Error("fetch notus matches", "distro", t.distro, "release", t.release, "err", err)
			continue
		}
		matches = dedupeLinuxCVEMatches(matches)

		if err := s.replacePackageCVECache(t.distro, t.release, matches); err != nil {
			return err
		}

		for _, m := range matches {
			if !seenIDs[m.cveID] {
				seenIDs[m.cveID] = true
				allCVEIDs = append(allCVEIDs, m.cveID)
			}
		}

		slog.Info("linux cve sync progress",
			"done", i+1, "total", len(targets),
			"distro", t.distro, "release", t.release, "cves", len(matches))
	}

	epssScores, err := fetchEPSSScores(allCVEIDs)
	if err != nil {
		slog.Error("fetch epss for linux cves", "err", err)
		epssScores = map[string]float64{}
	}
	if err := s.updatePackageCVEEPSSBatch(epssScores); err != nil {
		return err
	}

	slog.Info("linux cve sync complete", "targets", len(targets), "cves", len(allCVEIDs))
	return nil
}

func dedupeWindowsBuildCVEMatches(matches []windowsBuildCVEMatch) []windowsBuildCVEMatch {
	best := make(map[string]windowsBuildCVEMatch, len(matches))
	for _, m := range matches {
		key := m.cveID + "|" + m.buildNumber
		if existing, ok := best[key]; !ok || m.fixedUBR > existing.fixedUBR {
			best[key] = m
		}
	}
	out := make([]windowsBuildCVEMatch, 0, len(best))
	for _, m := range best {
		out = append(out, m)
	}
	return out
}

func (s *Server) syncWindowsBuildCVEs() error {
	slog.Info("windows build cve sync starting")

	matches, err := fetchMSRCMatches()
	if err != nil {
		return fmt.Errorf("fetch msrc matches: %w", err)
	}
	matches = dedupeWindowsBuildCVEMatches(matches)

	if err := s.replaceWindowsBuildCVECache(matches); err != nil {
		return err
	}

	slog.Info("windows build cve sync complete", "cves", len(matches))
	return nil
}
