package server

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	gocvss20 "github.com/pandatix/go-cvss/20"
	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
)

// Greenbone's free Community Feed - verified live (rsync, no auth, daily
// updates) to carry one consistent JSON schema across several distros,
// including Debian and Fedora. No HTTP mirror exists, only rsync.
const notusFeedURL = "rsync://feed.community.greenbone.net/community"
const notusFeedRelease = "25.0"

type notusSeverity struct {
	CVSSv3 string `json:"cvss_v3"`
	CVSSv2 string `json:"cvss_v2"`
}

type notusAdvisory struct {
	OID      string        `json:"oid"`
	CVEs     []string      `json:"cves"`
	Summary  string        `json:"summary"`
	Severity notusSeverity `json:"severity"`
	CISAKEV  bool          `json:"cisa_kev"`
}

// baseScore parses the Notus feed's CVSS vector string (not a numeric
// score) into a base score, v3.1/v3.0 first, falling back to v2 (which has
// no "CVSS:x.x/" prefix in NVD-style data). Returns 0 if both are empty or
// unparseable.
func (sev notusSeverity) baseScore() float64 {
	switch {
	case strings.HasPrefix(sev.CVSSv3, "CVSS:3.1"):
		if c, err := gocvss31.ParseVector(sev.CVSSv3); err == nil {
			return c.BaseScore()
		}
	case strings.HasPrefix(sev.CVSSv3, "CVSS:3.0"):
		if c, err := gocvss30.ParseVector(sev.CVSSv3); err == nil {
			return c.BaseScore()
		}
	}
	if sev.CVSSv2 != "" {
		if c, err := gocvss20.ParseVector(sev.CVSSv2); err == nil {
			return c.BaseScore()
		}
	}
	return 0
}

type notusAdvisoryFeed struct {
	Advisories []notusAdvisory `json:"advisories"`
}

// notusFixedPackage covers both shapes seen in the feed: deb products carry
// Name/FullVersion directly, rpm products only carry the combined NVRA in
// FullName.
type notusFixedPackage struct {
	Name        string `json:"name"`
	FullVersion string `json:"full_version"`
	FullName    string `json:"full_name"`
	Specifier   string `json:"specifier"`
}

func (fp notusFixedPackage) resolve() (name, version string) {
	if fp.Name != "" {
		return fp.Name, fp.FullVersion
	}
	return splitRPMNVRA(fp.FullName)
}

// splitRPMNVRA splits "name-version-release.arch" into (name, "version-release").
// RPM forbids '-' inside Version/Release, so splitting from the right on the
// last two hyphens is unambiguous.
func splitRPMNVRA(nvra string) (name, version string) {
	releaseArch, rest, ok := cutLast(nvra, "-")
	if !ok {
		return "", ""
	}
	ver, name, ok := cutLast(rest, "-")
	if !ok {
		return "", ""
	}
	release := releaseArch
	if dot := strings.LastIndex(releaseArch, "."); dot >= 0 {
		release = releaseArch[:dot]
	}
	return name, ver + "-" + release
}

func cutLast(s, sep string) (after, before string, ok bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return "", "", false
	}
	return s[i+len(sep):], s[:i], true
}

type notusProductAdvisory struct {
	OID           string              `json:"oid"`
	FixedPackages []notusFixedPackage `json:"fixed_packages"`
}

type notusProductFeed struct {
	PackageType string                 `json:"package_type"`
	ProductName string                 `json:"product_name"`
	Advisories  []notusProductAdvisory `json:"advisories"`
}

type linuxCVEMatch struct {
	cveID        string
	distro       string
	release      string
	packageName  string
	fixedVersion string
	description  string
	cvssScore    float64
	kev          bool
}

// fetchNotusMatches downloads and joins Greenbone's advisory + per-release
// product files for one distro, keyed by their shared oid, and returns one
// match per (CVE, affected package).
func fetchNotusMatches(distro, release string) ([]linuxCVEMatch, error) {
	dir, err := os.MkdirTemp("", "notus-"+distro)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	var advFeed notusAdvisoryFeed
	advPath := filepath.Join(dir, distro+".notus")
	advURL := fmt.Sprintf("%s/vulnerability-feed/%s/vt-data/notus/advisories/%s.notus", notusFeedURL, notusFeedRelease, distro)
	if err := rsyncFetch(advURL, advPath); err != nil {
		return nil, fmt.Errorf("fetch notus advisories: %w", err)
	}
	if err := readJSONFile(advPath, &advFeed); err != nil {
		return nil, fmt.Errorf("decode notus advisories: %w", err)
	}

	var prodFeed notusProductFeed
	prodFile := fmt.Sprintf("%s_%s.notus", distro, release)
	prodPath := filepath.Join(dir, prodFile)
	prodURL := fmt.Sprintf("%s/vulnerability-feed/%s/vt-data/notus/products/%s", notusFeedURL, notusFeedRelease, prodFile)
	if err := rsyncFetch(prodURL, prodPath); err != nil {
		return nil, fmt.Errorf("fetch notus products: %w", err)
	}
	if err := readJSONFile(prodPath, &prodFeed); err != nil {
		return nil, fmt.Errorf("decode notus products: %w", err)
	}

	advByOID := make(map[string]notusAdvisory, len(advFeed.Advisories))
	for _, a := range advFeed.Advisories {
		advByOID[a.OID] = a
	}

	var matches []linuxCVEMatch
	for _, p := range prodFeed.Advisories {
		adv, ok := advByOID[p.OID]
		if !ok || len(adv.CVEs) == 0 {
			continue
		}
		score := adv.Severity.baseScore()
		for _, fp := range p.FixedPackages {
			if fp.Specifier != ">=" {
				continue
			}
			name, version := fp.resolve()
			if name == "" || version == "" {
				continue
			}
			for _, cveID := range adv.CVEs {
				matches = append(matches, linuxCVEMatch{
					cveID:        cveID,
					distro:       distro,
					release:      release,
					packageName:  name,
					fixedVersion: version,
					description:  adv.Summary,
					cvssScore:    score,
					kev:          adv.CISAKEV,
				})
			}
		}
	}
	return matches, nil
}

func rsyncFetch(remote, local string) error {
	out, err := exec.Command("rsync", "-a", remote, local).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", remote, err, out)
	}
	return nil
}

func readJSONFile(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return json.NewDecoder(f).Decode(v)
}
