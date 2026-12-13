package server

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/ulikunitz/xz"
)

// nvdFeedURL is a community-maintained, daily-rebuilt mirror of NVD's
// retired bulk JSON feeds (https://github.com/fkie-cad/nvd-json-data-feeds).
// Downloading this once covers every curated product in a single request,
// instead of one rate-limited NVD REST call per product.
const nvdFeedURL = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-all.json.xz"

// fetchBulkCVEMatches streams the feed - it's multiple GB decompressed - and
// keeps only CVEs whose CPE criteria match a vendor:product in wanted,
// grouped by that same "vendor:product" key.
func fetchBulkCVEMatches(wanted map[string]bool) (map[string][]cveMatch, error) {
	resp, err := http.Get(nvdFeedURL)
	if err != nil {
		return nil, fmt.Errorf("nvd feed request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nvd feed request: status %d", resp.StatusCode)
	}

	xr, err := xz.NewReader(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("nvd feed decompress: %w", err)
	}

	dec := json.NewDecoder(xr)
	if err := seekToArray(dec, "cve_items"); err != nil {
		return nil, fmt.Errorf("nvd feed seek: %w", err)
	}

	matches := make(map[string][]cveMatch)
	for dec.More() {
		var cve nvdCVE
		if err := dec.Decode(&cve); err != nil {
			return nil, fmt.Errorf("nvd feed decode item: %w", err)
		}
		collectCuratedMatches(cve, wanted, matches)
	}
	return matches, nil
}

// seekToArray advances dec past a top-level object's keys until it has
// consumed the '[' that opens the named field's array, so the caller can
// then decode that array's elements one at a time without buffering the
// whole document.
func seekToArray(dec *json.Decoder, fieldName string) error {
	if _, err := dec.Token(); err != nil { // opening '{'
		return err
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			continue
		}
		if key == fieldName {
			_, err := dec.Token() // opening '['
			return err
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return err
		}
	}
	return fmt.Errorf("field %q not found", fieldName)
}

func collectCuratedMatches(cve nvdCVE, wanted map[string]bool, out map[string][]cveMatch) {
	var desc string
	for _, d := range cve.Descriptions {
		if d.Lang == "en" {
			desc = d.Value
			break
		}
	}
	score := cvssScore(cve.Metrics)

	for _, config := range cve.Configurations {
		for _, node := range config.Nodes {
			for _, m := range node.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				vendor, product := cpeCriteriaVendorProduct(m.Criteria)
				key := vendor + ":" + product
				if !wanted[key] {
					continue
				}
				out[key] = append(out[key], cveMatch{
					cveID:                 cve.ID,
					vendor:                vendor,
					product:               product,
					description:           desc,
					cvssScore:             score,
					exactVersion:          cpeCriteriaVersion(m.Criteria),
					versionStartIncluding: m.VersionStartIncluding,
					versionStartExcluding: m.VersionStartExcluding,
					versionEndIncluding:   m.VersionEndIncluding,
					versionEndExcluding:   m.VersionEndExcluding,
				})
			}
		}
	}
}
