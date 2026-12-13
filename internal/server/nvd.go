package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const nvdBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

type nvdCVSSData struct {
	BaseScore float64 `json:"baseScore"`
}

type nvdCVSSMetric struct {
	CVSSData nvdCVSSData `json:"cvssData"`
}

type nvdMetrics struct {
	CVSSMetricV40 []nvdCVSSMetric `json:"cvssMetricV40"`
	CVSSMetricV31 []nvdCVSSMetric `json:"cvssMetricV31"`
	CVSSMetricV30 []nvdCVSSMetric `json:"cvssMetricV30"`
	CVSSMetricV2  []nvdCVSSMetric `json:"cvssMetricV2"`
}

type nvdCPEMatch struct {
	Criteria              string `json:"criteria"`
	Vulnerable            bool   `json:"vulnerable"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

func cpeCriteriaVendorProduct(criteria string) (vendor, product string) {
	fields := strings.Split(criteria, ":")
	if len(fields) < 5 {
		return "", ""
	}
	return fields[3], fields[4]
}

func cpeCriteriaVersion(criteria string) string {
	fields := strings.Split(criteria, ":")
	if len(fields) < 6 {
		return ""
	}
	version := fields[5]
	if version == "*" || version == "-" {
		return ""
	}
	return version
}

type nvdNode struct {
	CPEMatch []nvdCPEMatch `json:"cpeMatch"`
}

type nvdConfiguration struct {
	Nodes []nvdNode `json:"nodes"`
}

type nvdDescription struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdCVE struct {
	ID             string             `json:"id"`
	Descriptions   []nvdDescription   `json:"descriptions"`
	Metrics        nvdMetrics         `json:"metrics"`
	Configurations []nvdConfiguration `json:"configurations"`
}

type nvdResponse struct {
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type cveMatch struct {
	cveID                 string
	vendor                string
	product               string
	description           string
	cvssScore             float64
	exactVersion          string
	versionStartIncluding string
	versionStartExcluding string
	versionEndIncluding   string
	versionEndExcluding   string
}

func cvssScore(m nvdMetrics) float64 {
	if len(m.CVSSMetricV40) > 0 {
		return m.CVSSMetricV40[0].CVSSData.BaseScore
	}
	if len(m.CVSSMetricV31) > 0 {
		return m.CVSSMetricV31[0].CVSSData.BaseScore
	}
	if len(m.CVSSMetricV30) > 0 {
		return m.CVSSMetricV30[0].CVSSData.BaseScore
	}
	if len(m.CVSSMetricV2) > 0 {
		return m.CVSSMetricV2[0].CVSSData.BaseScore
	}
	return 0
}

func fetchCVEsForCPE(vendor, product string) ([]cveMatch, error) {
	virtualMatchString := fmt.Sprintf("cpe:2.3:a:%s:%s:*:*:*:*:*:*:*:*", vendor, product)
	reqURL := nvdBaseURL + "?virtualMatchString=" + url.QueryEscape(virtualMatchString)

	resp, err := http.Get(reqURL)
	if err != nil {
		return nil, fmt.Errorf("nvd request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nvd request: status %d", resp.StatusCode)
	}

	var data nvdResponse
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, fmt.Errorf("nvd decode: %w", err)
	}

	var matches []cveMatch
	for _, v := range data.Vulnerabilities {
		cve := v.CVE
		score := cvssScore(cve.Metrics)

		var desc string
		for _, d := range cve.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}

		for _, config := range cve.Configurations {
			for _, node := range config.Nodes {
				for _, m := range node.CPEMatch {
					if !m.Vulnerable {
						continue
					}
					matches = append(matches, cveMatch{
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
	return matches, nil
}
