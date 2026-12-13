package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const msrcCVRFBaseURL = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/"
const msrcMonthsBack = 6

type msrcFullProductName struct {
	ProductID string `json:"ProductID"`
	Value     string `json:"Value"`
}

type msrcProductTree struct {
	FullProductName []msrcFullProductName `json:"FullProductName"`
}

type msrcCVSSScoreSet struct {
	BaseScore float64 `json:"BaseScore"`
}

type msrcRemediation struct {
	Description struct {
		Value string `json:"Value"`
	} `json:"Description"`
	URL        string   `json:"URL"`
	ProductID  []string `json:"ProductID"`
	FixedBuild string   `json:"FixedBuild"`
}

type msrcVulnerability struct {
	CVE   string `json:"CVE"`
	Title struct {
		Value string `json:"Value"`
	} `json:"Title"`
	CVSSScoreSets []msrcCVSSScoreSet `json:"CVSSScoreSets"`
	Remediations  []msrcRemediation  `json:"Remediations"`
}

type msrcDocument struct {
	ProductTree   msrcProductTree     `json:"ProductTree"`
	Vulnerability []msrcVulnerability `json:"Vulnerability"`
}

type windowsBuildCVEMatch struct {
	cveID       string
	buildNumber string
	fixedUBR    int
	title       string
	cvssScore   float64
	kbNumber    string
	kbURL       string
}

func lastMSRCMonthIDs(n int) []string {
	ids := make([]string, 0, n)
	now := time.Now()
	for i := range n {
		m := now.AddDate(0, -i, 0)
		ids = append(ids, fmt.Sprintf("%d-%s", m.Year(), m.Month().String()[:3]))
	}
	return ids
}

func windowsOSProductIDs(tree msrcProductTree) map[string]bool {
	ids := make(map[string]bool)
	for _, p := range tree.FullProductName {
		if strings.HasPrefix(p.Value, "Windows 1") || strings.HasPrefix(p.Value, "Windows Server") {
			ids[p.ProductID] = true
		}
	}
	return ids
}

// parseFixedBuild splits "10.0.<build>.<ubr>" into its build and UBR parts.
func parseFixedBuild(fixedBuild string) (buildNumber string, ubr int, ok bool) {
	parts := strings.Split(fixedBuild, ".")
	if len(parts) != 4 {
		return "", 0, false
	}
	ubr, err := strconv.Atoi(parts[3])
	if err != nil {
		return "", 0, false
	}
	return parts[2], ubr, true
}

func fetchMSRCMatches() ([]windowsBuildCVEMatch, error) {
	var matches []windowsBuildCVEMatch
	for _, monthID := range lastMSRCMonthIDs(msrcMonthsBack) {
		doc, err := fetchMSRCDocument(monthID)
		if err != nil {
			continue
		}

		windowsIDs := windowsOSProductIDs(doc.ProductTree)
		for _, v := range doc.Vulnerability {
			var score float64
			if len(v.CVSSScoreSets) > 0 {
				score = v.CVSSScoreSets[0].BaseScore
			}

			for _, r := range v.Remediations {
				if r.FixedBuild == "" {
					continue
				}
				touchesWindows := false
				for _, pid := range r.ProductID {
					if windowsIDs[pid] {
						touchesWindows = true
						break
					}
				}
				if !touchesWindows {
					continue
				}

				buildNumber, ubr, ok := parseFixedBuild(r.FixedBuild)
				if !ok {
					continue
				}

				matches = append(matches, windowsBuildCVEMatch{
					cveID:       v.CVE,
					buildNumber: buildNumber,
					fixedUBR:    ubr,
					title:       v.Title.Value,
					cvssScore:   score,
					kbNumber:    r.Description.Value,
					kbURL:       r.URL,
				})
			}
		}
	}
	return matches, nil
}

func fetchMSRCDocument(monthID string) (*msrcDocument, error) {
	req, err := http.NewRequest(http.MethodGet, msrcCVRFBaseURL+monthID, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("msrc request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("msrc request: status %d", resp.StatusCode)
	}

	var doc msrcDocument
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("msrc decode: %w", err)
	}
	return &doc, nil
}
