package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

const epssBaseURL = "https://api.first.org/data/v1/epss"
const epssBatchSize = 100

type epssResponse struct {
	Data []struct {
		CVE  string `json:"cve"`
		EPSS string `json:"epss"`
	} `json:"data"`
}

func fetchEPSSScores(cveIDs []string) (map[string]float64, error) {
	scores := make(map[string]float64)

	for i := 0; i < len(cveIDs); i += epssBatchSize {
		end := min(i+epssBatchSize, len(cveIDs))
		batch, err := fetchEPSSBatch(cveIDs[i:end])
		if err != nil {
			return nil, err
		}
		for cve, score := range batch {
			scores[cve] = score
		}
	}
	return scores, nil
}

func fetchEPSSBatch(cveIDs []string) (map[string]float64, error) {
	scores := make(map[string]float64)
	if len(cveIDs) == 0 {
		return scores, nil
	}

	reqURL := epssBaseURL + "?cve=" + strings.Join(cveIDs, ",")
	resp, err := http.Get(reqURL)
	if err != nil {
		return nil, fmt.Errorf("epss request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("epss request: status %d", resp.StatusCode)
	}

	var data epssResponse
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, fmt.Errorf("epss decode: %w", err)
	}

	for _, d := range data.Data {
		score, err := strconv.ParseFloat(d.EPSS, 64)
		if err != nil {
			continue
		}
		scores[d.CVE] = score
	}
	return scores, nil
}
