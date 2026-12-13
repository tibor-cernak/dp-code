package server

import (
	"encoding/json"
	"fmt"
	"net/http"
)

const kevURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

type kevFeed struct {
	Vulnerabilities []struct {
		CveID string `json:"cveID"`
	} `json:"vulnerabilities"`
}

func fetchKEVSet() (map[string]bool, error) {
	resp, err := http.Get(kevURL)
	if err != nil {
		return nil, fmt.Errorf("kev request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("kev request: status %d", resp.StatusCode)
	}

	var feed kevFeed
	if err := json.NewDecoder(resp.Body).Decode(&feed); err != nil {
		return nil, fmt.Errorf("kev decode: %w", err)
	}

	kev := make(map[string]bool, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		kev[v.CveID] = true
	}
	return kev, nil
}
