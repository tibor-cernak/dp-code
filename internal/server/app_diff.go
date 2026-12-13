package server

import (
	"encoding/json"
	"slices"
	"time"

	"dp/internal/protocol"
)

type appSnapshot struct {
	OccurredAt time.Time
	Apps       []protocol.App
}

type appVersionChange struct {
	Name       string
	OldVersion string
	NewVersion string
}

type appDiff struct {
	OccurredAt time.Time
	Added      []protocol.App
	Removed    []protocol.App
	Changed    []appVersionChange
}

func (s *Server) listAppSnapshots(address string) ([]appSnapshot, error) {
	rows, err := s.db.Query(`
		SELECT occurred_at, apps FROM device_app_snapshots
		WHERE address = ? ORDER BY occurred_at ASC
	`, address)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var snapshots []appSnapshot
	for rows.Next() {
		var occurredAtStr, appsJSON string
		if err := rows.Scan(&occurredAtStr, &appsJSON); err != nil {
			return nil, err
		}
		occurredAt, err := time.Parse(time.RFC3339, occurredAtStr)
		if err != nil {
			return nil, err
		}
		var apps []protocol.App
		if err := json.Unmarshal([]byte(appsJSON), &apps); err != nil {
			return nil, err
		}
		snapshots = append(snapshots, appSnapshot{OccurredAt: occurredAt, Apps: apps})
	}
	return snapshots, rows.Err()
}

func diffApps(prev, curr []protocol.App) (added, removed []protocol.App, changed []appVersionChange) {
	prevVersions := make(map[string][]string, len(prev))
	for _, a := range prev {
		prevVersions[a.Name] = append(prevVersions[a.Name], a.Version)
	}
	currVersions := make(map[string][]string, len(curr))
	for _, a := range curr {
		currVersions[a.Name] = append(currVersions[a.Name], a.Version)
	}

	names := make(map[string]bool, len(prevVersions)+len(currVersions))
	for name := range prevVersions {
		names[name] = true
	}
	for name := range currVersions {
		names[name] = true
	}

	for name := range names {
		pv, cv := prevVersions[name], currVersions[name]
		if len(pv) == 1 && len(cv) == 1 {
			if pv[0] != cv[0] {
				changed = append(changed, appVersionChange{Name: name, OldVersion: pv[0], NewVersion: cv[0]})
			}
			continue
		}
		for _, v := range cv {
			if !slices.Contains(pv, v) {
				added = append(added, protocol.App{Name: name, Version: v})
			}
		}
		for _, v := range pv {
			if !slices.Contains(cv, v) {
				removed = append(removed, protocol.App{Name: name, Version: v})
			}
		}
	}
	return added, removed, changed
}

// AppDiffs returns one diff per snapshot transition, most recent first.
func (s *Server) AppDiffs(address string) ([]appDiff, error) {
	snapshots, err := s.listAppSnapshots(address)
	if err != nil {
		return nil, err
	}

	var diffs []appDiff
	for i := 1; i < len(snapshots); i++ {
		added, removed, changed := diffApps(snapshots[i-1].Apps, snapshots[i].Apps)
		diffs = append(diffs, appDiff{
			OccurredAt: snapshots[i].OccurredAt,
			Added:      added,
			Removed:    removed,
			Changed:    changed,
		})
	}

	for i, j := 0, len(diffs)-1; i < j; i, j = i+1, j-1 {
		diffs[i], diffs[j] = diffs[j], diffs[i]
	}
	return diffs, nil
}
