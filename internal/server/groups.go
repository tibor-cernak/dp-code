package server

import (
	"database/sql"
	"net"
	"strconv"
	"strings"
)

type Group struct {
	ID              int64
	Name            string
	Category        string
	RiskCoefficient *int
	Color           string
}

func (g Group) RiskDisplay() string {
	if g.RiskCoefficient == nil {
		return "-"
	}
	return strconv.Itoa(*g.RiskCoefficient)
}

// RiskValue is like RiskDisplay but returns "" instead of "-" for nil,
// so it can be used as a form input's default value.
func (g Group) RiskValue() string {
	if g.RiskCoefficient == nil {
		return ""
	}
	return strconv.Itoa(*g.RiskCoefficient)
}

func (s *Server) ListGroups() ([]Group, error) {
	rows, err := s.db.Query(`SELECT id, name, category, risk_coefficient, color FROM groups ORDER BY category, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var groups []Group
	for rows.Next() {
		var g Group
		var risk sql.NullInt64
		var color sql.NullString
		if err := rows.Scan(&g.ID, &g.Name, &g.Category, &risk, &color); err != nil {
			return nil, err
		}
		if risk.Valid {
			v := int(risk.Int64)
			g.RiskCoefficient = &v
		}
		g.Color = color.String
		groups = append(groups, g)
	}
	return groups, rows.Err()
}

func (s *Server) CreateGroup(g Group) error {
	var risk any
	if g.RiskCoefficient != nil {
		risk = *g.RiskCoefficient
	}
	var color any
	if g.Color != "" {
		color = g.Color
	}
	_, err := s.db.Exec(`
		INSERT INTO groups (name, category, risk_coefficient, color)
		VALUES (?, ?, ?, ?)
	`, g.Name, g.Category, risk, color)
	return err
}

func (s *Server) UpdateGroup(g Group) error {
	var risk any
	if g.RiskCoefficient != nil {
		risk = *g.RiskCoefficient
	}
	var color any
	if g.Color != "" {
		color = g.Color
	}
	_, err := s.db.Exec(`
		UPDATE groups SET name = ?, risk_coefficient = ?, color = ?
		WHERE id = ?
	`, g.Name, risk, color, g.ID)
	return err
}

func (s *Server) DeleteGroup(id int64) error {
	if _, err := s.db.Exec(`DELETE FROM device_groups WHERE group_id = ?`, id); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM group_subnets WHERE group_id = ?`, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM groups WHERE id = ?`, id)
	return err
}

// AssignDeviceToGroup adds a device to a group. Used both for manual
// add/remove and by autoAssignLocationGroup.
func (s *Server) AssignDeviceToGroup(address string, groupID int64) error {
	_, err := s.db.Exec(`
		INSERT OR IGNORE INTO device_groups (address, group_id)
		VALUES (?, ?)
	`, address, groupID)
	return err
}

func (s *Server) RemoveDeviceFromGroup(address string, groupID int64) error {
	_, err := s.db.Exec(`DELETE FROM device_groups WHERE address = ? AND group_id = ?`, address, groupID)
	return err
}

func (s *Server) ListDeviceGroups(address string) ([]Group, error) {
	rows, err := s.db.Query(`
		SELECT groups.id, groups.name, groups.category, groups.risk_coefficient, groups.color
		FROM groups
		JOIN device_groups ON device_groups.group_id = groups.id
		WHERE device_groups.address = ?
		ORDER BY groups.category, groups.name
	`, address)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var groups []Group
	for rows.Next() {
		var g Group
		var risk sql.NullInt64
		var color sql.NullString
		if err := rows.Scan(&g.ID, &g.Name, &g.Category, &risk, &color); err != nil {
			return nil, err
		}
		if risk.Valid {
			v := int(risk.Int64)
			g.RiskCoefficient = &v
		}
		g.Color = color.String
		groups = append(groups, g)
	}
	return groups, rows.Err()
}

// ListGroupsForAddresses returns every group each address belongs to, keyed
// by address - a single query instead of one ListDeviceGroups call per
// device, to avoid N+1 queries when listing many devices at once.
func (s *Server) ListGroupsForAddresses(addresses []string) (map[string][]Group, error) {
	groups := make(map[string][]Group, len(addresses))
	if len(addresses) == 0 {
		return groups, nil
	}

	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(addresses)), ",")
	args := make([]any, len(addresses))
	for i, addr := range addresses {
		args[i] = addr
	}

	rows, err := s.db.Query(`
		SELECT device_groups.address, groups.id, groups.name, groups.category, groups.risk_coefficient, groups.color
		FROM groups
		JOIN device_groups ON device_groups.group_id = groups.id
		WHERE device_groups.address IN (`+placeholders+`)
		ORDER BY device_groups.address, groups.category, groups.name
	`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var address string
		var g Group
		var risk sql.NullInt64
		var color sql.NullString
		if err := rows.Scan(&address, &g.ID, &g.Name, &g.Category, &risk, &color); err != nil {
			return nil, err
		}
		if risk.Valid {
			v := int(risk.Int64)
			g.RiskCoefficient = &v
		}
		g.Color = color.String
		groups[address] = append(groups[address], g)
	}
	return groups, rows.Err()
}

// when a device is first created, it checks the device's address
// against every location group's configured subnets and assigns it to
// the most specific match
// (longest prefix wins on overlapping ranges)
func (s *Server) autoAssignLocationGroup(address string) error {
	ip := net.ParseIP(address)
	if ip == nil {
		return nil
	}

	rows, err := s.db.Query(`
		SELECT group_subnets.group_id, group_subnets.cidr
		FROM group_subnets
		JOIN groups ON groups.id = group_subnets.group_id
		WHERE groups.category = 'location'
	`)
	if err != nil {
		return err
	}
	defer rows.Close()

	var bestGroupID int64
	bestPrefixLen := -1
	for rows.Next() {
		var groupID int64
		var cidr string
		if err := rows.Scan(&groupID, &cidr); err != nil {
			return err
		}
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if !ipnet.Contains(ip) {
			continue
		}
		prefixLen, _ := ipnet.Mask.Size()
		if prefixLen > bestPrefixLen {
			bestPrefixLen = prefixLen
			bestGroupID = groupID
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}

	if bestPrefixLen == -1 {
		return nil
	}
	return s.AssignDeviceToGroup(address, bestGroupID)
}
