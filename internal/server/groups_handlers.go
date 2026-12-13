package server

import (
	"net/http"
	"strconv"
)

func handleGroupsPage(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderGroups(s, w, "groups-page.html")
	})
}

func renderGroups(s *Server, w http.ResponseWriter, templateName string) {
	groups, err := s.ListGroups()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := tmpl.ExecuteTemplate(w, templateName, groups); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func handleCreateGroup(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		g := Group{
			Name:     r.FormValue("name"),
			Category: r.FormValue("category"),
			Color:    r.FormValue("color"),
		}
		if riskStr := r.FormValue("risk_coefficient"); riskStr != "" {
			risk, err := strconv.Atoi(riskStr)
			if err != nil {
				http.Error(w, "invalid risk_coefficient", http.StatusBadRequest)
				return
			}
			g.RiskCoefficient = &risk
		}

		if err := s.CreateGroup(g); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		renderGroups(s, w, "groups-table")
	})
}

func handleUpdateGroup(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			http.Error(w, "invalid id", http.StatusBadRequest)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		g := Group{
			ID:    id,
			Name:  r.FormValue("name"),
			Color: r.FormValue("color"),
		}
		if riskStr := r.FormValue("risk_coefficient"); riskStr != "" {
			risk, err := strconv.Atoi(riskStr)
			if err != nil {
				http.Error(w, "invalid risk_coefficient", http.StatusBadRequest)
				return
			}
			g.RiskCoefficient = &risk
		}

		if err := s.UpdateGroup(g); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		renderGroups(s, w, "groups-table")
	})
}

func handleDeleteGroup(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			http.Error(w, "invalid id", http.StatusBadRequest)
			return
		}
		if err := s.DeleteGroup(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		renderGroups(s, w, "groups-table")
	})
}
