package server

import (
	"net/http"
	"strconv"
)

func handleCPEPage(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderCPEs(s, w, "cpe-page.html")
	})
}

func renderCPEs(s *Server, w http.ResponseWriter, templateName string) {
	rules, err := s.ListCuratedCPEs()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := tmpl.ExecuteTemplate(w, templateName, rules); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func handleAddCPE(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		pattern := r.FormValue("pattern")
		vendor := r.FormValue("vendor")
		product := r.FormValue("product")
		if pattern == "" || vendor == "" || product == "" {
			http.Error(w, "pattern, vendor and product are required", http.StatusBadRequest)
			return
		}
		if err := s.AddCuratedCPE(pattern, vendor, product); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		renderCPEs(s, w, "cpe-table")
	})
}

func handleDeleteCPE(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			http.Error(w, "invalid id", http.StatusBadRequest)
			return
		}
		if err := s.DeleteCuratedCPE(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		renderCPEs(s, w, "cpe-table")
	})
}
