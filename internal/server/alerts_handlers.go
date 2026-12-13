package server

import "net/http"

func handleAlertsPage(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderAlerts(s, w, "alerts-page.html")
	})
}

func handleAlerts(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderAlerts(s, w, "alerts-table")
	})
}

func renderAlerts(s *Server, w http.ResponseWriter, templateName string) {
	alerts, err := s.ListOpenAlerts()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := tmpl.ExecuteTemplate(w, templateName, alerts); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
