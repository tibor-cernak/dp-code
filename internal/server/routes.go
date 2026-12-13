package server

import (
	"embed"
	"html/template"
	"log/slog"
	"net/http"
)

//go:embed templates/*.html
var templateFS embed.FS

var tmpl = template.Must(template.ParseFS(templateFS, "templates/*.html"))

//go:embed static/*.js static/*.css
var staticFS embed.FS

// loggingMiddleware wraps a handler to log each request's method and URI.
func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slog.Info("request", "method", r.Method, "uri", r.URL.RequestURI())
		next.ServeHTTP(w, r)
	})
}

// cacheControl tells the browser it can reuse embedded static assets instead
// of refetching them on every navigation - they only change on rebuild.
func cacheControl(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		next.ServeHTTP(w, r)
	})
}

func addRoutes(mux *http.ServeMux, s *Server) {
	mux.Handle("/", handleIndex(s))
	mux.Handle("/devices", handleDevices(s))
	mux.Handle("GET /devices/{address}", handleDeviceDetail(s))
	mux.Handle("POST /devices/{address}", handleUpdateDevice(s))
	mux.Handle("POST /devices/{address}/delete", handleDeleteDevice(s))
	mux.Handle("POST /devices/{address}/groups", handleAddDeviceGroup(s))
	mux.Handle("POST /devices/{address}/groups/{groupID}/delete", handleRemoveDeviceGroup(s))
	mux.Handle("/alerts", handleAlertsPage(s))
	mux.Handle("/alerts/table", handleAlerts(s))
	mux.Handle("/events", handleEventsPage(s))
	mux.Handle("/events/table", handleEvents(s))
	mux.Handle("/scan", handleScanPage(s))
	mux.Handle("/scan/run", handleScan(s))
	mux.Handle("GET /groups", handleGroupsPage(s))
	mux.Handle("POST /groups", handleCreateGroup(s))
	mux.Handle("POST /groups/{id}", handleUpdateGroup(s))
	mux.Handle("POST /groups/{id}/delete", handleDeleteGroup(s))
	mux.Handle("GET /cpe", handleCPEPage(s))
	mux.Handle("POST /cpe", handleAddCPE(s))
	mux.Handle("POST /cpe/{id}/delete", handleDeleteCPE(s))
	mux.Handle("/static/", cacheControl(http.FileServer(http.FS(staticFS))))
}
