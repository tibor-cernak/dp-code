package server

import (
	"net/http"
	"strconv"
)

func handleEventsPage(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderEvents(s, w, r, "events-page.html")
	})
}

func handleEvents(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderEvents(s, w, r, "events-table")
	})
}

type eventsView struct {
	Events     []DeviceEvent
	Query      string
	Page       int
	TotalPages int
	HasPrev    bool
	HasNext    bool
	PrevPage   int
	NextPage   int
}

func renderEvents(s *Server, w http.ResponseWriter, r *http.Request, templateName string) {
	q := r.URL.Query().Get("q")
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		page = 1
	}

	events, total, err := s.ListDeviceEvents(q, page)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	totalPages := max((total+eventsPageSize-1)/eventsPageSize, 1)
	if page > totalPages {
		page = totalPages
		events, _, err = s.ListDeviceEvents(q, page)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}

	view := eventsView{
		Events:     events,
		Query:      q,
		Page:       page,
		TotalPages: totalPages,
		HasPrev:    page > 1,
		HasNext:    page < totalPages,
		PrevPage:   page - 1,
		NextPage:   page + 1,
	}

	if err := tmpl.ExecuteTemplate(w, templateName, view); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
