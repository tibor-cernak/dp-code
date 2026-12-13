package server

import (
	"net/http"
	"strconv"
)

func handleIndex(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderDevices(s, w, r, "index.html")
	})
}

func handleDevices(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderDevices(s, w, r, "devices-table")
	})
}

type devicesView struct {
	Devices    []Device
	Query      string
	Page       int
	TotalPages int
	HasPrev    bool
	HasNext    bool
	PrevPage   int
	NextPage   int
}

func renderDevices(s *Server, w http.ResponseWriter, r *http.Request, templateName string) {
	q := r.URL.Query().Get("q")
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		page = 1
	}

	devices, total, err := s.ListDevices(q, page)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	totalPages := max((total+devicesPageSize-1)/devicesPageSize, 1)
	if page > totalPages {
		page = totalPages
		devices, _, err = s.ListDevices(q, page)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}

	view := devicesView{
		Devices:    devices,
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

type deviceDetailData struct {
	Device          Device
	Groups          []Group
	AllGroups       []Group
	Vulnerabilities []deviceVulnerability
	UnmatchedApps   []string
	AppDiffs        []appDiff
}

func handleDeviceDetail(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderDeviceDetail(s, w, r.PathValue("address"))
	})
}

func renderDeviceDetail(s *Server, w http.ResponseWriter, address string) {
	device, err := s.GetDevice(address)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	groups, err := s.ListDeviceGroups(address)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	allGroups, err := s.ListGroups()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	vulnerabilities, err := s.DeviceVulnerabilities(address)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	appDiffs, err := s.AppDiffs(address)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	data := deviceDetailData{Device: device, Groups: groups, AllGroups: allGroups, Vulnerabilities: vulnerabilities, UnmatchedApps: s.UnmatchedWindowsApps(device), AppDiffs: appDiffs}
	if err := tmpl.ExecuteTemplate(w, "device-detail.html", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func handleUpdateDevice(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		address := r.PathValue("address")
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.UpdateDeviceName(address, r.FormValue("name")); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		renderDeviceDetail(s, w, address)
	})
}

func handleDeleteDevice(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := s.DeleteDevice(r.PathValue("address")); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
}

func handleAddDeviceGroup(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		address := r.PathValue("address")
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		groupID, err := strconv.ParseInt(r.FormValue("group_id"), 10, 64)
		if err != nil {
			http.Error(w, "invalid group_id", http.StatusBadRequest)
			return
		}
		if err := s.AssignDeviceToGroup(address, groupID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		renderDeviceDetail(s, w, address)
	})
}

func handleRemoveDeviceGroup(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		address := r.PathValue("address")
		groupID, err := strconv.ParseInt(r.PathValue("groupID"), 10, 64)
		if err != nil {
			http.Error(w, "invalid group id", http.StatusBadRequest)
			return
		}
		if err := s.RemoveDeviceFromGroup(address, groupID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		renderDeviceDetail(s, w, address)
	})
}
