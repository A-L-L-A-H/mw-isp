package api

import (
	"net/http"
	"strconv"

	"github.com/A-L-L-A-H/mw-isp/internal/store"
	"github.com/A-L-L-A-H/mw-isp/internal/vendor"
)

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	dbOK := s.Store.Ping(r.Context()) == nil
	status := http.StatusOK
	if !dbOK {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]any{
		"status":  map[bool]string{true: "ok", false: "degraded"}[dbOK],
		"service": "mw-isp",
		"version": s.Version,
		"db_ok":   dbOK,
	})
}

func (s *Server) handleListNAS(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListNAS(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleUpsertNAS(w http.ResponseWriter, r *http.Request) {
	var req store.NasDevice
	if err := decodeJSON(r, &req); err != nil || req.IPAddress == "" || req.Secret == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ip_address and secret are required"})
		return
	}
	if req.Name == "" {
		req.Name = req.IPAddress
	}
	saved, err := s.Store.UpsertNAS(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	saved.Secret = ""
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteNAS(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	if err := s.Store.DeleteNAS(r.Context(), id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleMikrotikRSC(w http.ResponseWriter, r *http.Request) {
	var req vendor.RouterOSConfigRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	script, err := vendor.GenerateRouterOSScript(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"script": script})
}

func (s *Server) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListProfiles(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleUpsertProfile(w http.ResponseWriter, r *http.Request) {
	var req store.BandwidthProfile
	if err := decodeJSON(r, &req); err != nil || req.Name == "" || req.DownloadKbps <= 0 || req.UploadKbps <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name, download_kbps, and upload_kbps are required"})
		return
	}
	saved, err := s.Store.UpsertProfile(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	if err := s.Store.DeleteProfile(r.Context(), id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleListSubscribers(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListSubscribers(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleUpsertSubscriber(w http.ResponseWriter, r *http.Request) {
	var req store.Subscriber
	if err := decodeJSON(r, &req); err != nil || req.Username == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username is required"})
		return
	}
	saved, err := s.Store.UpsertSubscriber(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	saved.Password = ""
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteSubscriber(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	if err := s.Store.DeleteSubscriber(r.Context(), id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}
