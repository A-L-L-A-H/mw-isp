package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/A-L-L-A-H/mw-isp/internal/isp"
	"github.com/A-L-L-A-H/mw-isp/internal/radiusd"
	"github.com/A-L-L-A-H/mw-isp/internal/store"
)

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	list, err := s.Store.ListSessions(r.Context(), status)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleDisconnectSession(w http.ResponseWriter, r *http.Request) {
	sid := r.PathValue("id")
	sess, err := s.Store.GetSessionByID(r.Context(), sid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "session not found"})
		return
	}
	nas, err := s.Store.GetNASByIP(r.Context(), sess.NasIP)
	coaErr := ""
	if err == nil && nas.Enabled {
		if derr := radiusd.SendDisconnect(r.Context(), s.Store, nas.IPAddress, nas.CoAPort, nas.Secret, sess.SessionID, sess.Username, sess.FramedIP); derr != nil {
			coaErr = derr.Error()
		}
	}
	_ = s.Store.MarkSessionDisconnected(r.Context(), sid)
	writeJSON(w, http.StatusOK, map[string]any{"disconnected": true, "session_id": sid, "coa_error": coaErr})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListAudit(r.Context(), 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleListVouchers(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListVouchers(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleGenerateVouchers(w http.ResponseWriter, r *http.Request) {
	var req isp.GenerateVoucherBatchRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	batch, err := isp.GenerateVouchers(r.Context(), s.Store, req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"items": batch})
}

func (s *Server) handleRedeemVoucher(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code     string `json:"code"`
		Username string `json:"username"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	v, sub, err := isp.RedeemVoucher(r.Context(), s.Store, req.Code, req.Username)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	sub.Password = ""
	writeJSON(w, http.StatusOK, map[string]any{"voucher": v, "subscriber": sub})
}

func (s *Server) handleListFttx(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListFttxNodes(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleUpsertFttx(w http.ResponseWriter, r *http.Request) {
	var req store.FttxNode
	if err := decodeJSON(r, &req); err != nil || req.SerialNumber == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "serial_number is required"})
		return
	}
	req.Status = isp.EvaluateOpticalHealth(req.OpticalRxDbm)
	saved, err := s.Store.UpsertFttxNode(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleListOutages(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListOutageEvents(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleObserveOutage(w http.ResponseWriter, r *http.Request) {
	var req isp.LinkObservation
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid observation payload"})
		return
	}
	ev, err := s.Detector.Observe(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, ev)
}

func (s *Server) handleListTemplates(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListNotificationTemplates(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (s *Server) handleUpsertTemplate(w http.ResponseWriter, r *http.Request) {
	var req store.NotificationTemplate
	if err := decodeJSON(r, &req); err != nil || req.EventKey == "" || req.Body == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "event_key and body are required"})
		return
	}
	saved, err := s.Store.UpsertNotificationTemplate(r.Context(), req.EventKey, req.Locale, req.Body)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleOpsSummary(w http.ResponseWriter, r *http.Request) {
	sum, err := s.Store.GetOpsSummary(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) handleBillingWebhook(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if s.Cfg.WebhookSecret != "" {
		sig := strings.TrimPrefix(r.Header.Get("X-Webhook-Signature"), "sha256=")
		mac := hmac.New(sha256.New, []byte(s.Cfg.WebhookSecret))
		mac.Write(raw)
		expected := hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(strings.ToLower(sig)), []byte(expected)) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid signature"})
			return
		}
	}
	var payload struct {
		Action       string `json:"action"`
		Username     string `json:"username"`
		VoucherCode  string `json:"voucher_code"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	switch strings.ToLower(payload.Action) {
	case "suspend", "isolir":
		_ = s.Store.UpdateSubscriberStatus(r.Context(), payload.Username, "suspended", "isolated")
	case "activate", "paid":
		_ = s.Store.UpdateSubscriberStatus(r.Context(), payload.Username, "active", "active")
	case "redeem_voucher":
		if _, _, err := isp.RedeemVoucher(r.Context(), s.Store, payload.VoucherCode, payload.Username); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"accepted": true, "action": payload.Action})
}
