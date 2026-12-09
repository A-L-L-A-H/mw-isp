package api

import (
	"crypto/subtle"
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"

	"github.com/A-L-L-A-H/mw-isp/internal/config"
	"github.com/A-L-L-A-H/mw-isp/internal/isp"
	"github.com/A-L-L-A-H/mw-isp/internal/store"
	"github.com/A-L-L-A-H/mw-isp/internal/tr069"
	"github.com/A-L-L-A-H/mw-isp/web"
)

// Server wires HTTP API, TR-069 ACS, and embedded React NOC console.
type Server struct {
	Store    *store.Store
	Cfg      config.Config
	Detector *isp.OutageDetector
	Version  string
}

// Handler builds the HTTP router with auth and SPA fallback.
func (s *Server) Handler() http.Handler {
	if s.Detector == nil {
		s.Detector = &isp.OutageDetector{
			Store:         s.Store,
			DebounceSecs:  s.Cfg.OutageDebounceSec,
			WebhookURL:    s.Cfg.WebhookURL,
			WebhookSecret: s.Cfg.WebhookSecret,
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.Handle("POST /tr069/acs", &tr069.InformHandler{Store: s.Store})

	mux.Handle("GET /api/v1/nas", s.guard(s.handleListNAS))
	mux.Handle("POST /api/v1/nas", s.guard(s.handleUpsertNAS))
	mux.Handle("DELETE /api/v1/nas/{id}", s.guard(s.handleDeleteNAS))
	mux.Handle("POST /api/v1/nas/mikrotik-rsc", s.guard(s.handleMikrotikRSC))

	mux.Handle("GET /api/v1/profiles", s.guard(s.handleListProfiles))
	mux.Handle("POST /api/v1/profiles", s.guard(s.handleUpsertProfile))
	mux.Handle("DELETE /api/v1/profiles/{id}", s.guard(s.handleDeleteProfile))

	mux.Handle("GET /api/v1/subscribers", s.guard(s.handleListSubscribers))
	mux.Handle("POST /api/v1/subscribers", s.guard(s.handleUpsertSubscriber))
	mux.Handle("DELETE /api/v1/subscribers/{id}", s.guard(s.handleDeleteSubscriber))

	mux.Handle("GET /api/v1/sessions", s.guard(s.handleListSessions))
	mux.Handle("POST /api/v1/sessions/{id}/disconnect", s.guard(s.handleDisconnectSession))
	mux.Handle("GET /api/v1/audit", s.guard(s.handleListAudit))

	mux.Handle("GET /api/v1/vouchers", s.guard(s.handleListVouchers))
	mux.Handle("POST /api/v1/vouchers", s.guard(s.handleGenerateVouchers))
	mux.Handle("POST /api/v1/vouchers/redeem", s.guard(s.handleRedeemVoucher))

	mux.Handle("GET /api/v1/fttx", s.guard(s.handleListFttx))
	mux.Handle("POST /api/v1/fttx", s.guard(s.handleUpsertFttx))

	mux.Handle("GET /api/v1/outages", s.guard(s.handleListOutages))
	mux.Handle("POST /api/v1/outages", s.guard(s.handleObserveOutage))
	mux.Handle("GET /api/v1/outages/templates", s.guard(s.handleListTemplates))
	mux.Handle("POST /api/v1/outages/templates", s.guard(s.handleUpsertTemplate))

	mux.Handle("GET /api/v1/ops/summary", s.guard(s.handleOpsSummary))
	mux.HandleFunc("POST /api/v1/webhooks/billing", s.handleBillingWebhook)

	mux.Handle("/", s.spaHandler())
	return mux
}

func (s *Server) guard(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Cfg.AdminToken == "" {
			next(w, r)
			return
		}
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if tok == "" {
			tok = r.Header.Get("X-Admin-Key")
		}
		if subtle.ConstantTimeCompare([]byte(tok), []byte(s.Cfg.AdminToken)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	})
}

func (s *Server) spaHandler() http.Handler {
	sub, err := fs.Sub(web.DistFS, "dist")
	if err != nil {
		return http.NotFoundHandler()
	}
	fileServer := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		clean := strings.TrimPrefix(r.URL.Path, "/")
		if clean == "" {
			clean = "index.html"
		}
		if _, err := fs.Stat(sub, clean); err != nil {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/"
			fileServer.ServeHTTP(w, r2)
			return
		}
		fileServer.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(dst)
}
