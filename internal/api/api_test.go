package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/A-L-L-A-H/mw-isp/internal/api"
	"github.com/A-L-L-A-H/mw-isp/internal/config"
	"github.com/A-L-L-A-H/mw-isp/internal/store"
)

func newTestAPI(t *testing.T) http.Handler {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv := &api.Server{Store: st, Cfg: config.Config{OutageDebounceSec: 60}, Version: "test"}
	return srv.Handler()
}

func TestHealthzAndOpsSummaryAndTR069(t *testing.T) {
	h := newTestAPI(t)

	// 1. /healthz
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d", rec.Code)
	}
	var hz map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &hz); err != nil || hz["db_ok"] != true {
		t.Fatalf("unexpected /healthz body: %s", rec.Body.String())
	}

	// 2. Seed NAS + Voucher + TR-069 Inform
	nasBody := bytes.NewBufferString(`{"name":"POP-1","ip_address":"10.200.0.2","secret":"sec12345","vendor":"mikrotik","enabled":true}`)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/nas", nasBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/nas = %d: %s", rec.Code, rec.Body.String())
	}

	trBody := bytes.NewBufferString(`{"serial_number":"ZTEG123456","oui":"001122","product_class":"F670L","optical_rx_dbm":-30.2,"wan_ip":"100.64.0.10"}`)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/tr069/acs", trBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /tr069/acs = %d: %s", rec.Code, rec.Body.String())
	}

	// 3. /api/v1/ops/summary
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/ops/summary", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/ops/summary = %d", rec.Code)
	}
	var sum store.OpsSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &sum); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if sum.NasTotal != 1 || sum.FttxNodes != 1 || sum.FttxAlarming != 1 {
		t.Fatalf("unexpected summary counts: %+v", sum)
	}

	// 4. Embedded SPA /
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("mw-isp")) {
		t.Fatalf("expected embedded SPA HTML, got %d", rec.Code)
	}
}
