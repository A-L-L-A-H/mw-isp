package isp_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A-L-L-A-H/mw-isp/internal/isp"
	"github.com/A-L-L-A-H/mw-isp/internal/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "isp.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestVoucherGenerateAndRedeem(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	batch, err := isp.GenerateVouchers(ctx, st, isp.GenerateVoucherBatchRequest{
		Prefix:            "HS",
		PackageName:       "hotspot-2h",
		Count:             3,
		TimeLimitSecs:     7200,
		QuotaBytes:        2 * 1024 * 1024 * 1024,
		MikrotikRateLimit: "5120k/10240k",
		AmountIDR:         5000,
	})
	if err != nil || len(batch) != 3 {
		t.Fatalf("GenerateVouchers failed: len=%d err=%v", len(batch), err)
	}
	if !strings.HasPrefix(batch[0].Code, "HS-") {
		t.Fatalf("unexpected voucher code %q", batch[0].Code)
	}

	v, sub, err := isp.RedeemVoucher(ctx, st, batch[0].Code, "guest-01")
	if err != nil {
		t.Fatalf("RedeemVoucher failed: %v", err)
	}
	if !v.Redeemed || sub.Username != "guest-01" || sub.DownloadKbps != 10240 || sub.UploadKbps != 5120 {
		t.Fatalf("unexpected redeem result: v=%+v sub=%+v", v, sub)
	}
	if _, _, err := isp.RedeemVoucher(ctx, st, batch[0].Code, "guest-02"); err == nil {
		t.Fatalf("expected double-redeem to fail")
	}
}

func TestOutageDetectionHysteresisAndTemplates(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	det := &isp.OutageDetector{Store: st, DebounceSecs: 60}

	// Flap shorter than 60s -> suppressed
	ev1, err := det.Observe(ctx, isp.LinkObservation{
		NasIP:               "10.200.0.10",
		TowerID:             "TWR-A",
		LinkUp:              false,
		ObservedAtEpochSecs: 1000,
	})
	if err != nil || !ev1.Suppressed || ev1.EventType != "down_debouncing" {
		t.Fatalf("unexpected first down observation: ev=%+v err=%v", ev1, err)
	}
	evUpFlap, err := det.Observe(ctx, isp.LinkObservation{
		NasIP:               "10.200.0.10",
		LinkUp:              true,
		ObservedAtEpochSecs: 1030,
	})
	if err != nil || !evUpFlap.Suppressed || evUpFlap.EventType != "flap_recovered" {
		t.Fatalf("expected suppressed flap recovery, got %+v err=%v", evUpFlap, err)
	}

	// Sustained outage >= 60s -> confirmed + recovery
	_, _ = det.Observe(ctx, isp.LinkObservation{NasIP: "10.200.0.10", TowerID: "TWR-A", LinkUp: false, ObservedAtEpochSecs: 2000})
	evConf, err := det.Observe(ctx, isp.LinkObservation{
		NasIP:               "10.200.0.10",
		TowerID:             "TWR-A",
		LinkUp:              false,
		ObservedAtEpochSecs: 2065,
		ImpactedSubscribers: []string{"628111111111", "628222222222"},
		Locale:              "en",
	})
	if err != nil || evConf.Suppressed || evConf.EventType != "outage_confirmed" || evConf.NotifiedSubscribers != 2 {
		t.Fatalf("expected confirmed outage, got %+v err=%v", evConf, err)
	}
	if !strings.Contains(evConf.MessageRendered, "TWR-A") {
		t.Fatalf("expected tower label in rendered template: %q", evConf.MessageRendered)
	}

	evRec, err := det.Observe(ctx, isp.LinkObservation{
		NasIP:               "10.200.0.10",
		LinkUp:              true,
		ObservedAtEpochSecs: 2120,
		ImpactedSubscribers: []string{"628111111111"},
		Locale:              "en",
	})
	if err != nil || evRec.EventType != "recovery" || !strings.Contains(evRec.MessageRendered, "SERVICE RESTORED") {
		t.Fatalf("expected recovery event, got %+v err=%v", evRec, err)
	}
}

func TestFttxOpticalAndIsolir(t *testing.T) {
	rxLow := -29.5
	rxLos := -33.0
	if got := isp.EvaluateOpticalHealth(&rxLow); got != "rx_low_warn" {
		t.Fatalf("got %q", got)
	}
	if got := isp.EvaluateOpticalHealth(&rxLos); got != "los_critical" {
		t.Fatalf("got %q", got)
	}
	ev := isp.EvaluateIsolir("https://portal.e-isp.id/isolir", "budi", "overdue", 0, 0, false)
	if !ev.Isolated || ev.HTTPStatus != 307 || !strings.Contains(ev.RedirectTarget, "reason=overdue_invoice") {
		t.Fatalf("unexpected isolir eval: %+v", ev)
	}
	if _, blocked := isp.MatchBlockedDomain("sub.bad-domain.test", []string{"bad-domain.test"}); !blocked {
		t.Fatalf("expected domain block match")
	}
}
