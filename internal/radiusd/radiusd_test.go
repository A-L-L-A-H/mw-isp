package radiusd_test

import (
	"context"
	"crypto/md5"
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/A-L-L-A-H/mw-isp/internal/config"
	"github.com/A-L-L-A-H/mw-isp/internal/radiusd"
	"github.com/A-L-L-A-H/mw-isp/internal/store"
	"github.com/A-L-L-A-H/mw-isp/internal/vendor"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
)

func setupRadiusEnv(t *testing.T) (*store.Store, *radiusd.Service) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err := st.UpsertNAS(ctx, store.NasDevice{
		Name:      "local-mikrotik",
		IPAddress: "127.0.0.1",
		Secret:    "testing123",
		Vendor:    "mikrotik",
		CoAPort:   3799,
		Enabled:   true,
	}); err != nil {
		t.Fatalf("UpsertNAS: %v", err)
	}

	cfg := config.Config{
		RadiusAuthAddr: "127.0.0.1:0",
		RadiusAcctAddr: "127.0.0.1:0",
	}
	svc := radiusd.NewService(st, cfg)
	sctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	if err := svc.Start(sctx); err != nil {
		t.Fatalf("svc.Start: %v", err)
	}
	return st, svc
}

func TestUDPAuthPAPCHAPExpiryConcurrencyAndVSA(t *testing.T) {
	st, svc := setupRadiusEnv(t)
	ctx := context.Background()

	if _, err := st.UpsertSubscriber(ctx, store.Subscriber{
		Username:       "alice",
		Password:       "secret-alice",
		DownloadKbps:   20480,
		UploadKbps:     10240,
		MaxConcurrency: 1,
		Status:         "active",
		BillingState:   "active",
	}); err != nil {
		t.Fatalf("UpsertSubscriber: %v", err)
	}

	// 1. PAP Access-Request -> Access-Accept with Mikrotik-Rate-Limit VSA
	papReq := radius.New(radius.CodeAccessRequest, []byte("testing123"))
	_ = rfc2865.UserName_SetString(papReq, "alice")
	_ = rfc2865.UserPassword_SetString(papReq, "secret-alice")
	resp, err := radius.Exchange(ctx, papReq, svc.LocalAuthAddr())
	if err != nil {
		t.Fatalf("PAP exchange: %v", err)
	}
	if resp.Code != radius.CodeAccessAccept {
		t.Fatalf("expected AccessAccept, got %s", resp.Code)
	}
	var vsas []radius.Attribute
	for _, avp := range resp.Attributes {
		if avp.Type == rfc2865.VendorSpecific_Type {
			vsas = append(vsas, avp.Attribute)
		}
	}
	if len(vsas) != 1 {
		t.Fatalf("expected 1 VSA, got %d", len(vsas))
	}
	val, ok := vendor.DecodeVSA(vsas[0], vendor.MikrotikVendorID, vendor.MikrotikAttrRateLimit)
	if !ok || string(val) != "10240k/20480k" {
		t.Fatalf("unexpected VSA value: ok=%v val=%q", ok, string(val))
	}

	// 2. CHAP Access-Request -> Access-Accept
	chapReq := radius.New(radius.CodeAccessRequest, []byte("testing123"))
	_ = rfc2865.UserName_SetString(chapReq, "alice")
	challenge := []byte("0123456789abcdef")
	_ = rfc2865.CHAPChallenge_Set(chapReq, challenge)
	h := md5.New()
	h.Write([]byte{7})
	h.Write([]byte("secret-alice"))
	h.Write(challenge)
	chapPass := append([]byte{7}, h.Sum(nil)...)
	_ = rfc2865.CHAPPassword_Set(chapReq, chapPass)
	chapResp, err := radius.Exchange(ctx, chapReq, svc.LocalAuthAddr())
	if err != nil || chapResp.Code != radius.CodeAccessAccept {
		t.Fatalf("CHAP auth failed: err=%v resp=%v", err, chapResp)
	}

	// 3. Accounting Start -> Interim (delta quota) -> Concurrency reject -> Stop
	acctStart := radius.New(radius.CodeAccountingRequest, []byte("testing123"))
	_ = rfc2865.UserName_SetString(acctStart, "alice")
	_ = rfc2866.AcctSessionID_SetString(acctStart, "sess-1")
	_ = rfc2866.AcctStatusType_Set(acctStart, rfc2866.AcctStatusType_Value_Start)
	if resp, err := radius.Exchange(ctx, acctStart, svc.LocalAcctAddr()); err != nil || resp.Code != radius.CodeAccountingResponse {
		t.Fatalf("Acct Start failed: err=%v resp=%v", err, resp)
	}

	// Concurrency=1 should reject second login while sess-1 is active
	dupResp, err := radius.Exchange(ctx, papReq, svc.LocalAuthAddr())
	if err != nil || dupResp.Code != radius.CodeAccessReject {
		t.Fatalf("expected AccessReject for concurrency, got err=%v code=%v", err, dupResp.Code)
	}

	// Interim update with Gigaword
	acctInt := radius.New(radius.CodeAccountingRequest, []byte("testing123"))
	_ = rfc2865.UserName_SetString(acctInt, "alice")
	_ = rfc2866.AcctSessionID_SetString(acctInt, "sess-1")
	_ = rfc2866.AcctStatusType_Set(acctInt, rfc2866.AcctStatusType_Value_InterimUpdate)
	_ = rfc2866.AcctInputOctets_Set(acctInt, 1000)
	_ = rfc2869.AcctInputGigawords_Set(acctInt, 1)
	if resp, err := radius.Exchange(ctx, acctInt, svc.LocalAcctAddr()); err != nil || resp.Code != radius.CodeAccountingResponse {
		t.Fatalf("Acct Interim failed: err=%v", err)
	}
	sub, _ := st.GetSubscriberByUsername(ctx, "alice")
	if sub.QuotaUsedBytes != (1<<32)+1000 {
		t.Fatalf("expected 64-bit quota used %d, got %d", int64(1<<32)+1000, sub.QuotaUsedBytes)
	}

	// Stop session
	acctStop := radius.New(radius.CodeAccountingRequest, []byte("testing123"))
	_ = rfc2865.UserName_SetString(acctStop, "alice")
	_ = rfc2866.AcctSessionID_SetString(acctStop, "sess-1")
	_ = rfc2866.AcctStatusType_Set(acctStop, rfc2866.AcctStatusType_Value_Stop)
	if resp, err := radius.Exchange(ctx, acctStop, svc.LocalAcctAddr()); err != nil || resp.Code != radius.CodeAccountingResponse {
		t.Fatalf("Acct Stop failed: err=%v", err)
	}

	// 4. Expired subscriber -> Access-Reject
	_, _ = st.UpsertSubscriber(ctx, store.Subscriber{
		Username:  "expired-user",
		Password:  "pass",
		ExpiresAt: time.Now().UTC().Add(-time.Hour).Format(time.RFC3339),
		Status:    "active",
	})
	expReq := radius.New(radius.CodeAccessRequest, []byte("testing123"))
	_ = rfc2865.UserName_SetString(expReq, "expired-user")
	_ = rfc2865.UserPassword_SetString(expReq, "pass")
	expResp, err := radius.Exchange(ctx, expReq, svc.LocalAuthAddr())
	if err != nil || expResp.Code != radius.CodeAccessReject {
		t.Fatalf("expected AccessReject for expired user, got err=%v resp=%v", err, expResp)
	}
}

func TestCoADisconnectPacketAndExchange(t *testing.T) {
	st, _ := setupRadiusEnv(t)
	ctx := context.Background()

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer conn.Close()

	_, portStr, _ := net.SplitHostPort(conn.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)

	srv := &radius.PacketServer{
		SecretSource: radius.StaticSecretSource([]byte("testing123")),
		Handler: radius.HandlerFunc(func(w radius.ResponseWriter, r *radius.Request) {
			if r.Code != radius.CodeDisconnectRequest {
				t.Errorf("expected DisconnectRequest, got %s", r.Code)
			}
			_ = w.Write(r.Response(radius.CodeDisconnectACK))
		}),
	}
	go func() { _ = srv.Serve(conn) }()
	defer func() { _ = srv.Shutdown(ctx) }()

	if err := radiusd.SendDisconnect(ctx, st, "127.0.0.1", port, "testing123", "sess-99", "alice", "10.255.0.5"); err != nil {
		t.Fatalf("SendDisconnect failed: %v", err)
	}
	audits, err := st.ListAudit(ctx, 10)
	if err != nil || len(audits) == 0 || audits[0].EventKind != "coa" || !audits[0].Success {
		t.Fatalf("expected coa audit success, got %+v (err=%v)", audits, err)
	}
}
