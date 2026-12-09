package vendor_test

import (
	"strings"
	"testing"

	"github.com/A-L-L-A-H/mw-isp/internal/vendor"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

func TestMikrotikRateLimitVSA(t *testing.T) {
	pkt := radius.New(radius.CodeAccessAccept, []byte("secret123"))
	policy := vendor.RatePolicy{
		UploadKbps:        10240,
		DownloadKbps:      20480,
		BurstUploadKbps:   15360,
		BurstDownloadKbps: 30720,
		BurstTimeSec:      16,
		Priority:          5,
	}
	if err := (vendor.MikrotikAdapter{}).ApplyRateLimit(pkt, policy); err != nil {
		t.Fatalf("ApplyRateLimit error: %v", err)
	}
	var attrs []radius.Attribute
	for _, avp := range pkt.Attributes {
		if avp.Type == rfc2865.VendorSpecific_Type {
			attrs = append(attrs, avp.Attribute)
		}
	}
	if len(attrs) != 1 {
		t.Fatalf("expected 1 VSA attribute, got %d", len(attrs))
	}
	val, ok := vendor.DecodeVSA(attrs[0], vendor.MikrotikVendorID, vendor.MikrotikAttrRateLimit)
	if !ok {
		t.Fatalf("expected Mikrotik-Rate-Limit VSA (14988/8)")
	}
	want := "10240k/20480k 15360k/30720k 10240k/20480k 16/16 5"
	if string(val) != want {
		t.Fatalf("got %q, want %q", string(val), want)
	}
}

func countVSAs(p *radius.Packet) int {
	n := 0
	for _, avp := range p.Attributes {
		if avp.Type == rfc2865.VendorSpecific_Type {
			n++
		}
	}
	return n
}

func TestCiscoAndHuaweiAdapters(t *testing.T) {
	policy := vendor.RatePolicy{UploadKbps: 5000, DownloadKbps: 10000}

	ciscoPkt := radius.New(radius.CodeAccessAccept, []byte("secret"))
	if err := vendor.ForName("cisco").ApplyRateLimit(ciscoPkt, policy); err != nil {
		t.Fatalf("cisco error: %v", err)
	}
	if countVSAs(ciscoPkt) != 2 {
		t.Fatalf("expected 2 cisco AVPair VSAs")
	}

	huaweiPkt := radius.New(radius.CodeAccessAccept, []byte("secret"))
	if err := vendor.ForName("huawei").ApplyRateLimit(huaweiPkt, policy); err != nil {
		t.Fatalf("huawei error: %v", err)
	}
	if countVSAs(huaweiPkt) != 2 {
		t.Fatalf("expected 2 huawei rate VSAs")
	}
}

func TestGenerateRouterOSScript(t *testing.T) {
	rsc, err := vendor.GenerateRouterOSScript(vendor.RouterOSConfigRequest{
		Version:      "v7",
		RadiusServer: "10.200.0.1",
		SharedSecret: "supersecret123",
		WalledGarden: []string{"portal.e-isp.id"},
	})
	if err != nil {
		t.Fatalf("GenerateRouterOSScript failed: %v", err)
	}
	for _, needle := range []string{"authentication-port=1812", "port=3799", "portal.e-isp.id"} {
		if !strings.Contains(rsc, needle) {
			t.Fatalf("expected %q in generated .rsc", needle)
		}
	}
}
