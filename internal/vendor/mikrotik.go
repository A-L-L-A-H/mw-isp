package vendor

import (
	"errors"
	"fmt"
	"strings"

	"layeh.com/radius"
)

const (
	// MikrotikVendorID is the IANA enterprise number for MikroTik (14988).
	MikrotikVendorID uint32 = 14988
	// MikrotikAttrRateLimit is vendor type 8 (Mikrotik-Rate-Limit).
	MikrotikAttrRateLimit uint8 = 8
)

// MikrotikAdapter encodes RouterOS VSAs (Vendor 14988).
type MikrotikAdapter struct{}

func (MikrotikAdapter) Name() string { return "mikrotik" }

// FormatMikrotikRateLimit builds a RouterOS Mikrotik-Rate-Limit string.
func FormatMikrotikRateLimit(p RatePolicy) (string, error) {
	if p.WalledGarden {
		return "256k/256k 0/0 0/0 0/0 8", nil
	}
	if p.UploadKbps <= 0 || p.DownloadKbps <= 0 {
		return "", errors.New("upload and download kbps must be positive")
	}
	base := fmt.Sprintf("%dk/%dk", p.UploadKbps, p.DownloadKbps)
	hasBurst := p.BurstUploadKbps > 0 && p.BurstDownloadKbps > 0 && p.BurstTimeSec > 0
	hasMin := p.MinUploadKbps > 0 && p.MinDownloadKbps > 0
	if !hasBurst && p.Priority == 0 && !hasMin {
		return base, nil
	}
	bRate := "0/0"
	bThresh := "0/0"
	bTime := "0/0"
	if hasBurst {
		bRate = fmt.Sprintf("%dk/%dk", p.BurstUploadKbps, p.BurstDownloadKbps)
		tu := p.ThreshUploadKbps
		td := p.ThreshDownloadKbps
		if tu <= 0 {
			tu = p.UploadKbps
		}
		if td <= 0 {
			td = p.DownloadKbps
		}
		bThresh = fmt.Sprintf("%dk/%dk", tu, td)
		bTime = fmt.Sprintf("%d/%d", p.BurstTimeSec, p.BurstTimeSec)
	}
	prio := p.Priority
	if prio < 1 || prio > 8 {
		prio = 8
	}
	if hasMin {
		return fmt.Sprintf("%s %s %s %s %d %dk/%dk",
			base, bRate, bThresh, bTime, prio, p.MinUploadKbps, p.MinDownloadKbps), nil
	}
	return fmt.Sprintf("%s %s %s %s %d", base, bRate, bThresh, bTime, prio), nil
}

// ApplyRateLimit adds Mikrotik-Rate-Limit (Vendor 14988, type 8) to resp.
func (MikrotikAdapter) ApplyRateLimit(resp *radius.Packet, policy RatePolicy) error {
	val, err := FormatMikrotikRateLimit(policy)
	if err != nil {
		return err
	}
	return AddVSA(resp, MikrotikVendorID, MikrotikAttrRateLimit, []byte(val))
}

// RouterOSConfigRequest configures .rsc provisioning script generation.
type RouterOSConfigRequest struct {
	Version      string   `json:"routeros_version"`
	RadiusServer string   `json:"radius_server"`
	SharedSecret string   `json:"shared_secret"`
	PPPoEProfile string   `json:"pppoe_profile"`
	LocalAddress string   `json:"pppoe_local_address"`
	RemotePool   string   `json:"pppoe_remote_pool"`
	WalledGarden []string `json:"walled_garden"`
	WGPublicKey  string   `json:"wg_public_key"`
	WGEndpoint   string   `json:"wg_endpoint"`
}

func safeToken(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	for _, r := range v {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || strings.ContainsRune(".-_/:=+*", r)
		if !ok {
			return false
		}
	}
	return true
}

// GenerateRouterOSScript produces a RouterOS v6/v7 provisioning .rsc snippet.
func GenerateRouterOSScript(req RouterOSConfigRequest) (string, error) {
	if !safeToken(req.RadiusServer) {
		return "", fmt.Errorf("invalid radius_server: %q", req.RadiusServer)
	}
	if len(req.SharedSecret) < 8 || len(req.SharedSecret) > 128 ||
		strings.ContainsAny(req.SharedSecret, "\"\\$") {
		return "", errors.New("shared_secret must be 8-128 safe printable chars")
	}
	ver := "v7"
	if strings.EqualFold(req.Version, "v6") {
		ver = "v6"
	}
	prof := req.PPPoEProfile
	if prof == "" {
		prof = "mw-pppoe"
	}
	local := req.LocalAddress
	if local == "" {
		local = "10.255.0.1"
	}
	pool := req.RemotePool
	if pool == "" {
		pool = "mw-pool"
	}
	for _, tok := range []string{prof, local, pool} {
		if !safeToken(tok) {
			return "", fmt.Errorf("invalid identifier: %q", tok)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# mw-isp RouterOS %s provisioning\n", ver)
	fmt.Fprintf(&b, "/radius add service=ppp,hotspot address=%s secret=\"%s\" authentication-port=1812 accounting-port=1813 timeout=3s comment=mw-isp\n",
		req.RadiusServer, req.SharedSecret)
	b.WriteString("/radius incoming set accept=yes port=3799\n")
	fmt.Fprintf(&b, "/ip pool add name=%s ranges=10.255.0.2-10.255.255.254\n", pool)
	fmt.Fprintf(&b, "/ppp profile add name=%s local-address=%s remote-address=%s use-encryption=yes\n",
		prof, local, pool)
	b.WriteString("/ppp aaa set use-radius=yes accounting=yes interim-update=5m\n")
	b.WriteString("/ip hotspot profile set [find default=yes] use-radius=yes radius-accounting=yes\n")
	for _, host := range req.WalledGarden {
		if !safeToken(host) {
			return "", fmt.Errorf("invalid walled_garden host: %q", host)
		}
		fmt.Fprintf(&b, "/ip hotspot walled-garden add dst-host=%s action=allow\n", host)
	}
	if req.WGPublicKey != "" && safeToken(req.WGPublicKey) {
		b.WriteString("/interface wireguard add name=wg-mw listen-port=13231\n")
		ep := ""
		if req.WGEndpoint != "" && safeToken(req.WGEndpoint) {
			ep = fmt.Sprintf(" endpoint-address=%s endpoint-port=51820", req.WGEndpoint)
		}
		fmt.Fprintf(&b, "/interface wireguard peers add interface=wg-mw public-key=\"%s\" allowed-address=10.200.0.0/24%s\n",
			req.WGPublicKey, ep)
	}
	return b.String(), nil
}
