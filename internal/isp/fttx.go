package isp

import (
	"fmt"
	"net/url"
	"strings"
)

// EvaluateOpticalHealth classifies GPON/EPON RX optical power in dBm.
func EvaluateOpticalHealth(rxDbm *float64) string {
	if rxDbm == nil {
		return "online"
	}
	v := *rxDbm
	switch {
	case v <= -32.0:
		return "los_critical"
	case v <= -28.0:
		return "rx_low_warn"
	case v > -8.0:
		return "rx_high_warn"
	default:
		return "online"
	}
}

// IsolirEvaluation represents walled-garden redirect evaluation for a subscriber.
type IsolirEvaluation struct {
	Isolated       bool   `json:"isolated"`
	HTTPStatus     int    `json:"http_status"`
	Reason         string `json:"reason,omitempty"`
	RedirectTarget string `json:"redirect_target,omitempty"`
}

// EvaluateIsolir decides whether a subscriber should be redirected to the captive portal.
func EvaluateIsolir(portalURL, username, billingState string, quotaBytes, usedBytes int64, graceActive bool) IsolirEvaluation {
	var reason string
	switch strings.ToLower(strings.TrimSpace(billingState)) {
	case "terminated":
		reason = "terminated"
	case "suspended", "isolated":
		reason = "suspended"
	case "overdue":
		if !graceActive {
			reason = "overdue_invoice"
		}
	}
	if reason == "" && quotaBytes > 0 && usedBytes >= quotaBytes {
		reason = "quota_exceeded"
	}
	if reason == "" {
		return IsolirEvaluation{Isolated: false, HTTPStatus: 200}
	}
	sep := "?"
	if strings.Contains(portalURL, "?") {
		sep = "&"
	}
	target := fmt.Sprintf("%s%suser=%s&reason=%s",
		strings.TrimSuffix(portalURL, "?"), sep, url.QueryEscape(username), url.QueryEscape(reason))
	return IsolirEvaluation{
		Isolated:       true,
		HTTPStatus:     307,
		Reason:         reason,
		RedirectTarget: target,
	}
}

// MatchBlockedDomain checks whether host matches any TrustPositif / DNS-block domain pattern.
func MatchBlockedDomain(host string, blocklist []string) (string, bool) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return "", false
	}
	for _, raw := range blocklist {
		pat := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if pat == "" {
			continue
		}
		if h == pat || strings.HasSuffix(h, "."+pat) {
			return pat, true
		}
	}
	return "", false
}
