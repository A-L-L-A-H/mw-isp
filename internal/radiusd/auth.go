package radiusd

import (
	"context"
	"crypto/md5"
	"crypto/subtle"
	"net"
	"strings"
	"time"

	"github.com/A-L-L-A-H/mw-isp/internal/store"
	"github.com/A-L-L-A-H/mw-isp/internal/vendor"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
)

func (s *Service) handleAuth(w radius.ResponseWriter, r *radius.Request) {
	ctx := r.Context()
	username := strings.TrimSpace(rfc2865.UserName_GetString(r.Packet))
	nasIP := extractIP(r.RemoteAddr)
	if nip := rfc2865.NASIPAddress_Get(r.Packet); len(nip) == 4 {
		nasIP = nip.String()
	}

	reject := func(reason string) {
		resp := r.Response(radius.CodeAccessReject)
		_ = rfc2865.ReplyMessage_SetString(resp, reason)
		_ = w.Write(resp)
		_ = s.Store.RecordAudit(ctx, store.SessionAudit{
			EventKind: "auth",
			Username:  username,
			NasIP:     nasIP,
			Action:    "reject",
			Success:   false,
			Detail:    reason,
		})
	}

	if username == "" {
		reject("missing user-name")
		return
	}

	sub, err := s.Store.GetSubscriberByUsername(ctx, username)
	if err != nil {
		reject("subscriber not found")
		return
	}
	if !strings.EqualFold(sub.Status, "active") {
		reject("subscriber status is " + sub.Status)
		return
	}
	if sub.ExpiresAt != "" {
		if exp, err := parseExpiry(sub.ExpiresAt); err == nil && time.Now().UTC().After(exp) {
			reject("subscription expired")
			return
		}
	}
	if sub.QuotaBytes > 0 && sub.QuotaUsedBytes >= sub.QuotaBytes {
		reject("quota exceeded")
		return
	}
	if !verifyCredentials(r.Packet, sub.Password) {
		reject("invalid credentials")
		return
	}
	if sub.MaxConcurrency > 0 {
		active, err := s.Store.CountActiveSessionsForUser(ctx, username)
		if err == nil && active >= sub.MaxConcurrency {
			reject("max concurrency reached")
			return
		}
	}

	resp := r.Response(radius.CodeAccessAccept)
	if ip := net.ParseIP(sub.FramedIP); ip != nil {
		_ = rfc2865.FramedIPAddress_Set(resp, ip)
	}
	if sub.ExpiresAt != "" {
		if exp, err := parseExpiry(sub.ExpiresAt); err == nil {
			rem := int(time.Until(exp).Seconds())
			if rem > 0 {
				_ = rfc2865.SessionTimeout_Set(resp, rfc2865.SessionTimeout(rem))
			}
		}
	}

	policy := s.resolveRatePolicy(ctx, sub)
	nasVendor := "mikrotik"
	if nas, err := s.Store.GetNASByIP(ctx, extractIP(r.RemoteAddr)); err == nil && nas.Vendor != "" {
		nasVendor = nas.Vendor
	}
	if err := vendor.ForName(nasVendor).ApplyRateLimit(resp, policy); err != nil {
		reject("rate policy error")
		return
	}

	_ = w.Write(resp)
	_ = s.Store.RecordAudit(ctx, store.SessionAudit{
		EventKind: "auth",
		Username:  username,
		NasIP:     nasIP,
		Action:    "accept",
		Success:   true,
		Detail:    nasVendor,
	})
}

func (s *Service) resolveRatePolicy(ctx context.Context, sub store.Subscriber) vendor.RatePolicy {
	policy := vendor.RatePolicy{
		UploadKbps:   sub.UploadKbps,
		DownloadKbps: sub.DownloadKbps,
		WalledGarden: strings.EqualFold(sub.BillingState, "isolated"),
	}
	if sub.ProfileID != nil {
		if p, err := s.Store.GetProfileByID(ctx, *sub.ProfileID); err == nil {
			policy.UploadKbps = p.UploadKbps
			policy.DownloadKbps = p.DownloadKbps
			policy.BurstUploadKbps = p.BurstULKbps
			policy.BurstDownloadKbps = p.BurstDLKbps
			policy.ThreshUploadKbps = p.ThreshULKbps
			policy.ThreshDownloadKbps = p.ThreshDLKbps
			policy.BurstTimeSec = p.BurstTimeSec
			policy.Priority = p.Priority
			policy.MinUploadKbps = p.MinULKbps
			policy.MinDownloadKbps = p.MinDLKbps
			if p.FupQuotaBytes > 0 && sub.QuotaUsedBytes >= p.FupQuotaBytes && p.FupThrottlePct > 0 && p.FupThrottlePct < 100 {
				policy.UploadKbps = max(64, policy.UploadKbps*int64(p.FupThrottlePct)/100)
				policy.DownloadKbps = max(64, policy.DownloadKbps*int64(p.FupThrottlePct)/100)
			}
		}
	}
	return policy
}

func verifyCredentials(p *radius.Packet, expectedPassword string) bool {
	if chapAttr, err := rfc2865.CHAPPassword_Lookup(p); err == nil && len(chapAttr) == 17 {
		chapID := chapAttr[0]
		chapHash := chapAttr[1:17]
		challenge, err := rfc2865.CHAPChallenge_Lookup(p)
		if err != nil || len(challenge) == 0 {
			challenge = p.Authenticator[:]
		}
		h := md5.New()
		h.Write([]byte{chapID})
		h.Write([]byte(expectedPassword))
		h.Write(challenge)
		sum := h.Sum(nil)
		return subtle.ConstantTimeCompare(sum, chapHash) == 1
	}
	if pap, err := rfc2865.UserPassword_LookupString(p); err == nil {
		return subtle.ConstantTimeCompare([]byte(pap), []byte(expectedPassword)) == 1
	}
	return false
}

func parseExpiry(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02 15:04:05", raw)
}
