package isp

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/A-L-L-A-H/mw-isp/internal/store"
)

const voucherAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// GenerateVoucherBatchRequest specifies parameters for prepaid hotspot voucher creation.
type GenerateVoucherBatchRequest struct {
	Prefix            string `json:"prefix"`
	PackageName       string `json:"package_name"`
	Count             int    `json:"count"`
	TimeLimitSecs     int64  `json:"time_limit_secs"`
	QuotaBytes        int64  `json:"quota_bytes"`
	MikrotikRateLimit string `json:"mikrotik_rate_limit"`
	AmountIDR         int64  `json:"amount_idr"`
}

// GenerateVouchers creates and persists a batch of unique prepaid vouchers.
func GenerateVouchers(ctx context.Context, st *store.Store, req GenerateVoucherBatchRequest) ([]store.Voucher, error) {
	if req.Count <= 0 || req.Count > 500 {
		return nil, errors.New("count must be between 1 and 500")
	}
	if req.TimeLimitSecs <= 0 {
		req.TimeLimitSecs = 3600
	}
	if req.PackageName == "" {
		req.PackageName = "hotspot-standard"
	}
	if req.MikrotikRateLimit == "" {
		req.MikrotikRateLimit = "5120k/10240k"
	}
	if !ValidRateLimit(req.MikrotikRateLimit) {
		return nil, fmt.Errorf("invalid mikrotik_rate_limit: %q", req.MikrotikRateLimit)
	}
	prefix := strings.ToUpper(strings.TrimSpace(req.Prefix))
	if prefix == "" {
		prefix = "MW"
	}
	batch := make([]store.Voucher, 0, req.Count)
	for i := 0; i < req.Count; i++ {
		tok, err := randomCode(8)
		if err != nil {
			return nil, err
		}
		batch = append(batch, store.Voucher{
			Code:              fmt.Sprintf("%s-%s", prefix, tok),
			PackageName:       req.PackageName,
			TimeLimitSecs:     req.TimeLimitSecs,
			QuotaBytes:        req.QuotaBytes,
			MikrotikRateLimit: req.MikrotikRateLimit,
			AmountIDR:         req.AmountIDR,
			Status:            "active",
		})
	}
	if err := st.InsertVouchers(ctx, batch); err != nil {
		return nil, err
	}
	return batch, nil
}

// RedeemVoucher marks a voucher redeemed and provisions/updates the hotspot subscriber.
func RedeemVoucher(ctx context.Context, st *store.Store, code, username string) (store.Voucher, store.Subscriber, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	username = strings.TrimSpace(username)
	if code == "" {
		return store.Voucher{}, store.Subscriber{}, errors.New("voucher code is required")
	}
	if username == "" {
		username = code
	}
	v, err := st.RedeemVoucher(ctx, code, username)
	if err != nil {
		return store.Voucher{}, store.Subscriber{}, err
	}
	upKbps, dlKbps := ParseRateLimitKbps(v.MikrotikRateLimit)
	exp := time.Now().UTC().Add(time.Duration(v.TimeLimitSecs) * time.Second).Format(time.RFC3339)
	sub, err := st.UpsertSubscriber(ctx, store.Subscriber{
		Username:          username,
		Password:          code,
		ConnectionType:    "hotspot",
		DownloadKbps:      dlKbps,
		UploadKbps:        upKbps,
		QuotaBytes:        v.QuotaBytes,
		QuotaResetCadence: "never",
		MaxConcurrency:    1,
		ExpiresAt:         exp,
		Status:            "active",
		BillingState:      "active",
	})
	return v, sub, err
}

// ValidRateLimit checks if value starts with valid rx/tx rate tokens (e.g. 5120k/10240k or 5M/10M).
func ValidRateLimit(value string) bool {
	up, dl := ParseRateLimitKbps(value)
	return up > 0 && dl > 0
}

// ParseRateLimitKbps extracts upload and download kbps from a RouterOS rate string.
func ParseRateLimitKbps(value string) (int64, int64) {
	parts := strings.Fields(strings.TrimSpace(value))
	if len(parts) == 0 {
		return 0, 0
	}
	pair := strings.Split(parts[0], "/")
	if len(pair) != 2 {
		return 0, 0
	}
	up := parseRateTokenKbps(pair[0])
	dl := parseRateTokenKbps(pair[1])
	return up, dl
}

func parseRateTokenKbps(tok string) int64 {
	tok = strings.TrimSpace(strings.ToLower(tok))
	if tok == "" {
		return 0
	}
	mult := int64(1)
	if strings.HasSuffix(tok, "g") {
		mult = 1_000_000
		tok = strings.TrimSuffix(tok, "g")
	} else if strings.HasSuffix(tok, "m") {
		mult = 1000
		tok = strings.TrimSuffix(tok, "m")
	} else if strings.HasSuffix(tok, "k") {
		mult = 1
		tok = strings.TrimSuffix(tok, "k")
	}
	n, err := strconv.ParseInt(tok, 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n * mult
}

func randomCode(length int) (string, error) {
	var b strings.Builder
	max := big.NewInt(int64(len(voucherAlphabet)))
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b.WriteByte(voucherAlphabet[n.Int64()])
	}
	return b.String(), nil
}
