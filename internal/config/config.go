package config

import (
	"os"
	"strconv"
	"time"
)

// Config holds runtime configuration for the mw-isp server.
type Config struct {
	HTTPAddr          string
	RadiusAuthAddr    string
	RadiusAcctAddr    string
	RadSecAddr        string
	RadSecCertFile    string
	RadSecKeyFile     string
	RadSecCAFile      string
	DBDSN             string
	WebhookURL        string
	WebhookSecret     string
	OIDCIssuer        string
	AdminToken        string
	DefaultCoAPort    int
	CaptivePortalURL  string
	OutageDebounceSec int64
	ShutdownTimeout   time.Duration
}

// Load reads configuration from MW_ISP_* environment variables with defaults.
func Load() Config {
	return Config{
		HTTPAddr:          envOr("MW_ISP_HTTP_ADDR", ":1816"),
		RadiusAuthAddr:    envOr("MW_ISP_RADIUS_AUTH_ADDR", ":1812"),
		RadiusAcctAddr:    envOr("MW_ISP_RADIUS_ACCT_ADDR", ":1813"),
		RadSecAddr:        envOr("MW_ISP_RADSEC_ADDR", ""),
		RadSecCertFile:    envOr("MW_ISP_RADSEC_CERT", ""),
		RadSecKeyFile:     envOr("MW_ISP_RADSEC_KEY", ""),
		RadSecCAFile:      envOr("MW_ISP_RADSEC_CA", ""),
		DBDSN:             envOr("MW_ISP_DB_DSN", "file:mw-isp.db"),
		WebhookURL:        envOr("MW_ISP_WEBHOOK_URL", ""),
		WebhookSecret:     envOr("MW_ISP_WEBHOOK_SECRET", ""),
		OIDCIssuer:        envOr("MW_ISP_OIDC_ISSUER", ""),
		AdminToken:        envOr("MW_ISP_ADMIN_TOKEN", ""),
		DefaultCoAPort:    envInt("MW_ISP_COA_PORT", 3799),
		CaptivePortalURL:  envOr("MW_ISP_CAPTIVE_PORTAL_URL", "https://portal.e-isp.id/isolir"),
		OutageDebounceSec: int64(envInt("MW_ISP_OUTAGE_DEBOUNCE_SECS", 60)),
		ShutdownTimeout:   10 * time.Second,
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}
