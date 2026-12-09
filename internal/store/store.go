package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

// Store provides durable persistence over SQLite (WAL) or PostgreSQL.
type Store struct {
	db       *sql.DB
	postgres bool
}

// Open initializes the database pool, configures WAL for SQLite, and runs migrations.
func Open(ctx context.Context, dsn string) (*Store, error) {
	driver := "sqlite"
	isPG := strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://")
	if isPG {
		driver = "pgx"
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	if !isPG {
		// SQLite allows one writer; capping open conns avoids SQLITE_BUSY under race tests.
		db.SetMaxOpenConns(1)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping db: %w", err)
	}
	s := &Store{db: db, postgres: isPG}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate db: %w", err)
	}
	return s, nil
}

// Close releases database resources.
func (s *Store) Close() error {
	return s.db.Close()
}

// Ping verifies database connectivity.
func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) q(query string) string {
	if !s.postgres {
		return query
	}
	var b strings.Builder
	idx := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			fmt.Fprintf(&b, "$%d", idx)
			idx++
		} else {
			b.WriteByte(query[i])
		}
	}
	return b.String()
}

// NasDevice represents a RADIUS NAS / router client.
type NasDevice struct {
	ID              int64   `json:"id"`
	Name            string  `json:"name"`
	IPAddress       string  `json:"ip_address"`
	Secret          string  `json:"secret,omitempty"`
	Vendor          string  `json:"vendor"`
	CoAPort         int     `json:"coa_port"`
	TowerID         string  `json:"tower_id"`
	LatencyMS       *int64  `json:"latency_ms,omitempty"`
	LastHealthCheck string  `json:"last_health_check_at,omitempty"`
	Enabled         bool    `json:"enabled"`
	CreatedAt       string  `json:"created_at"`
}

// BandwidthProfile defines reusable QoS & FUP settings.
type BandwidthProfile struct {
	ID               int64  `json:"id"`
	Name             string `json:"name"`
	DownloadKbps     int64  `json:"download_kbps"`
	UploadKbps       int64  `json:"upload_kbps"`
	BurstDLKbps      int64  `json:"burst_dl_kbps"`
	BurstULKbps      int64  `json:"burst_ul_kbps"`
	ThreshDLKbps     int64  `json:"thresh_dl_kbps"`
	ThreshULKbps     int64  `json:"thresh_ul_kbps"`
	BurstTimeSec     int64  `json:"burst_time_sec"`
	Priority         int    `json:"priority"`
	MinDLKbps        int64  `json:"min_dl_kbps"`
	MinULKbps        int64  `json:"min_ul_kbps"`
	FupQuotaBytes    int64  `json:"fup_quota_bytes"`
	FupThrottlePct   int    `json:"fup_throttle_pct"`
	CreatedAt        string `json:"created_at"`
}

// Subscriber represents an ISP PPPoE/Hotspot user.
type Subscriber struct {
	ID                int64  `json:"id"`
	Username          string `json:"username"`
	Password          string `json:"password,omitempty"`
	ProfileID         *int64 `json:"profile_id,omitempty"`
	ConnectionType    string `json:"connection_type"`
	FramedIP          string `json:"framed_ip,omitempty"`
	DownloadKbps      int64  `json:"download_kbps"`
	UploadKbps        int64  `json:"upload_kbps"`
	QuotaBytes        int64  `json:"quota_bytes"`
	QuotaUsedBytes    int64  `json:"quota_used_bytes"`
	QuotaResetCadence string `json:"quota_reset_cadence"`
	MaxConcurrency    int    `json:"max_concurrency"`
	ExpiresAt         string `json:"expires_at,omitempty"`
	Status            string `json:"status"`
	BillingState      string `json:"billing_state"`
	Phone             string `json:"phone,omitempty"`
	CreatedAt         string `json:"created_at"`
}

// ActiveSession represents an accounting session.
type ActiveSession struct {
	ID                     int64  `json:"id"`
	SessionID              string `json:"session_id"`
	Username               string `json:"username"`
	NasIP                  string `json:"nas_ip"`
	NasPort                string `json:"nas_port,omitempty"`
	FramedIP               string `json:"framed_ip,omitempty"`
	CallingStationID       string `json:"calling_station_id,omitempty"`
	AcctInputOctets        int64  `json:"acct_input_octets"`
	AcctOutputOctets       int64  `json:"acct_output_octets"`
	AcctSessionTime        int64  `json:"acct_session_time"`
	QuotaAccumulatedOctets int64  `json:"quota_accumulated_octets"`
	Status                 string `json:"status"`
	TerminateCause         int    `json:"terminate_cause,omitempty"`
	StartedAt              string `json:"started_at"`
	UpdatedAt              string `json:"updated_at"`
	StoppedAt              string `json:"stopped_at,omitempty"`
}

// SessionAudit records auth, accounting, and CoA events.
type SessionAudit struct {
	ID        int64  `json:"id"`
	EventKind string `json:"event_kind"`
	Username  string `json:"username"`
	NasIP     string `json:"nas_ip"`
	SessionID string `json:"session_id,omitempty"`
	Action    string `json:"action"`
	Success   bool   `json:"success"`
	Detail    string `json:"detail,omitempty"`
	CreatedAt string `json:"created_at"`
}

// Voucher represents a prepaid hotspot voucher.
type Voucher struct {
	Code              string `json:"code"`
	PackageName       string `json:"package_name"`
	TimeLimitSecs     int64  `json:"time_limit_secs"`
	QuotaBytes        int64  `json:"quota_bytes"`
	MikrotikRateLimit string `json:"mikrotik_rate_limit"`
	AmountIDR         int64  `json:"amount_idr"`
	Status            string `json:"status"`
	Redeemed          bool   `json:"redeemed"`
	RedeemedBy        string `json:"redeemed_by,omitempty"`
	CreatedAt         string `json:"created_at"`
	RedeemedAt        string `json:"redeemed_at,omitempty"`
}

// FttxNode represents a TR-069/GPON CPE telemetry node.
type FttxNode struct {
	ID              int64    `json:"id"`
	SerialNumber    string   `json:"serial_number"`
	OUI             string   `json:"oui"`
	DeviceID        string   `json:"device_id,omitempty"`
	ProductClass    string   `json:"product_class,omitempty"`
	FirmwareVersion string   `json:"firmware_version,omitempty"`
	OpticalRxDbm    *float64 `json:"optical_rx_dbm,omitempty"`
	LanIP           string   `json:"lan_ip,omitempty"`
	WanIP           string   `json:"wan_ip,omitempty"`
	OltName         string   `json:"olt_name,omitempty"`
	PonPort         string   `json:"pon_port,omitempty"`
	Status          string   `json:"status"`
	LastInformAt    string   `json:"last_inform_at"`
}

// OutageEvent records hysteresis-filtered NAS link outage & recovery events.
type OutageEvent struct {
	ID                   int64  `json:"id"`
	IncidentID           string `json:"incident_id"`
	NasIP                string `json:"nas_ip"`
	TowerID              string `json:"tower_id,omitempty"`
	EventType            string `json:"event_type"`
	Suppressed           bool   `json:"suppressed"`
	NotifiedSubscribers  int    `json:"notified_subscribers"`
	MessageRendered      string `json:"message_rendered"`
	ObservedAtEpochSecs  int64  `json:"observed_at_epoch_secs"`
	CreatedAt            string `json:"created_at"`
}

// NotificationTemplate stores tenant-configurable outage/billing copy.
type NotificationTemplate struct {
	ID        int64  `json:"id"`
	EventKey  string `json:"event_key"`
	Locale    string `json:"locale"`
	Body      string `json:"body"`
	UpdatedAt string `json:"updated_at"`
}

// OpsSummary captures live NOC metrics for /api/v1/ops/summary.
type OpsSummary struct {
	NasTotal          int   `json:"nas_total"`
	NasEnabled        int   `json:"nas_enabled"`
	ProfileTotal      int   `json:"profile_total"`
	SubscriberTotal   int   `json:"subscriber_total"`
	SubscriberActive  int   `json:"subscriber_active"`
	ActiveSessions    int   `json:"active_sessions"`
	VouchersAvailable int   `json:"vouchers_available"`
	VouchersRedeemed  int   `json:"vouchers_redeemed"`
	FttxNodes         int   `json:"fttx_nodes"`
	FttxAlarming      int   `json:"fttx_alarming"`
	ActiveOutages     int   `json:"active_outages"`
	TotalOctetsIn     int64 `json:"total_octets_in"`
	TotalOctetsOut    int64 `json:"total_octets_out"`
}
