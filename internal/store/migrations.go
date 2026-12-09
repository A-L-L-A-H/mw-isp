package store

import (
	"context"
	"fmt"
)

const sqliteSchema = `
CREATE TABLE IF NOT EXISTS nas_devices (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL,
	ip_address TEXT NOT NULL UNIQUE,
	secret TEXT NOT NULL,
	vendor TEXT NOT NULL DEFAULT 'mikrotik',
	coa_port INTEGER NOT NULL DEFAULT 3799,
	tower_id TEXT NOT NULL DEFAULT '',
	latency_ms INTEGER,
	last_health_check_at TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL DEFAULT (datetime('now')),
	updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS bandwidth_profiles (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	download_kbps INTEGER NOT NULL DEFAULT 20480,
	upload_kbps INTEGER NOT NULL DEFAULT 10240,
	burst_dl_kbps INTEGER NOT NULL DEFAULT 0,
	burst_ul_kbps INTEGER NOT NULL DEFAULT 0,
	thresh_dl_kbps INTEGER NOT NULL DEFAULT 0,
	thresh_ul_kbps INTEGER NOT NULL DEFAULT 0,
	burst_time_sec INTEGER NOT NULL DEFAULT 0,
	priority INTEGER NOT NULL DEFAULT 8,
	min_dl_kbps INTEGER NOT NULL DEFAULT 0,
	min_ul_kbps INTEGER NOT NULL DEFAULT 0,
	fup_quota_bytes INTEGER NOT NULL DEFAULT 0,
	fup_throttle_pct INTEGER NOT NULL DEFAULT 100,
	created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS subscribers (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password TEXT NOT NULL,
	profile_id INTEGER REFERENCES bandwidth_profiles(id) ON DELETE SET NULL,
	connection_type TEXT NOT NULL DEFAULT 'pppoe',
	framed_ip TEXT NOT NULL DEFAULT '',
	download_kbps INTEGER NOT NULL DEFAULT 20480,
	upload_kbps INTEGER NOT NULL DEFAULT 10240,
	quota_bytes INTEGER NOT NULL DEFAULT 0,
	quota_used_bytes INTEGER NOT NULL DEFAULT 0,
	quota_reset_cadence TEXT NOT NULL DEFAULT 'never',
	last_quota_reset_at TEXT NOT NULL DEFAULT (datetime('now')),
	max_concurrency INTEGER NOT NULL DEFAULT 1,
	expires_at TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'active',
	billing_state TEXT NOT NULL DEFAULT 'active',
	phone TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL DEFAULT (datetime('now')),
	updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS active_sessions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	session_id TEXT NOT NULL UNIQUE,
	username TEXT NOT NULL,
	nas_ip TEXT NOT NULL DEFAULT '',
	nas_port TEXT NOT NULL DEFAULT '',
	framed_ip TEXT NOT NULL DEFAULT '',
	calling_station_id TEXT NOT NULL DEFAULT '',
	acct_input_octets INTEGER NOT NULL DEFAULT 0,
	acct_output_octets INTEGER NOT NULL DEFAULT 0,
	acct_session_time INTEGER NOT NULL DEFAULT 0,
	quota_accumulated_octets INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'active',
	terminate_cause INTEGER NOT NULL DEFAULT 0,
	started_at TEXT NOT NULL DEFAULT (datetime('now')),
	updated_at TEXT NOT NULL DEFAULT (datetime('now')),
	stopped_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_active_sessions_user_status ON active_sessions(username, status);
CREATE TABLE IF NOT EXISTS session_audit (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	event_kind TEXT NOT NULL,
	username TEXT NOT NULL,
	nas_ip TEXT NOT NULL DEFAULT '',
	session_id TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL DEFAULT '',
	success INTEGER NOT NULL DEFAULT 0,
	detail TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS vouchers (
	code TEXT PRIMARY KEY,
	package_name TEXT NOT NULL DEFAULT 'hotspot',
	time_limit_secs INTEGER NOT NULL DEFAULT 3600,
	quota_bytes INTEGER NOT NULL DEFAULT 0,
	mikrotik_rate_limit TEXT NOT NULL DEFAULT '5120k/10240k',
	amount_idr INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'active',
	redeemed INTEGER NOT NULL DEFAULT 0,
	redeemed_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL DEFAULT (datetime('now')),
	redeemed_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS fttx_nodes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	serial_number TEXT NOT NULL UNIQUE,
	oui TEXT NOT NULL DEFAULT '',
	device_id TEXT NOT NULL DEFAULT '',
	product_class TEXT NOT NULL DEFAULT '',
	firmware_version TEXT NOT NULL DEFAULT '',
	optical_rx_dbm REAL,
	lan_ip TEXT NOT NULL DEFAULT '',
	wan_ip TEXT NOT NULL DEFAULT '',
	olt_name TEXT NOT NULL DEFAULT '',
	pon_port TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'online',
	last_inform_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS nas_outage_state (
	nas_ip TEXT PRIMARY KEY,
	tower_id TEXT NOT NULL DEFAULT '',
	down_since_epoch_secs INTEGER,
	incident_id TEXT NOT NULL DEFAULT '',
	notified INTEGER NOT NULL DEFAULT 0,
	updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS outage_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	incident_id TEXT NOT NULL,
	nas_ip TEXT NOT NULL,
	tower_id TEXT NOT NULL DEFAULT '',
	event_type TEXT NOT NULL,
	suppressed INTEGER NOT NULL DEFAULT 0,
	notified_subscribers INTEGER NOT NULL DEFAULT 0,
	message_rendered TEXT NOT NULL DEFAULT '',
	observed_at_epoch_secs INTEGER NOT NULL,
	created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS notification_templates (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	event_key TEXT NOT NULL,
	locale TEXT NOT NULL DEFAULT 'id',
	body TEXT NOT NULL,
	updated_at TEXT NOT NULL DEFAULT (datetime('now')),
	UNIQUE(event_key, locale)
);
`

func (s *Store) migrate(ctx context.Context) error {
	if !s.postgres {
		pragmas := []string{
			"PRAGMA journal_mode=WAL;",
			"PRAGMA foreign_keys=ON;",
			"PRAGMA busy_timeout=5000;",
		}
		for _, p := range pragmas {
			if _, err := s.db.ExecContext(ctx, p); err != nil {
				return fmt.Errorf("exec %s: %w", p, err)
			}
		}
	}
	if _, err := s.db.ExecContext(ctx, sqliteSchema); err != nil {
		return err
	}
	return s.seedDefaultTemplates(ctx)
}

func (s *Store) seedDefaultTemplates(ctx context.Context) error {
	defaults := []struct {
		key    string
		locale string
		body   string
	}{
		{
			key:    "outage_down",
			locale: "id",
			body:   "[GANGGUAN JARINGAN] Koneksi pada titik {tower_label} ({nas_ip}) terdeteksi terputus (insiden {incident_id}). Tim teknis sedang menangani.",
		},
		{
			key:    "outage_recovery",
			locale: "id",
			body:   "[LAYANAN PULIH] Koneksi jaringan pada titik {tower_label} ({nas_ip}) untuk insiden {incident_id} telah pulih dan normal kembali.",
		},
		{
			key:    "outage_down",
			locale: "en",
			body:   "[NETWORK OUTAGE] Link down detected at {tower_label} ({nas_ip}) for incident {incident_id}. Engineering team is investigating.",
		},
		{
			key:    "outage_recovery",
			locale: "en",
			body:   "[SERVICE RESTORED] Connectivity at {tower_label} ({nas_ip}) for incident {incident_id} has recovered.",
		},
	}
	for _, d := range defaults {
		q := s.q("INSERT INTO notification_templates (event_key, locale, body) VALUES (?, ?, ?) ON CONFLICT(event_key, locale) DO NOTHING")
		if _, err := s.db.ExecContext(ctx, q, d.key, d.locale, d.body); err != nil {
			return err
		}
	}
	return nil
}
