package store

import (
	"context"
	"database/sql"
	"errors"
)

func (s *Store) UpsertNAS(ctx context.Context, n NasDevice) (NasDevice, error) {
	if n.Vendor == "" {
		n.Vendor = "mikrotik"
	}
	if n.CoAPort <= 0 {
		n.CoAPort = 3799
	}
	en := 0
	if n.Enabled {
		en = 1
	}
	q := s.q(`INSERT INTO nas_devices (name, ip_address, secret, vendor, coa_port, tower_id, enabled)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ip_address) DO UPDATE SET
			name=excluded.name, secret=excluded.secret, vendor=excluded.vendor,
			coa_port=excluded.coa_port, tower_id=excluded.tower_id, enabled=excluded.enabled,
			updated_at=datetime('now')`)
	if _, err := s.db.ExecContext(ctx, q, n.Name, n.IPAddress, n.Secret, n.Vendor, n.CoAPort, n.TowerID, en); err != nil {
		return NasDevice{}, err
	}
	return s.GetNASByIP(ctx, n.IPAddress)
}

func (s *Store) GetNASByIP(ctx context.Context, ip string) (NasDevice, error) {
	q := s.q(`SELECT id, name, ip_address, secret, vendor, coa_port, tower_id, latency_ms, last_health_check_at, enabled, created_at
		FROM nas_devices WHERE ip_address = ?`)
	var n NasDevice
	var en int
	err := s.db.QueryRowContext(ctx, q, ip).Scan(
		&n.ID, &n.Name, &n.IPAddress, &n.Secret, &n.Vendor, &n.CoAPort,
		&n.TowerID, &n.LatencyMS, &n.LastHealthCheck, &en, &n.CreatedAt,
	)
	n.Enabled = en == 1
	return n, err
}

func (s *Store) ListNAS(ctx context.Context) ([]NasDevice, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, ip_address, vendor, coa_port, tower_id, latency_ms, last_health_check_at, enabled, created_at FROM nas_devices ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]NasDevice, 0)
	for rows.Next() {
		var n NasDevice
		var en int
		if err := rows.Scan(&n.ID, &n.Name, &n.IPAddress, &n.Vendor, &n.CoAPort, &n.TowerID, &n.LatencyMS, &n.LastHealthCheck, &en, &n.CreatedAt); err != nil {
			return nil, err
		}
		n.Enabled = en == 1
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) DeleteNAS(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, s.q(`DELETE FROM nas_devices WHERE id = ?`), id)
	return err
}

func (s *Store) UpsertProfile(ctx context.Context, p BandwidthProfile) (BandwidthProfile, error) {
	if p.Priority < 1 || p.Priority > 8 {
		p.Priority = 8
	}
	q := s.q(`INSERT INTO bandwidth_profiles (name, download_kbps, upload_kbps, burst_dl_kbps, burst_ul_kbps, thresh_dl_kbps, thresh_ul_kbps, burst_time_sec, priority, min_dl_kbps, min_ul_kbps, fup_quota_bytes, fup_throttle_pct)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			download_kbps=excluded.download_kbps, upload_kbps=excluded.upload_kbps,
			burst_dl_kbps=excluded.burst_dl_kbps, burst_ul_kbps=excluded.burst_ul_kbps,
			thresh_dl_kbps=excluded.thresh_dl_kbps, thresh_ul_kbps=excluded.thresh_ul_kbps,
			burst_time_sec=excluded.burst_time_sec, priority=excluded.priority,
			min_dl_kbps=excluded.min_dl_kbps, min_ul_kbps=excluded.min_ul_kbps,
			fup_quota_bytes=excluded.fup_quota_bytes, fup_throttle_pct=excluded.fup_throttle_pct`)
	if _, err := s.db.ExecContext(ctx, q, p.Name, p.DownloadKbps, p.UploadKbps, p.BurstDLKbps, p.BurstULKbps,
		p.ThreshDLKbps, p.ThreshULKbps, p.BurstTimeSec, p.Priority, p.MinDLKbps, p.MinULKbps, p.FupQuotaBytes, p.FupThrottlePct); err != nil {
		return BandwidthProfile{}, err
	}
	return s.GetProfileByName(ctx, p.Name)
}

func (s *Store) GetProfileByName(ctx context.Context, name string) (BandwidthProfile, error) {
	return s.scanProfile(s.db.QueryRowContext(ctx, s.q(`SELECT id, name, download_kbps, upload_kbps, burst_dl_kbps, burst_ul_kbps, thresh_dl_kbps, thresh_ul_kbps, burst_time_sec, priority, min_dl_kbps, min_ul_kbps, fup_quota_bytes, fup_throttle_pct, created_at FROM bandwidth_profiles WHERE name = ?`), name))
}

func (s *Store) GetProfileByID(ctx context.Context, id int64) (BandwidthProfile, error) {
	return s.scanProfile(s.db.QueryRowContext(ctx, s.q(`SELECT id, name, download_kbps, upload_kbps, burst_dl_kbps, burst_ul_kbps, thresh_dl_kbps, thresh_ul_kbps, burst_time_sec, priority, min_dl_kbps, min_ul_kbps, fup_quota_bytes, fup_throttle_pct, created_at FROM bandwidth_profiles WHERE id = ?`), id))
}

func (s *Store) scanProfile(row *sql.Row) (BandwidthProfile, error) {
	var p BandwidthProfile
	err := row.Scan(&p.ID, &p.Name, &p.DownloadKbps, &p.UploadKbps, &p.BurstDLKbps, &p.BurstULKbps,
		&p.ThreshDLKbps, &p.ThreshULKbps, &p.BurstTimeSec, &p.Priority, &p.MinDLKbps, &p.MinULKbps,
		&p.FupQuotaBytes, &p.FupThrottlePct, &p.CreatedAt)
	return p, err
}

func (s *Store) ListProfiles(ctx context.Context) ([]BandwidthProfile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, download_kbps, upload_kbps, burst_dl_kbps, burst_ul_kbps, thresh_dl_kbps, thresh_ul_kbps, burst_time_sec, priority, min_dl_kbps, min_ul_kbps, fup_quota_bytes, fup_throttle_pct, created_at FROM bandwidth_profiles ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]BandwidthProfile, 0)
	for rows.Next() {
		var p BandwidthProfile
		if err := rows.Scan(&p.ID, &p.Name, &p.DownloadKbps, &p.UploadKbps, &p.BurstDLKbps, &p.BurstULKbps,
			&p.ThreshDLKbps, &p.ThreshULKbps, &p.BurstTimeSec, &p.Priority, &p.MinDLKbps, &p.MinULKbps,
			&p.FupQuotaBytes, &p.FupThrottlePct, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DeleteProfile(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, s.q(`DELETE FROM bandwidth_profiles WHERE id = ?`), id)
	return err
}

func (s *Store) UpsertSubscriber(ctx context.Context, sub Subscriber) (Subscriber, error) {
	if sub.ConnectionType == "" {
		sub.ConnectionType = "pppoe"
	}
	if sub.DownloadKbps <= 0 {
		sub.DownloadKbps = 20480
	}
	if sub.UploadKbps <= 0 {
		sub.UploadKbps = 10240
	}
	if sub.QuotaResetCadence == "" {
		sub.QuotaResetCadence = "never"
	}
	if sub.MaxConcurrency <= 0 {
		sub.MaxConcurrency = 1
	}
	if sub.Status == "" {
		sub.Status = "active"
	}
	if sub.BillingState == "" {
		sub.BillingState = "active"
	}
	q := s.q(`INSERT INTO subscribers (username, password, profile_id, connection_type, framed_ip, download_kbps, upload_kbps, quota_bytes, quota_used_bytes, quota_reset_cadence, max_concurrency, expires_at, status, billing_state, phone)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(username) DO UPDATE SET
			password=CASE WHEN excluded.password='' THEN subscribers.password ELSE excluded.password END,
			profile_id=excluded.profile_id, connection_type=excluded.connection_type, framed_ip=excluded.framed_ip,
			download_kbps=excluded.download_kbps, upload_kbps=excluded.upload_kbps, quota_bytes=excluded.quota_bytes,
			quota_reset_cadence=excluded.quota_reset_cadence, max_concurrency=excluded.max_concurrency,
			expires_at=excluded.expires_at, status=excluded.status, billing_state=excluded.billing_state,
			phone=excluded.phone, updated_at=datetime('now')`)
	if _, err := s.db.ExecContext(ctx, q, sub.Username, sub.Password, sub.ProfileID, sub.ConnectionType,
		sub.FramedIP, sub.DownloadKbps, sub.UploadKbps, sub.QuotaBytes, sub.QuotaUsedBytes,
		sub.QuotaResetCadence, sub.MaxConcurrency, sub.ExpiresAt, sub.Status, sub.BillingState, sub.Phone); err != nil {
		return Subscriber{}, err
	}
	return s.GetSubscriberByUsername(ctx, sub.Username)
}

func (s *Store) GetSubscriberByUsername(ctx context.Context, username string) (Subscriber, error) {
	q := s.q(`SELECT id, username, password, profile_id, connection_type, framed_ip, download_kbps, upload_kbps, quota_bytes, quota_used_bytes, quota_reset_cadence, max_concurrency, expires_at, status, billing_state, phone, created_at FROM subscribers WHERE username = ?`)
	var sub Subscriber
	err := s.db.QueryRowContext(ctx, q, username).Scan(
		&sub.ID, &sub.Username, &sub.Password, &sub.ProfileID, &sub.ConnectionType, &sub.FramedIP,
		&sub.DownloadKbps, &sub.UploadKbps, &sub.QuotaBytes, &sub.QuotaUsedBytes, &sub.QuotaResetCadence,
		&sub.MaxConcurrency, &sub.ExpiresAt, &sub.Status, &sub.BillingState, &sub.Phone, &sub.CreatedAt,
	)
	return sub, err
}

func (s *Store) ListSubscribers(ctx context.Context) ([]Subscriber, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, username, profile_id, connection_type, framed_ip, download_kbps, upload_kbps, quota_bytes, quota_used_bytes, quota_reset_cadence, max_concurrency, expires_at, status, billing_state, phone, created_at FROM subscribers ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Subscriber, 0)
	for rows.Next() {
		var sub Subscriber
		if err := rows.Scan(&sub.ID, &sub.Username, &sub.ProfileID, &sub.ConnectionType, &sub.FramedIP,
			&sub.DownloadKbps, &sub.UploadKbps, &sub.QuotaBytes, &sub.QuotaUsedBytes, &sub.QuotaResetCadence,
			&sub.MaxConcurrency, &sub.ExpiresAt, &sub.Status, &sub.BillingState, &sub.Phone, &sub.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSubscriber(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, s.q(`DELETE FROM subscribers WHERE id = ?`), id)
	return err
}

func (s *Store) UpdateSubscriberStatus(ctx context.Context, username, status, billingState string) error {
	_, err := s.db.ExecContext(ctx, s.q(`UPDATE subscribers SET status=?, billing_state=?, updated_at=datetime('now') WHERE username=?`), status, billingState, username)
	return err
}

func (s *Store) CountActiveSessionsForUser(ctx context.Context, username string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM active_sessions WHERE username = ? AND status = 'active'`), username).Scan(&n)
	return n, err
}

func (s *Store) RecordAudit(ctx context.Context, a SessionAudit) error {
	ok := 0
	if a.Success {
		ok = 1
	}
	q := s.q(`INSERT INTO session_audit (event_kind, username, nas_ip, session_id, action, success, detail) VALUES (?, ?, ?, ?, ?, ?, ?)`)
	_, err := s.db.ExecContext(ctx, q, a.EventKind, a.Username, a.NasIP, a.SessionID, a.Action, ok, a.Detail)
	return err
}

func (s *Store) ListAudit(ctx context.Context, limit int) ([]SessionAudit, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT id, event_kind, username, nas_ip, session_id, action, success, detail, created_at FROM session_audit ORDER BY id DESC LIMIT ?`), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SessionAudit, 0)
	for rows.Next() {
		var a SessionAudit
		var ok int
		if err := rows.Scan(&a.ID, &a.EventKind, &a.Username, &a.NasIP, &a.SessionID, &a.Action, &ok, &a.Detail, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.Success = ok == 1
		out = append(out, a)
	}
	return out, rows.Err()
}

var ErrNotFound = errors.New("record not found")
