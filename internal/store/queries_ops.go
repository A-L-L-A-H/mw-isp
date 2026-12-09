package store

import (
	"context"
	"database/sql"
)

// UpsertAccountingSession updates session counters and applies delta quota safely.
// Returns (quotaExceeded, activeSession, error).
func (s *Store) UpsertAccountingSession(ctx context.Context, sess ActiveSession) (bool, ActiveSession, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, ActiveSession{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var prevAccum int64
	err = tx.QueryRowContext(ctx, s.q(`SELECT quota_accumulated_octets FROM active_sessions WHERE session_id = ?`), sess.SessionID).Scan(&prevAccum)
	if err != nil && err != sql.ErrNoRows {
		return false, ActiveSession{}, err
	}

	totalOctets := sess.AcctInputOctets + sess.AcctOutputOctets
	delta := totalOctets - prevAccum
	if delta < 0 {
		delta = 0
	}
	newAccum := prevAccum + delta

	stoppedAt := ""
	if sess.Status == "stopped" {
		stoppedAt = "now"
	}
	q := s.q(`INSERT INTO active_sessions (session_id, username, nas_ip, nas_port, framed_ip, calling_station_id, acct_input_octets, acct_output_octets, acct_session_time, quota_accumulated_octets, status, terminate_cause, stopped_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CASE WHEN ?='now' THEN datetime('now') ELSE '' END)
		ON CONFLICT(session_id) DO UPDATE SET
			nas_ip=excluded.nas_ip, framed_ip=CASE WHEN excluded.framed_ip='' THEN active_sessions.framed_ip ELSE excluded.framed_ip END,
			acct_input_octets=excluded.acct_input_octets, acct_output_octets=excluded.acct_output_octets,
			acct_session_time=excluded.acct_session_time, quota_accumulated_octets=excluded.quota_accumulated_octets,
			status=excluded.status, terminate_cause=excluded.terminate_cause,
			updated_at=datetime('now'),
			stopped_at=CASE WHEN excluded.status='stopped' THEN datetime('now') ELSE active_sessions.stopped_at END`)
	if _, err := tx.ExecContext(ctx, q, sess.SessionID, sess.Username, sess.NasIP, sess.NasPort,
		sess.FramedIP, sess.CallingStationID, sess.AcctInputOctets, sess.AcctOutputOctets,
		sess.AcctSessionTime, newAccum, sess.Status, sess.TerminateCause, stoppedAt); err != nil {
		return false, ActiveSession{}, err
	}

	exceeded := false
	if delta > 0 {
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE subscribers SET quota_used_bytes = quota_used_bytes + ?, updated_at = datetime('now') WHERE username = ?`), delta, sess.Username); err != nil {
			return false, ActiveSession{}, err
		}
	}
	var qLimit, qUsed int64
	if err := tx.QueryRowContext(ctx, s.q(`SELECT quota_bytes, quota_used_bytes FROM subscribers WHERE username = ?`), sess.Username).Scan(&qLimit, &qUsed); err == nil {
		if qLimit > 0 && qUsed >= qLimit {
			exceeded = true
		}
	}
	if err := tx.Commit(); err != nil {
		return false, ActiveSession{}, err
	}
	out, err := s.GetSessionByID(ctx, sess.SessionID)
	return exceeded, out, err
}

func (s *Store) GetSessionByID(ctx context.Context, sessionID string) (ActiveSession, error) {
	q := s.q(`SELECT id, session_id, username, nas_ip, nas_port, framed_ip, calling_station_id, acct_input_octets, acct_output_octets, acct_session_time, quota_accumulated_octets, status, terminate_cause, started_at, updated_at, stopped_at FROM active_sessions WHERE session_id = ?`)
	var a ActiveSession
	err := s.db.QueryRowContext(ctx, q, sessionID).Scan(
		&a.ID, &a.SessionID, &a.Username, &a.NasIP, &a.NasPort, &a.FramedIP, &a.CallingStationID,
		&a.AcctInputOctets, &a.AcctOutputOctets, &a.AcctSessionTime, &a.QuotaAccumulatedOctets,
		&a.Status, &a.TerminateCause, &a.StartedAt, &a.UpdatedAt, &a.StoppedAt,
	)
	return a, err
}

func (s *Store) ListSessions(ctx context.Context, status string) ([]ActiveSession, error) {
	query := `SELECT id, session_id, username, nas_ip, nas_port, framed_ip, calling_station_id, acct_input_octets, acct_output_octets, acct_session_time, quota_accumulated_octets, status, terminate_cause, started_at, updated_at, stopped_at FROM active_sessions`
	var rows *sql.Rows
	var err error
	if status != "" {
		rows, err = s.db.QueryContext(ctx, s.q(query+` WHERE status = ? ORDER BY id DESC LIMIT 200`), status)
	} else {
		rows, err = s.db.QueryContext(ctx, query+` ORDER BY id DESC LIMIT 200`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ActiveSession, 0)
	for rows.Next() {
		var a ActiveSession
		if err := rows.Scan(&a.ID, &a.SessionID, &a.Username, &a.NasIP, &a.NasPort, &a.FramedIP, &a.CallingStationID,
			&a.AcctInputOctets, &a.AcctOutputOctets, &a.AcctSessionTime, &a.QuotaAccumulatedOctets,
			&a.Status, &a.TerminateCause, &a.StartedAt, &a.UpdatedAt, &a.StoppedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) MarkSessionDisconnected(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(ctx, s.q(`UPDATE active_sessions SET status='stopped', terminate_cause=6, stopped_at=datetime('now'), updated_at=datetime('now') WHERE session_id = ?`), sessionID)
	return err
}

func (s *Store) InsertVouchers(ctx context.Context, list []Voucher) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	q := s.q(`INSERT INTO vouchers (code, package_name, time_limit_secs, quota_bytes, mikrotik_rate_limit, amount_idr, status) VALUES (?, ?, ?, ?, ?, ?, 'active')`)
	for _, v := range list {
		if _, err := tx.ExecContext(ctx, q, v.Code, v.PackageName, v.TimeLimitSecs, v.QuotaBytes, v.MikrotikRateLimit, v.AmountIDR); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListVouchers(ctx context.Context) ([]Voucher, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT code, package_name, time_limit_secs, quota_bytes, mikrotik_rate_limit, amount_idr, status, redeemed, redeemed_by, created_at, redeemed_at FROM vouchers ORDER BY created_at DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Voucher, 0)
	for rows.Next() {
		var v Voucher
		var red int
		if err := rows.Scan(&v.Code, &v.PackageName, &v.TimeLimitSecs, &v.QuotaBytes, &v.MikrotikRateLimit, &v.AmountIDR, &v.Status, &red, &v.RedeemedBy, &v.CreatedAt, &v.RedeemedAt); err != nil {
			return nil, err
		}
		v.Redeemed = red == 1
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) RedeemVoucher(ctx context.Context, code, username string) (Voucher, error) {
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE vouchers SET redeemed=1, status='redeemed', redeemed_by=?, redeemed_at=datetime('now') WHERE code=? AND redeemed=0`), username, code)
	if err != nil {
		return Voucher{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return Voucher{}, ErrNotFound
	}
	var v Voucher
	var red int
	err = s.db.QueryRowContext(ctx, s.q(`SELECT code, package_name, time_limit_secs, quota_bytes, mikrotik_rate_limit, amount_idr, status, redeemed, redeemed_by, created_at, redeemed_at FROM vouchers WHERE code=?`), code).
		Scan(&v.Code, &v.PackageName, &v.TimeLimitSecs, &v.QuotaBytes, &v.MikrotikRateLimit, &v.AmountIDR, &v.Status, &red, &v.RedeemedBy, &v.CreatedAt, &v.RedeemedAt)
	v.Redeemed = red == 1
	return v, err
}

func (s *Store) UpsertFttxNode(ctx context.Context, n FttxNode) (FttxNode, error) {
	if n.Status == "" {
		n.Status = "online"
	}
	q := s.q(`INSERT INTO fttx_nodes (serial_number, oui, device_id, product_class, firmware_version, optical_rx_dbm, lan_ip, wan_ip, olt_name, pon_port, status, last_inform_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
		ON CONFLICT(serial_number) DO UPDATE SET
			oui=excluded.oui, device_id=excluded.device_id, product_class=excluded.product_class,
			firmware_version=excluded.firmware_version, optical_rx_dbm=excluded.optical_rx_dbm,
			lan_ip=excluded.lan_ip, wan_ip=excluded.wan_ip, olt_name=CASE WHEN excluded.olt_name='' THEN fttx_nodes.olt_name ELSE excluded.olt_name END,
			pon_port=CASE WHEN excluded.pon_port='' THEN fttx_nodes.pon_port ELSE excluded.pon_port END,
			status=excluded.status, last_inform_at=datetime('now')`)
	if _, err := s.db.ExecContext(ctx, q, n.SerialNumber, n.OUI, n.DeviceID, n.ProductClass, n.FirmwareVersion, n.OpticalRxDbm, n.LanIP, n.WanIP, n.OltName, n.PonPort, n.Status); err != nil {
		return FttxNode{}, err
	}
	var out FttxNode
	err := s.db.QueryRowContext(ctx, s.q(`SELECT id, serial_number, oui, device_id, product_class, firmware_version, optical_rx_dbm, lan_ip, wan_ip, olt_name, pon_port, status, last_inform_at FROM fttx_nodes WHERE serial_number = ?`), n.SerialNumber).
		Scan(&out.ID, &out.SerialNumber, &out.OUI, &out.DeviceID, &out.ProductClass, &out.FirmwareVersion, &out.OpticalRxDbm, &out.LanIP, &out.WanIP, &out.OltName, &out.PonPort, &out.Status, &out.LastInformAt)
	return out, err
}

func (s *Store) ListFttxNodes(ctx context.Context) ([]FttxNode, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, serial_number, oui, device_id, product_class, firmware_version, optical_rx_dbm, lan_ip, wan_ip, olt_name, pon_port, status, last_inform_at FROM fttx_nodes ORDER BY last_inform_at DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]FttxNode, 0)
	for rows.Next() {
		var n FttxNode
		if err := rows.Scan(&n.ID, &n.SerialNumber, &n.OUI, &n.DeviceID, &n.ProductClass, &n.FirmwareVersion, &n.OpticalRxDbm, &n.LanIP, &n.WanIP, &n.OltName, &n.PonPort, &n.Status, &n.LastInformAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}
