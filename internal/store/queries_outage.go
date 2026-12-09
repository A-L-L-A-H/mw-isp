package store

import (
	"context"
	"database/sql"
)

// NasOutageState tracks hysteresis state for a single NAS IP.
type NasOutageState struct {
	NasIP              string
	TowerID            string
	DownSinceEpochSecs *int64
	IncidentID         string
	Notified           bool
}

func (s *Store) GetNasOutageState(ctx context.Context, nasIP string) (NasOutageState, bool, error) {
	var st NasOutageState
	var notified int
	err := s.db.QueryRowContext(ctx, s.q(`SELECT nas_ip, tower_id, down_since_epoch_secs, incident_id, notified FROM nas_outage_state WHERE nas_ip = ?`), nasIP).
		Scan(&st.NasIP, &st.TowerID, &st.DownSinceEpochSecs, &st.IncidentID, &notified)
	if err == sql.ErrNoRows {
		return NasOutageState{}, false, nil
	}
	if err != nil {
		return NasOutageState{}, false, err
	}
	st.Notified = notified == 1
	return st, true, nil
}

func (s *Store) UpsertNasOutageState(ctx context.Context, st NasOutageState) error {
	notified := 0
	if st.Notified {
		notified = 1
	}
	q := s.q(`INSERT INTO nas_outage_state (nas_ip, tower_id, down_since_epoch_secs, incident_id, notified, updated_at)
		VALUES (?, ?, ?, ?, ?, datetime('now'))
		ON CONFLICT(nas_ip) DO UPDATE SET
			tower_id=excluded.tower_id, down_since_epoch_secs=excluded.down_since_epoch_secs,
			incident_id=excluded.incident_id, notified=excluded.notified, updated_at=datetime('now')`)
	_, err := s.db.ExecContext(ctx, q, st.NasIP, st.TowerID, st.DownSinceEpochSecs, st.IncidentID, notified)
	return err
}

func (s *Store) RecordOutageEvent(ctx context.Context, ev OutageEvent) (OutageEvent, error) {
	sup := 0
	if ev.Suppressed {
		sup = 1
	}
	q := s.q(`INSERT INTO outage_events (incident_id, nas_ip, tower_id, event_type, suppressed, notified_subscribers, message_rendered, observed_at_epoch_secs)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
	res, err := s.db.ExecContext(ctx, q, ev.IncidentID, ev.NasIP, ev.TowerID, ev.EventType, sup, ev.NotifiedSubscribers, ev.MessageRendered, ev.ObservedAtEpochSecs)
	if err != nil {
		return OutageEvent{}, err
	}
	id, _ := res.LastInsertId()
	ev.ID = id
	return ev, nil
}

func (s *Store) ListOutageEvents(ctx context.Context) ([]OutageEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, incident_id, nas_ip, tower_id, event_type, suppressed, notified_subscribers, message_rendered, observed_at_epoch_secs, created_at FROM outage_events ORDER BY id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]OutageEvent, 0)
	for rows.Next() {
		var ev OutageEvent
		var sup int
		if err := rows.Scan(&ev.ID, &ev.IncidentID, &ev.NasIP, &ev.TowerID, &ev.EventType, &sup, &ev.NotifiedSubscribers, &ev.MessageRendered, &ev.ObservedAtEpochSecs, &ev.CreatedAt); err != nil {
			return nil, err
		}
		ev.Suppressed = sup == 1
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) GetNotificationTemplate(ctx context.Context, eventKey, locale string) (string, error) {
	var body string
	err := s.db.QueryRowContext(ctx, s.q(`SELECT body FROM notification_templates WHERE event_key = ? AND locale = ?`), eventKey, locale).Scan(&body)
	return body, err
}

func (s *Store) UpsertNotificationTemplate(ctx context.Context, eventKey, locale, body string) (NotificationTemplate, error) {
	if locale == "" {
		locale = "id"
	}
	q := s.q(`INSERT INTO notification_templates (event_key, locale, body, updated_at) VALUES (?, ?, ?, datetime('now'))
		ON CONFLICT(event_key, locale) DO UPDATE SET body=excluded.body, updated_at=datetime('now')`)
	if _, err := s.db.ExecContext(ctx, q, eventKey, locale, body); err != nil {
		return NotificationTemplate{}, err
	}
	var out NotificationTemplate
	err := s.db.QueryRowContext(ctx, s.q(`SELECT id, event_key, locale, body, updated_at FROM notification_templates WHERE event_key=? AND locale=?`), eventKey, locale).
		Scan(&out.ID, &out.EventKey, &out.Locale, &out.Body, &out.UpdatedAt)
	return out, err
}

func (s *Store) ListNotificationTemplates(ctx context.Context) ([]NotificationTemplate, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, event_key, locale, body, updated_at FROM notification_templates ORDER BY event_key, locale`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]NotificationTemplate, 0)
	for rows.Next() {
		var t NotificationTemplate
		if err := rows.Scan(&t.ID, &t.EventKey, &t.Locale, &t.Body, &t.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetOpsSummary(ctx context.Context) (OpsSummary, error) {
	var sum OpsSummary
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN enabled=1 THEN 1 ELSE 0 END),0) FROM nas_devices`).Scan(&sum.NasTotal, &sum.NasEnabled)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM bandwidth_profiles`).Scan(&sum.ProfileTotal)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN status='active' THEN 1 ELSE 0 END),0) FROM subscribers`).Scan(&sum.SubscriberTotal, &sum.SubscriberActive)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(acct_input_octets),0), COALESCE(SUM(acct_output_octets),0) FROM active_sessions WHERE status='active'`).Scan(&sum.ActiveSessions, &sum.TotalOctetsIn, &sum.TotalOctetsOut)
	_ = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(CASE WHEN redeemed=0 THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN redeemed=1 THEN 1 ELSE 0 END),0) FROM vouchers`).Scan(&sum.VouchersAvailable, &sum.VouchersRedeemed)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN status!='online' THEN 1 ELSE 0 END),0) FROM fttx_nodes`).Scan(&sum.FttxNodes, &sum.FttxAlarming)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM nas_outage_state WHERE down_since_epoch_secs IS NOT NULL`).Scan(&sum.ActiveOutages)
	return sum, nil
}
