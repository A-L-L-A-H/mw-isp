package isp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/A-L-L-A-H/mw-isp/internal/store"
)

// LinkObservation represents a NAS reachability check at an epoch timestamp.
type LinkObservation struct {
	NasIP               string   `json:"nas_ip"`
	TowerID             string   `json:"tower_id"`
	LinkUp              bool     `json:"link_up"`
	ObservedAtEpochSecs int64    `json:"observed_at_epoch_secs"`
	ImpactedSubscribers []string `json:"impacted_subscribers"`
	Locale              string   `json:"locale"`
}

// OutageDetector evaluates NAS link transitions with hysteresis debounce.
type OutageDetector struct {
	Store        *store.Store
	DebounceSecs int64
	WebhookURL   string
	WebhookSecret string
	HTTPClient   *http.Client
}

// Observe processes a NAS link observation, suppressing flaps shorter than DebounceSecs.
func (d *OutageDetector) Observe(ctx context.Context, obs LinkObservation) (store.OutageEvent, error) {
	obs.NasIP = strings.TrimSpace(obs.NasIP)
	if obs.NasIP == "" {
		return store.OutageEvent{}, errors.New("nas_ip is required")
	}
	if obs.ObservedAtEpochSecs <= 0 {
		obs.ObservedAtEpochSecs = time.Now().Unix()
	}
	locale := obs.Locale
	if locale == "" {
		locale = "id"
	}
	debounce := d.DebounceSecs
	if debounce <= 0 {
		debounce = 60
	}

	st, exists, err := d.Store.GetNasOutageState(ctx, obs.NasIP)
	if err != nil {
		return store.OutageEvent{}, err
	}
	tower := obs.TowerID
	if tower == "" && exists {
		tower = st.TowerID
	}
	if tower == "" {
		tower = obs.NasIP
	}

	if obs.LinkUp {
		if !exists || st.DownSinceEpochSecs == nil {
			return store.OutageEvent{
				IncidentID:          "none",
				NasIP:               obs.NasIP,
				TowerID:             tower,
				EventType:           "steady_up",
				ObservedAtEpochSecs: obs.ObservedAtEpochSecs,
			}, nil
		}
		wasNotified := st.Notified
		incID := st.IncidentID
		if err := d.Store.UpsertNasOutageState(ctx, store.NasOutageState{
			NasIP:      obs.NasIP,
			TowerID:    tower,
			IncidentID: "",
			Notified:   false,
		}); err != nil {
			return store.OutageEvent{}, err
		}
		if !wasNotified {
			return d.Store.RecordOutageEvent(ctx, store.OutageEvent{
				IncidentID:          incID,
				NasIP:               obs.NasIP,
				TowerID:             tower,
				EventType:           "flap_recovered",
				Suppressed:          true,
				ObservedAtEpochSecs: obs.ObservedAtEpochSecs,
			})
		}
		msg := d.renderTemplate(ctx, "outage_recovery", locale, tower, obs.NasIP, incID)
		ev, err := d.Store.RecordOutageEvent(ctx, store.OutageEvent{
			IncidentID:          incID,
			NasIP:               obs.NasIP,
			TowerID:             tower,
			EventType:           "recovery",
			Suppressed:          false,
			NotifiedSubscribers: len(obs.ImpactedSubscribers),
			MessageRendered:     msg,
			ObservedAtEpochSecs: obs.ObservedAtEpochSecs,
		})
		if err == nil {
			d.dispatchWebhook(ctx, ev, obs.ImpactedSubscribers)
		}
		return ev, err
	}

	// Link is down.
	if !exists || st.DownSinceEpochSecs == nil {
		downAt := obs.ObservedAtEpochSecs
		incID := fmt.Sprintf("inc-%s-%d", strings.ReplaceAll(obs.NasIP, ".", "-"), downAt)
		if err := d.Store.UpsertNasOutageState(ctx, store.NasOutageState{
			NasIP:              obs.NasIP,
			TowerID:            tower,
			DownSinceEpochSecs: &downAt,
			IncidentID:         incID,
			Notified:           false,
		}); err != nil {
			return store.OutageEvent{}, err
		}
		return d.Store.RecordOutageEvent(ctx, store.OutageEvent{
			IncidentID:          incID,
			NasIP:               obs.NasIP,
			TowerID:             tower,
			EventType:           "down_debouncing",
			Suppressed:          true,
			ObservedAtEpochSecs: obs.ObservedAtEpochSecs,
		})
	}

	elapsed := obs.ObservedAtEpochSecs - *st.DownSinceEpochSecs
	if elapsed < debounce || st.Notified {
		return store.OutageEvent{
			IncidentID:          st.IncidentID,
			NasIP:               obs.NasIP,
			TowerID:             tower,
			EventType:           "down_suppressed",
			Suppressed:          true,
			ObservedAtEpochSecs: obs.ObservedAtEpochSecs,
		}, nil
	}

	st.Notified = true
	if err := d.Store.UpsertNasOutageState(ctx, st); err != nil {
		return store.OutageEvent{}, err
	}
	msg := d.renderTemplate(ctx, "outage_down", locale, tower, obs.NasIP, st.IncidentID)
	ev, err := d.Store.RecordOutageEvent(ctx, store.OutageEvent{
		IncidentID:          st.IncidentID,
		NasIP:               obs.NasIP,
		TowerID:             tower,
		EventType:           "outage_confirmed",
		Suppressed:          false,
		NotifiedSubscribers: len(obs.ImpactedSubscribers),
		MessageRendered:     msg,
		ObservedAtEpochSecs: obs.ObservedAtEpochSecs,
	})
	if err == nil {
		d.dispatchWebhook(ctx, ev, obs.ImpactedSubscribers)
	}
	return ev, err
}

func (d *OutageDetector) renderTemplate(ctx context.Context, eventKey, locale, towerLabel, nasIP, incidentID string) string {
	tpl, err := d.Store.GetNotificationTemplate(ctx, eventKey, locale)
	if err != nil || strings.TrimSpace(tpl) == "" {
		tpl = fmt.Sprintf("[%s] %s (%s) incident %s", strings.ToUpper(eventKey), towerLabel, nasIP, incidentID)
	}
	r := strings.NewReplacer("{tower_label}", towerLabel, "{nas_ip}", nasIP, "{incident_id}", incidentID)
	return r.Replace(tpl)
}

func (d *OutageDetector) dispatchWebhook(ctx context.Context, ev store.OutageEvent, recipients []string) {
	if strings.TrimSpace(d.WebhookURL) == "" {
		return
	}
	payload, err := json.Marshal(map[string]any{
		"event":      ev.EventType,
		"incident":   ev,
		"recipients": recipients,
	})
	if err != nil {
		return
	}
	client := d.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 4 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.WebhookURL, bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if d.WebhookSecret != "" {
		mac := hmac.New(sha256.New, []byte(d.WebhookSecret))
		mac.Write(payload)
		req.Header.Set("X-Webhook-Signature", hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := client.Do(req)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}
