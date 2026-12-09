package radiusd

import (
	"context"
	"strings"

	"github.com/A-L-L-A-H/mw-isp/internal/store"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
)

func (s *Service) handleAcct(w radius.ResponseWriter, r *radius.Request) {
	ctx := r.Context()
	statusType := rfc2866.AcctStatusType_Get(r.Packet)
	sessionID := strings.TrimSpace(rfc2866.AcctSessionID_GetString(r.Packet))
	username := strings.TrimSpace(rfc2865.UserName_GetString(r.Packet))
	nasIP := extractIP(r.RemoteAddr)
	if nip := rfc2865.NASIPAddress_Get(r.Packet); len(nip) == 4 {
		nasIP = nip.String()
	}

	if sessionID == "" {
		_ = w.Write(r.Response(radius.CodeAccountingResponse))
		return
	}

	var framedIP string
	if ip := rfc2865.FramedIPAddress_Get(r.Packet); len(ip) == 4 {
		framedIP = ip.String()
	}
	callingStation := rfc2865.CallingStationID_GetString(r.Packet)
	nasPort := rfc2869.NASPortID_GetString(r.Packet)

	inOct := int64(rfc2866.AcctInputOctets_Get(r.Packet))
	outOct := int64(rfc2866.AcctOutputOctets_Get(r.Packet))
	inGiga := int64(rfc2869.AcctInputGigawords_Get(r.Packet))
	outGiga := int64(rfc2869.AcctOutputGigawords_Get(r.Packet))

	totalIn := inOct + (inGiga << 32)
	totalOut := outOct + (outGiga << 32)
	sessTime := int64(rfc2866.AcctSessionTime_Get(r.Packet))
	termCause := int(rfc2866.AcctTerminateCause_Get(r.Packet))

	sessStatus := "active"
	if statusType == rfc2866.AcctStatusType_Value_Stop {
		sessStatus = "stopped"
	}

	exceeded, _, err := s.Store.UpsertAccountingSession(ctx, store.ActiveSession{
		SessionID:        sessionID,
		Username:         username,
		NasIP:            nasIP,
		NasPort:          nasPort,
		FramedIP:         framedIP,
		CallingStationID: callingStation,
		AcctInputOctets:  totalIn,
		AcctOutputOctets: totalOut,
		AcctSessionTime:  sessTime,
		Status:           sessStatus,
		TerminateCause:   termCause,
	})
	_ = s.Store.RecordAudit(ctx, store.SessionAudit{
		EventKind: "acct",
		Username:  username,
		NasIP:     nasIP,
		SessionID: sessionID,
		Action:    statusType.String(),
		Success:   err == nil,
		Detail:    sessStatus,
	})

	if err == nil && exceeded && sessStatus == "active" {
		s.triggerQuotaDisconnect(extractIP(r.RemoteAddr), sessionID, username, framedIP)
	}

	_ = w.Write(r.Response(radius.CodeAccountingResponse))
}

func (s *Service) triggerQuotaDisconnect(nasHost, sessionID, username, framedIP string) {
	ctx := context.Background()
	nas, err := s.Store.GetNASByIP(ctx, nasHost)
	if err != nil || !nas.Enabled || nas.CoAPort <= 0 {
		return
	}
	go func() {
		_ = SendDisconnect(context.Background(), s.Store, nas.IPAddress, nas.CoAPort, nas.Secret, sessionID, username, framedIP)
	}()
}
