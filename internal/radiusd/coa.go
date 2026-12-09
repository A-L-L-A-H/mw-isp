package radiusd

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/A-L-L-A-H/mw-isp/internal/store"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
)

// BuildDisconnectPacket creates an RFC 5176 Disconnect-Request packet.
func BuildDisconnectPacket(secret, sessionID, username, framedIP string) *radius.Packet {
	pkt := radius.New(radius.CodeDisconnectRequest, []byte(secret))
	if username != "" {
		_ = rfc2865.UserName_SetString(pkt, username)
	}
	if sessionID != "" {
		_ = rfc2866.AcctSessionID_SetString(pkt, sessionID)
	}
	if ip := net.ParseIP(framedIP); ip != nil {
		_ = rfc2865.FramedIPAddress_Set(pkt, ip)
	}
	return pkt
}

// SendDisconnect dispatches an RFC 5176 Disconnect-Request to the NAS CoA UDP port (default 3799).
func SendDisconnect(ctx context.Context, st *store.Store, nasIP string, coaPort int, secret, sessionID, username, framedIP string) error {
	if coaPort <= 0 {
		coaPort = 3799
	}
	pkt := BuildDisconnectPacket(secret, sessionID, username, framedIP)
	target := net.JoinHostPort(nasIP, strconv.Itoa(coaPort))

	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	resp, err := radius.Exchange(cctx, pkt, target)
	success := err == nil && resp != nil && resp.Code == radius.CodeDisconnectACK
	detail := ""
	if err != nil {
		detail = err.Error()
	} else if resp != nil {
		detail = fmt.Sprintf("reply=%s", resp.Code.String())
	}
	if st != nil {
		_ = st.RecordAudit(ctx, store.SessionAudit{
			EventKind: "coa",
			Username:  username,
			NasIP:     nasIP,
			SessionID: sessionID,
			Action:    "disconnect",
			Success:   success,
			Detail:    detail,
		})
	}
	if err != nil {
		return err
	}
	if resp == nil || resp.Code != radius.CodeDisconnectACK {
		return fmt.Errorf("disconnect rejected by NAS (%s)", detail)
	}
	return nil
}
