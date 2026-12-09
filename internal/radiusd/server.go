package radiusd

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/A-L-L-A-H/mw-isp/internal/config"
	"github.com/A-L-L-A-H/mw-isp/internal/store"
	"layeh.com/radius"
)

// Service orchestrates RADIUS Auth (UDP 1812), Acct (UDP 1813), CoA (3799), and optional RadSec (TCP/TLS 2083).
type Service struct {
	Store      *store.Store
	Cfg        config.Config
	authSrv    *radius.PacketServer
	acctSrv    *radius.PacketServer
	authConn   net.PacketConn
	acctConn   net.PacketConn
	radsecLn   net.Listener
	mu         sync.Mutex
}

// NewService constructs a RADIUS daemon service.
func NewService(st *store.Store, cfg config.Config) *Service {
	svc := &Service{Store: st, Cfg: cfg}
	ss := &dbSecretSource{store: st}
	svc.authSrv = &radius.PacketServer{
		SecretSource: ss,
		Handler:      radius.HandlerFunc(svc.handleAuth),
	}
	svc.acctSrv = &radius.PacketServer{
		SecretSource: ss,
		Handler:      radius.HandlerFunc(svc.handleAcct),
	}
	return svc
}

// Start binds UDP Auth/Acct listeners (and optional RadSec TLS) and serves until ctx is canceled.
func (s *Service) Start(ctx context.Context) error {
	authConn, err := net.ListenPacket("udp", s.Cfg.RadiusAuthAddr)
	if err != nil {
		return err
	}
	acctConn, err := net.ListenPacket("udp", s.Cfg.RadiusAcctAddr)
	if err != nil {
		_ = authConn.Close()
		return err
	}

	s.mu.Lock()
	s.authConn = authConn
	s.acctConn = acctConn
	s.mu.Unlock()

	errCh := make(chan error, 3)
	go func() {
		if err := s.authSrv.Serve(authConn); err != nil && !errors.Is(err, radius.ErrServerShutdown) {
			errCh <- err
		}
	}()
	go func() {
		if err := s.acctSrv.Serve(acctConn); err != nil && !errors.Is(err, radius.ErrServerShutdown) {
			errCh <- err
		}
	}()

	if s.Cfg.RadSecAddr != "" && s.Cfg.RadSecCertFile != "" && s.Cfg.RadSecKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(s.Cfg.RadSecCertFile, s.Cfg.RadSecKeyFile)
		if err != nil {
			_ = s.Shutdown(context.Background())
			return err
		}
		ln, err := tls.Listen("tcp", s.Cfg.RadSecAddr, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		})
		if err != nil {
			_ = s.Shutdown(context.Background())
			return err
		}
		s.mu.Lock()
		s.radsecLn = ln
		s.mu.Unlock()
		go s.serveRadSec(ctx, ln)
	}

	go func() {
		<-ctx.Done()
		_ = s.Shutdown(context.Background())
	}()

	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

// Shutdown stops all RADIUS listeners gracefully.
func (s *Service) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	ln := s.radsecLn
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	_ = s.authSrv.Shutdown(ctx)
	_ = s.acctSrv.Shutdown(ctx)
	return nil
}

// LocalAuthAddr returns the bound UDP Auth address (useful when binding :0 in tests).
func (s *Service) LocalAuthAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.authConn == nil {
		return ""
	}
	return s.authConn.LocalAddr().String()
}

// LocalAcctAddr returns the bound UDP Acct address (useful when binding :0 in tests).
func (s *Service) LocalAcctAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.acctConn == nil {
		return ""
	}
	return s.acctConn.LocalAddr().String()
}

type dbSecretSource struct {
	store *store.Store
}

func (d *dbSecretSource) RADIUSSecret(ctx context.Context, remoteAddr net.Addr) ([]byte, error) {
	host := extractIP(remoteAddr)
	if host == "" {
		return nil, nil
	}
	nas, err := d.store.GetNASByIP(ctx, host)
	if err != nil || !nas.Enabled {
		return nil, nil
	}
	return []byte(nas.Secret), nil
}

func extractIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func (s *Service) serveRadSec(ctx context.Context, ln net.Listener) {
	radsecSecret := []byte("radsec")
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handleRadSecConn(ctx, conn, radsecSecret)
	}
}

func (s *Service) handleRadSecConn(ctx context.Context, conn net.Conn, secret []byte) {
	defer conn.Close()
	hdr := make([]byte, 4)
	for {
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		pktLen := int(binary.BigEndian.Uint16(hdr[2:4]))
		if pktLen < 20 || pktLen > 4096 {
			return
		}
		raw := make([]byte, pktLen)
		copy(raw[:4], hdr)
		if _, err := io.ReadFull(conn, raw[4:]); err != nil {
			return
		}
		pkt, err := radius.Parse(raw, secret)
		if err != nil {
			continue
		}
		rw := &radsecResponseWriter{conn: conn}
		req := &radius.Request{LocalAddr: conn.LocalAddr(), RemoteAddr: conn.RemoteAddr(), Packet: pkt}
		if pkt.Code == radius.CodeAccountingRequest {
			s.handleAcct(rw, req)
		} else {
			s.handleAuth(rw, req)
		}
	}
}

type radsecResponseWriter struct {
	conn net.Conn
}

func (w *radsecResponseWriter) Write(p *radius.Packet) error {
	b, err := p.Encode()
	if err != nil {
		return err
	}
	_, err = w.conn.Write(b)
	return err
}
