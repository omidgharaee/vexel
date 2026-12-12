package proxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/infra/crashlog"
	"tunnelrouter/internal/ports"
)

// MixedServer implements ports.ProxyServer supporting both SOCKS5 and HTTP/HTTPS CONNECT
// on a single local port. It lives strictly in-process and leaves zero OS changes on exit.
type MixedServer struct {
	recorder ports.TrafficRecorder

	mu          sync.Mutex
	listener    net.Listener
	listenAddr  string
	running     bool
	cancel      context.CancelFunc
	activeConns map[net.Conn]struct{}
	wg          sync.WaitGroup
}

// NewMixedServer creates a new MixedServer with optional traffic telemetry.
func NewMixedServer(recorder ports.TrafficRecorder) *MixedServer {
	return &MixedServer{
		recorder:    recorder,
		activeConns: make(map[net.Conn]struct{}),
	}
}

// Start binds to listenAddr and begins accepting SOCKS5 and HTTP proxy connections.
func (s *MixedServer) Start(listenAddr string, router ports.ConnectionRouter) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.running {
		return nil
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", listenAddr, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.listener = ln
	s.listenAddr = ln.Addr().String()
	s.running = true
	s.cancel = cancel

	s.wg.Add(1)
	go s.acceptLoop(ctx, ln, router)
	return nil
}

// Stop closes the listener and all active proxy connections cleanly.
func (s *MixedServer) Stop(ctx context.Context) error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.listener
	s.listener = nil
	cancel := s.cancel
	s.cancel = nil

	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// IsRunning reports whether the middle-layer listener is currently active.
func (s *MixedServer) IsRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// ListenAddr returns the bound address (e.g. 127.0.0.1:10808).
func (s *MixedServer) ListenAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listenAddr
}

func (s *MixedServer) acceptLoop(ctx context.Context, ln net.Listener, router ports.ConnectionRouter) {
	defer s.wg.Done()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}

		s.trackConn(conn)
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.untrackConn(c)
			defer func() { _ = c.Close() }()
			defer crashlog.Recover("proxy-conn")
			s.handleConn(ctx, c, router)
		}(conn)
	}
}

func (s *MixedServer) handleConn(ctx context.Context, client net.Conn, router ports.ConnectionRouter) {
	_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(client, 8192)
	firstByte, err := br.Peek(1)
	if err != nil {
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	if firstByte[0] == 0x05 {
		s.handleSOCKS5(ctx, client, br, router)
		return
	}
	s.handleHTTP(ctx, client, br, router)
}

func (s *MixedServer) trackConn(c net.Conn) {
	s.mu.Lock()
	s.activeConns[c] = struct{}{}
	s.mu.Unlock()
}

func (s *MixedServer) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.activeConns, c)
	s.mu.Unlock()
}

func (s *MixedServer) recordStart(proto string, client net.Conn, host, port string, dec domain.RouteDecision, status, errMsg string) string {
	id := newConnID()
	if s.recorder == nil {
		return id
	}
	s.recorder.RecordStart(domain.ConnectionLog{
		ID:              id,
		Timestamp:       time.Now(),
		Protocol:        proto,
		ClientAddr:      client.RemoteAddr().String(),
		ProcessName:     dec.ProcessName,
		TargetHost:      host,
		TargetPort:      port,
		ResolvedIP:      dec.ResolvedIP,
		Action:          dec.Action,
		Reason:          dec.Reason,
		OutboundName:    dec.OutboundName,
		OutboundLocalIP: dec.OutboundLocalIP,
		Status:          status,
		Error:           errMsg,
	})
	return id
}

func (s *MixedServer) recordFinish(id string, sent, recv int64, started time.Time, status, errMsg string) {
	if s.recorder == nil || id == "" {
		return
	}
	s.recorder.RecordFinish(id, sent, recv, time.Since(started).Milliseconds(), status, errMsg)
}

// relayBiDirectional copies traffic in both directions and returns (bytesFromClient, bytesToClient).
func relayBiDirectional(clientReader io.Reader, clientConn net.Conn, upstream net.Conn) (int64, int64) {
	var (
		wg         sync.WaitGroup
		sent, recv int64
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		defer crashlog.Recover("proxy-relay-up")
		n, _ := io.Copy(upstream, clientReader)
		sent = n
		closeWrite(upstream)
	}()

	go func() {
		defer wg.Done()
		defer crashlog.Recover("proxy-relay-down")
		n, _ := io.Copy(clientConn, upstream)
		recv = n
		closeWrite(clientConn)
	}()

	wg.Wait()
	return sent, recv
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(interface{ CloseWrite() error }); ok {
		_ = tc.CloseWrite()
	}
}

func newConnID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("c-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
