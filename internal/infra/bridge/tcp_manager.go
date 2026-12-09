package bridge

import (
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
	"tunnelrouter/internal/ports"
)

type runningBridge struct {
	spec        domain.TCPBridge
	listener    net.Listener
	cancel      context.CancelFunc
	mu          sync.Mutex
	activeConns map[net.Conn]struct{}
	wg          sync.WaitGroup
}

func (rb *runningBridge) stop() {
	rb.cancel()
	_ = rb.listener.Close()

	rb.mu.Lock()
	conns := make([]net.Conn, 0, len(rb.activeConns))
	for c := range rb.activeConns {
		conns = append(conns, c)
	}
	rb.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
	rb.wg.Wait()
}

// TCPManager implements ports.BridgeManager for raw TCP forwarding (SSMS, SQL Server, RDP, SSH, etc.).
type TCPManager struct {
	recorder ports.TrafficRecorder

	mu      sync.Mutex
	running map[string]*runningBridge
	states  map[string]ports.BridgeRuntimeState
}

// NewTCPManager constructs a new TCPManager.
func NewTCPManager(recorder ports.TrafficRecorder) *TCPManager {
	return &TCPManager{
		recorder: recorder,
		running:  make(map[string]*runningBridge),
		states:   make(map[string]ports.BridgeRuntimeState),
	}
}

// Sync reconciles live TCP bridge listeners against the desired bridge definitions.
func (m *TCPManager) Sync(bridges []domain.TCPBridge, dialer ports.BridgeDialer) map[string]ports.BridgeRuntimeState {
	m.mu.Lock()
	defer m.mu.Unlock()

	desired := make(map[string]domain.TCPBridge, len(bridges))
	for _, b := range bridges {
		desired[b.ID] = b
	}

	// Stop bridges removed, disabled, or whose configuration changed.
	for id, rb := range m.running {
		spec, ok := desired[id]
		if !ok || !spec.Enabled || !bridgeEqual(rb.spec, spec) {
			rb.stop()
			delete(m.running, id)
		}
	}

	nextStates := make(map[string]ports.BridgeRuntimeState, len(bridges))
	for _, spec := range bridges {
		if !spec.Enabled {
			nextStates[spec.ID] = ports.BridgeRuntimeState{Running: false}
			continue
		}
		if _, alreadyRunning := m.running[spec.ID]; alreadyRunning {
			nextStates[spec.ID] = ports.BridgeRuntimeState{Running: true}
			continue
		}

		ln, err := net.Listen("tcp", spec.ListenAddr)
		if err != nil {
			nextStates[spec.ID] = ports.BridgeRuntimeState{
				Running: false,
				Error:   err.Error(),
			}
			continue
		}

		ctx, cancel := context.WithCancel(context.Background())
		rb := &runningBridge{
			spec:        spec,
			listener:    ln,
			cancel:      cancel,
			activeConns: make(map[net.Conn]struct{}),
		}
		m.running[spec.ID] = rb
		rb.wg.Add(1)
		go m.acceptLoop(ctx, rb, dialer)

		nextStates[spec.ID] = ports.BridgeRuntimeState{Running: true}
	}

	m.states = nextStates
	return copyStates(nextStates)
}

// States returns a snapshot of current runtime states for all configured bridges.
func (m *TCPManager) States() map[string]ports.BridgeRuntimeState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return copyStates(m.states)
}

// StopAll closes every active bridge listener and connection cleanly.
func (m *TCPManager) StopAll(_ context.Context) error {
	m.mu.Lock()
	list := make([]*runningBridge, 0, len(m.running))
	for id, rb := range m.running {
		list = append(list, rb)
		delete(m.running, id)
	}
	for id := range m.states {
		m.states[id] = ports.BridgeRuntimeState{Running: false}
	}
	m.mu.Unlock()

	for _, rb := range list {
		rb.stop()
	}
	return nil
}

func (m *TCPManager) acceptLoop(ctx context.Context, rb *runningBridge, dialer ports.BridgeDialer) {
	defer rb.wg.Done()

	for {
		client, err := rb.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}

		rb.mu.Lock()
		rb.activeConns[client] = struct{}{}
		rb.mu.Unlock()

		rb.wg.Add(1)
		go func(c net.Conn) {
			defer rb.wg.Done()
			defer func() {
				rb.mu.Lock()
				delete(rb.activeConns, c)
				rb.mu.Unlock()
				_ = c.Close()
			}()
			m.handleConn(ctx, rb.spec, c, dialer)
		}(client)
	}
}

func (m *TCPManager) handleConn(ctx context.Context, spec domain.TCPBridge, client net.Conn, dialer ports.BridgeDialer) {
	started := time.Now()
	upstream, decision, err := dialer.DialByAction(ctx, spec.Action, spec.TargetHost, spec.TargetPort)
	if err != nil {
		m.recordStart(client, spec, decision, "error", err.Error())
		return
	}
	defer func() { _ = upstream.Close() }()

	logID := m.recordStart(client, spec, decision, "active", "")

	var (
		wg         sync.WaitGroup
		sent, recv int64
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		sent, _ = io.Copy(upstream, client)
		if tc, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		recv, _ = io.Copy(client, upstream)
		if tc, ok := client.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()

	if m.recorder != nil && logID != "" {
		m.recorder.RecordFinish(logID, sent, recv, time.Since(started).Milliseconds(), "closed", "")
	}
}

func (m *TCPManager) recordStart(client net.Conn, spec domain.TCPBridge, dec domain.RouteDecision, status, errMsg string) string {
	id := newBridgeLogID()
	if m.recorder == nil {
		return id
	}
	m.recorder.RecordStart(domain.ConnectionLog{
		ID:              id,
		Timestamp:       time.Now(),
		Protocol:        "TCP",
		ClientAddr:      client.RemoteAddr().String(),
		TargetHost:      spec.TargetHost,
		TargetPort:      spec.TargetPort,
		ResolvedIP:      dec.ResolvedIP,
		Action:          spec.Action,
		Reason:          fmt.Sprintf("TCP Bridge: %s", spec.Name),
		OutboundName:    dec.OutboundName,
		OutboundLocalIP: dec.OutboundLocalIP,
		Status:          status,
		Error:           errMsg,
	})
	return id
}

func bridgeEqual(a, b domain.TCPBridge) bool {
	return a.ListenAddr == b.ListenAddr &&
		a.TargetHost == b.TargetHost &&
		a.TargetPort == b.TargetPort &&
		a.Action == b.Action
}

func copyStates(src map[string]ports.BridgeRuntimeState) map[string]ports.BridgeRuntimeState {
	out := make(map[string]ports.BridgeRuntimeState, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func newBridgeLogID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("b-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
