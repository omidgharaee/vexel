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
	"sync/atomic"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/infra/crashlog"
	"tunnelrouter/internal/ports"
)

type runningBridge struct {
	spec             domain.TCPBridge
	listener         net.Listener
	cancel           context.CancelFunc
	mu               sync.Mutex
	activeConns      map[net.Conn]struct{}
	activeCount      atomic.Int64
	totalCount       atomic.Int64
	bytesSent        atomic.Int64
	bytesRecv        atomic.Int64
	lastOutbound     string
	lastLocalIP      string
	lastError        string
	lastActivityUnix int64
	wg               sync.WaitGroup
}

func (rb *runningBridge) snapshot(running bool, errMsg string) ports.BridgeRuntimeState {
	rb.mu.Lock()
	lastOut := rb.lastOutbound
	lastIP := rb.lastLocalIP
	lastErr := rb.lastError
	lastAct := rb.lastActivityUnix
	rb.mu.Unlock()

	return ports.BridgeRuntimeState{
		Running:          running,
		Error:            errMsg,
		ActiveConns:      rb.activeCount.Load(),
		TotalConns:       rb.totalCount.Load(),
		BytesSent:        rb.bytesSent.Load(),
		BytesRecv:        rb.bytesRecv.Load(),
		LastOutbound:     lastOut,
		LastLocalIP:      lastIP,
		LastError:        lastErr,
		LastActivityUnix: lastAct,
	}
}

func (rb *runningBridge) noteOutcome(outboundName, outboundLocalIP, errMsg string) {
	rb.mu.Lock()
	if outboundName != "" {
		rb.lastOutbound = outboundName
	}
	if outboundLocalIP != "" {
		rb.lastLocalIP = outboundLocalIP
	}
	rb.lastError = errMsg
	rb.lastActivityUnix = time.Now().Unix()
	rb.mu.Unlock()
}

type atomicByteCounterWriter struct {
	dst   io.Writer
	total *atomic.Int64
}

func (w atomicByteCounterWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 && w.total != nil {
		w.total.Add(int64(n))
	}
	return n, err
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
	desired := make(map[string]domain.TCPBridge, len(bridges))
	for _, b := range bridges {
		desired[b.ID] = b
	}

	// Detach bridges to stop under lock, then stop them OUTSIDE m.mu so Status()/States() never stall.
	m.mu.Lock()
	var toStop []*runningBridge
	for id, rb := range m.running {
		spec, ok := desired[id]
		if !ok || !spec.Enabled || !bridgeEqual(rb.spec, spec) {
			toStop = append(toStop, rb)
			delete(m.running, id)
		}
	}
	m.mu.Unlock()

	for _, rb := range toStop {
		rb.stop()
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	nextStates := make(map[string]ports.BridgeRuntimeState, len(bridges))
	for _, spec := range bridges {
		if !spec.Enabled {
			nextStates[spec.ID] = ports.BridgeRuntimeState{Running: false}
			continue
		}
		if rb, alreadyRunning := m.running[spec.ID]; alreadyRunning {
			nextStates[spec.ID] = rb.snapshot(true, "")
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

		nextStates[spec.ID] = rb.snapshot(true, "")
	}

	m.states = nextStates
	return copyStates(nextStates)
}

// States returns a snapshot of current runtime states for all configured bridges.
func (m *TCPManager) States() map[string]ports.BridgeRuntimeState {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]ports.BridgeRuntimeState, len(m.states))
	for id, st := range m.states {
		if rb, ok := m.running[id]; ok {
			out[id] = rb.snapshot(st.Running, st.Error)
		} else {
			out[id] = st
		}
	}
	return out
}

// RecordProbe stores the latest probe route/error outcome for an active bridge.
func (m *TCPManager) RecordProbe(id, outboundName, outboundLocalIP, errMsg string) {
	m.mu.Lock()
	rb := m.running[id]
	if rb == nil {
		if st, ok := m.states[id]; ok {
			if outboundName != "" {
				st.LastOutbound = outboundName
			}
			if outboundLocalIP != "" {
				st.LastLocalIP = outboundLocalIP
			}
			st.LastError = errMsg
			st.LastActivityUnix = time.Now().Unix()
			m.states[id] = st
		}
	}
	m.mu.Unlock()
	if rb != nil {
		rb.noteOutcome(outboundName, outboundLocalIP, errMsg)
	}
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
		rb.activeCount.Add(1)
		rb.totalCount.Add(1)

		rb.wg.Add(1)
		go func(c net.Conn) {
			defer rb.wg.Done()
			defer func() {
				rb.activeCount.Add(-1)
				rb.mu.Lock()
				delete(rb.activeConns, c)
				rb.mu.Unlock()
				_ = c.Close()
			}()
			defer crashlog.Recover("bridge-conn")
			m.handleConn(ctx, rb, c, dialer)
		}(client)
	}
}

func (m *TCPManager) handleConn(ctx context.Context, rb *runningBridge, client net.Conn, dialer ports.BridgeDialer) {
	spec := rb.spec
	started := time.Now()
	upstream, decision, err := dialer.DialByAction(ctx, spec.Action, spec.TargetHost, spec.TargetPort)
	if err != nil {
		rb.noteOutcome(decision.OutboundName, decision.OutboundLocalIP, err.Error())
		m.recordStart(client, spec, decision, "error", err.Error())
		return
	}
	// Track upstream alongside client so rb.stop() tears down BOTH halves immediately,
	// preventing infinite hang when remote SSH/RDP/SQL servers don't respond to TCP half-close.
	rb.mu.Lock()
	rb.activeConns[upstream] = struct{}{}
	rb.mu.Unlock()
	defer func() {
		rb.mu.Lock()
		delete(rb.activeConns, upstream)
		rb.mu.Unlock()
		_ = upstream.Close()
	}()

	rb.noteOutcome(decision.OutboundName, decision.OutboundLocalIP, "")
	logID := m.recordStart(client, spec, decision, "active", "")

	var (
		wg         sync.WaitGroup
		sent, recv int64
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer crashlog.Recover("bridge-relay-up")
		sent, _ = io.Copy(atomicByteCounterWriter{dst: upstream, total: &rb.bytesSent}, client)
		if tc, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		defer crashlog.Recover("bridge-relay-down")
		recv, _ = io.Copy(atomicByteCounterWriter{dst: client, total: &rb.bytesRecv}, upstream)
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
	return a.Name == b.Name &&
		a.ListenAddr == b.ListenAddr &&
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
