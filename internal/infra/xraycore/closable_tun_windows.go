//go:build windows

package xraycore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	xrayNet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/tun"
	"github.com/xtls/xray-core/transport"
	"go4.org/netipx"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/infra/crashlog"
	"tunnelrouter/internal/infra/winnet"
)

const (
	tunDefaultNIC tcpip.NICID = 1
	tunDefaultMTU uint32      = 1400

	tunTCPRXMin = tcp.MinBufferSize
	tunTCPRXDef = tcp.DefaultReceiveBufferSize
	tunTCPRXMax = 4 << 20 // 4MiB

	tunTCPTXMin = tcp.MinBufferSize
	tunTCPTXDef = tcp.DefaultSendBufferSize
	tunTCPTXMax = 4 << 20 // 4MiB

	tunTCPMaxInFlight = 2048
	tunUDPIdleTimeout = 90 * time.Second
)

// closableTunHandler wraps xray-core's Wintun adapter and gVisor IP stack so
// Close() tears down the gVisor stack and closes the Wintun adapter handle cleanly.
type closableTunHandler struct {
	mu              sync.Mutex
	baseCtx         context.Context
	ctx             context.Context
	cancel          context.CancelFunc
	tag             string
	tunName         string
	mtu             uint32
	pm              policy.Manager
	dispatcher      routing.Dispatcher
	tunIf           tun.Tun
	ipStack         *stack.Stack
	endpoint        *closableTunEndpoint
	started         bool
	closed          bool
	blockIPv6       bool
	ruleIPs         *netipx.IPSet
	appMatcher      *winnet.ProcessRuleMatcher
	appOutboundTags map[string]bool
	activeMu        sync.Mutex
	activeConns     map[net.Conn]context.CancelFunc

	bytesSent   atomic.Int64
	bytesRecv   atomic.Int64
	activeCount atomic.Int64
}

type closableTunSpec struct {
	Tag             string
	TunName         string
	MTU             uint32
	AppRules        []domain.AppRule
	AppOutboundTags map[string]bool
	BlockIPv6       bool
}

func init() {
	common.Must(common.RegisterConfig((*closableTunSpec)(nil), func(ctx context.Context, cfg interface{}) (interface{}, error) {
		spec, ok := cfg.(*closableTunSpec)
		if !ok || spec == nil {
			return nil, errors.New("invalid closableTunSpec config")
		}
		var handler *closableTunHandler
		err := core.RequireFeatures(ctx, func(pm policy.Manager, dispatcher routing.Dispatcher) error {
			handler = newClosableTunHandler(ctx, spec.Tag, spec.TunName, spec.MTU, spec.AppRules, spec.AppOutboundTags, spec.BlockIPv6, pm, dispatcher)
			return nil
		})
		if err != nil {
			return nil, err
		}
		return handler, nil
	}))
}

func createClosableTunHandler(
	inst *core.Instance,
	tag, tunName string,
	mtu uint32,
	rules []domain.Rule,
	appRules []domain.AppRule,
	appOutboundTags map[string]bool,
	blockIPv6 bool,
) (*closableTunHandler, error) {
	if mtu == 0 {
		mtu = tunDefaultMTU
	}
	raw, err := core.CreateObject(inst, &closableTunSpec{
		Tag:             tag,
		TunName:         tunName,
		MTU:             mtu,
		AppRules:        appRules,
		AppOutboundTags: appOutboundTags,
		BlockIPv6:       blockIPv6,
	})
	if err != nil {
		return nil, err
	}
	h, ok := raw.(*closableTunHandler)
	if !ok || h == nil {
		return nil, fmt.Errorf("unexpected closable TUN handler type %T", raw)
	}
	// Country rules arrive here as CIDRs, with manual exceptions already removed.
	var ips netipx.IPSetBuilder
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		switch rule.TargetKind {
		case domain.TargetIP:
			if ip, err := netip.ParseAddr(rule.Target); err == nil {
				ips.Add(ip.Unmap())
			}
		case domain.TargetCIDR:
			if prefix, err := netip.ParsePrefix(rule.Target); err == nil {
				ips.AddPrefix(prefix)
			}
		}
	}
	h.ruleIPs, err = ips.IPSet()
	if err != nil {
		_ = h.Close()
		return nil, fmt.Errorf("build TUN rule IP set: %w", err)
	}
	return h, nil
}

func newClosableTunHandler(
	ctx context.Context,
	tag string,
	tunName string,
	mtu uint32,
	appRules []domain.AppRule,
	appOutboundTags map[string]bool,
	blockIPv6 bool,
	pm policy.Manager,
	dispatcher routing.Dispatcher,
) *closableTunHandler {
	baseCtx := context.Background()
	if core.FromContext(ctx) != nil {
		baseCtx = core.ToBackgroundDetachedContext(ctx)
	}
	runCtx, cancel := context.WithCancel(baseCtx)
	tagsCopy := make(map[string]bool, len(appOutboundTags))
	for k, v := range appOutboundTags {
		tagsCopy[k] = v
	}
	return &closableTunHandler{
		baseCtx:         baseCtx,
		ctx:             runCtx,
		cancel:          cancel,
		tag:             tag,
		tunName:         tunName,
		mtu:             mtu,
		blockIPv6:       blockIPv6,
		appMatcher:      winnet.NewProcessRuleMatcher(appRules),
		appOutboundTags: tagsCopy,
		pm:              pm,
		dispatcher:      dispatcher,
		activeConns:     make(map[net.Conn]context.CancelFunc),
	}
}

// Stats returns live atomic traffic counters for this TUN handler.
func (h *closableTunHandler) Stats() domain.TUNStats {
	if h == nil {
		return domain.TUNStats{}
	}
	return domain.TUNStats{
		ActiveConns: h.activeCount.Load(),
		BytesSent:   h.bytesSent.Load(),
		BytesRecv:   h.bytesRecv.Load(),
	}
}

func (h *closableTunHandler) Tag() string                       { return h.tag }
func (h *closableTunHandler) ReceiverSettings() *serial.TypedMessage { return nil }
func (h *closableTunHandler) ProxySettings() *serial.TypedMessage    { return nil }

// Start opens the Wintun interface, initializes the gVisor TCP/UDP stack, and begins packet dispatch.
func (h *closableTunHandler) Start() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.started {
		return nil
	}
	if h.closed {
		h.ctx, h.cancel = context.WithCancel(h.baseCtx)
		h.closed = false
	}

	tunIf, err := tun.NewTun(tun.TunOptions{
		Name: h.tunName,
		MTU:  h.mtu,
	})
	if err != nil {
		return err
	}

	dev, ok := tunIf.(tun.GVisorDevice)
	if !ok {
		_ = tunIf.Close()
		return fmt.Errorf("tun interface %T does not implement GVisorDevice", tunIf)
	}

	ep := &closableTunEndpoint{
		deviceMTU: h.mtu,
		device:    dev,
	}
	ipStack, err := createClosableGVisorStack(ep)
	if err != nil {
		ep.Close()
		_ = tunIf.Close()
		return err
	}

	_ = h.pm.ForLevel(0).Timeouts.ConnectionIdle

	tcpForwarder := tcp.NewForwarder(ipStack, 0, tunTCPMaxInFlight, func(r *tcp.ForwarderRequest) {
		go func(req *tcp.ForwarderRequest) {
			defer crashlog.Recover("tun-tcp-forward")
			var wq waiter.Queue
			id := req.ID()

			tep, tcpErr := req.CreateEndpoint(&wq)
			if tcpErr != nil {
				req.Complete(true)
				return
			}

			opts := tep.SocketOptions()
			opts.SetKeepAlive(false)
			opts.SetReuseAddress(true)
			opts.SetReusePort(true)

			h.HandleConnection(
				gonet.NewTCPConn(&wq, tep),
				xrayNet.TCPDestination(xrayNet.IPAddress(id.LocalAddress.AsSlice()), xrayNet.Port(id.LocalPort)),
			)

			tep.Close()
			req.Complete(false)
		}(r)
	})
	ipStack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)

	udpHandler := newClosableUDPHandler(h.HandleConnection, func(payload []byte, src xrayNet.Destination, dst xrayNet.Destination) error {
		h.mu.Lock()
		closed := h.closed
		st := h.ipStack
		h.mu.Unlock()
		if closed || st == nil {
			return io.ErrClosedPipe
		}
		return writeRawUDPPacket(st, payload, src, dst)
	})
	ipStack.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		data := pkt.Data().AsRange().ToSlice()
		if len(data) == 0 {
			return false
		}
		src := xrayNet.UDPDestination(xrayNet.IPAddress(id.RemoteAddress.AsSlice()), xrayNet.Port(id.RemotePort))
		dst := xrayNet.UDPDestination(xrayNet.IPAddress(id.LocalAddress.AsSlice()), xrayNet.Port(id.LocalPort))
		return udpHandler.HandlePacket(src, dst, data)
	})

	if err := tunIf.Start(); err != nil {
		ep.Attach(nil)
		ipStack.Close()
		for _, sep := range ipStack.CleanupEndpoints() {
			sep.Abort()
		}
		_ = tunIf.Close()
		return err
	}

	h.tunIf = tunIf
	h.ipStack = ipStack
	h.endpoint = ep
	h.started = true
	return nil
}

// Close cancels active sessions, tears down the gVisor stack, and closes the Wintun adapter.
func (h *closableTunHandler) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	h.started = false
	cancel := h.cancel
	ep := h.endpoint
	st := h.ipStack
	ti := h.tunIf
	h.endpoint = nil
	h.ipStack = nil
	h.tunIf = nil
	h.mu.Unlock()

	h.ResetActiveSessions()

	if cancel != nil {
		cancel()
	}
	if ep != nil {
		ep.Attach(nil)
	}
	if st != nil {
		st.Close()
		for _, sep := range st.CleanupEndpoints() {
			sep.Abort()
		}
	}
	if ti != nil {
		_ = ti.Close()
	}
	return nil
}

// ResetActiveSessions terminates currently open TUN streams cleanly.
func (h *closableTunHandler) ResetActiveSessions() {
	if h == nil {
		return
	}
	h.activeMu.Lock()
	snapshot := make(map[net.Conn]context.CancelFunc, len(h.activeConns))
	for conn, cancel := range h.activeConns {
		snapshot[conn] = cancel
	}
	h.activeMu.Unlock()

	for conn, cancel := range snapshot {
		if cancel != nil {
			cancel()
		}
		if conn != nil {
			_ = conn.Close()
		}
	}
}

func (h *closableTunHandler) sniffingRequest(inboundTag string, dst xrayNet.Destination) session.SniffingRequest {
	req := session.SniffingRequest{
		Enabled:                        true,
		OverrideDestinationForProtocol: []string{"http", "tls", "quic"},
	}
	// Keep the sniffed name available for domain rules without replacing
	// an explicitly routed IP. Preserve normal proxy and per-app DNS behavior.
	if inboundTag == h.tag && dst.Port != 53 && h.ruleIPs != nil && dst.Address.Family().IsIP() {
		if ip, ok := netip.AddrFromSlice(dst.Address.IP()); ok {
			req.RouteOnly = h.ruleIPs.Contains(ip.Unmap())
		}
	}
	return req
}

// HandleConnection dispatches a TCP or UDP stream from the TUN stack through Xray's router.
func (h *closableTunHandler) HandleConnection(conn net.Conn, destination xrayNet.Destination) {
	defer crashlog.Recover("tun-handle-conn")
	defer func() { _ = conn.Close() }()
	if h == nil || h.dispatcher == nil || h.ctx == nil {
		return
	}
	// IPv6 Leak Guard: drop non-DNS IPv6 streams cleanly inside TUN when enabled so nothing leaks.
	if h.blockIPv6 && destination.Address.Family().IsIPv6() {
		return
	}

	// Process-based Split-Tunneling natively inside TUN (including per-app ActionConfig / ActionProxy!).
	inboundTag := h.tag
	if destination.Port != 53 && h.appMatcher != nil && h.appMatcher.HasRules() {
		if srcIP, srcPort, isUDP, ok := extractLocalSocket(conn.RemoteAddr(), destination.Network == xrayNet.Network_UDP); ok {
			if rule, matched := h.appMatcher.MatchSocket(isUDP, srcIP, srcPort); matched {
				switch rule.Action {
				case domain.ActionBlock:
					return
				case domain.ActionDirect:
					inboundTag = "tun-direct"
				case domain.ActionTunnel:
					inboundTag = "tun-proxy"
				case domain.ActionConfig, domain.ActionProxy:
					if h.appOutboundTags[rule.ID] {
						inboundTag = "tun-app-" + rule.ID
					} else {
						inboundTag = "tun-proxy"
					}
				}
			}
		}
	}

	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()

	// Always track every connection (including DNS port 53) in activeConns for clean shutdown teardown;
	// only count non-DNS connections in the user-facing activeCount metric.
	if destination.Port != 53 {
		h.activeCount.Add(1)
		defer h.activeCount.Add(-1)
	}
	h.activeMu.Lock()
	if h.activeConns != nil {
		h.activeConns[conn] = cancel
	}
	h.activeMu.Unlock()
	defer func() {
		h.activeMu.Lock()
		delete(h.activeConns, conn)
		h.activeMu.Unlock()
	}()

	ctx = c.ContextWithID(ctx, session.NewID())

	source := xrayNet.DestinationFromAddr(conn.RemoteAddr())
	inboundMeta := session.Inbound{
		Name:          "tun",
		Tag:           inboundTag,
		CanSpliceCopy: 3,
		Source:        source,
		User: &protocol.MemoryUser{
			Level: 0,
		},
	}

	ctx = session.ContextWithInbound(ctx, &inboundMeta)
	ctx = session.ContextWithContent(ctx, &session.Content{
		SniffingRequest: h.sniffingRequest(inboundTag, destination),
	})
	ctx = session.SubContextFromMuxInbound(ctx)

	countedConn := &tunCountedConn{
		Conn: conn,
		sent: &h.bytesSent,
		recv: &h.bytesRecv,
	}
	var linkWriter buf.Writer
	if uc, ok := conn.(*closableUDPConn); ok {
		linkWriter = &tunCountedMultiWriter{inner: uc, recv: &h.bytesRecv}
	} else {
		linkWriter = buf.NewWriter(countedConn)
	}
	link := &transport.Link{
		Reader: &buf.TimeoutWrapperReader{Reader: buf.NewReader(countedConn)},
		Writer: linkWriter,
	}
	_ = h.dispatcher.DispatchLink(ctx, destination, link)
}

type tunCountedConn struct {
	net.Conn
	sent *atomic.Int64
	recv *atomic.Int64
}

func (c *tunCountedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.sent != nil {
		c.sent.Add(int64(n))
	}
	return n, err
}

func (c *tunCountedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.recv != nil {
		c.recv.Add(int64(n))
	}
	return n, err
}

type tunCountedMultiWriter struct {
	inner *closableUDPConn
	recv  *atomic.Int64
}

func (w *tunCountedMultiWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.recv != nil {
		var total int64
		for _, b := range mb {
			total += int64(b.Len())
		}
		if total > 0 {
			w.recv.Add(total)
		}
	}
	return w.inner.WriteMultiBuffer(mb)
}

func extractLocalSocket(addr net.Addr, isUDP bool) (netip.Addr, uint16, bool, bool) {
	switch a := addr.(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP.To4()); ok {
			return ip, uint16(a.Port), false, true
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(a.IP.To4()); ok {
			return ip, uint16(a.Port), true, true
		}
	}
	_ = isUDP
	return netip.Addr{}, 0, false, false
}

func createClosableGVisorStack(ep stack.LinkEndpoint) (*stack.Stack, error) {
	ipStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		HandleLocal:        false,
	})

	if err := ipStack.CreateNIC(tunDefaultNIC, ep); err != nil {
		return nil, errors.New(err.String())
	}

	ipStack.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: tunDefaultNIC},
		{Destination: header.IPv6EmptySubnet, NIC: tunDefaultNIC},
	})

	if err := ipStack.SetSpoofing(tunDefaultNIC, true); err != nil {
		return nil, errors.New(err.String())
	}
	if err := ipStack.SetPromiscuousMode(tunDefaultNIC, true); err != nil {
		return nil, errors.New(err.String())
	}

	cOpt := tcpip.CongestionControlOption("cubic")
	ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &cOpt)
	sOpt := tcpip.TCPSACKEnabled(true)
	ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &sOpt)
	mOpt := tcpip.TCPModerateReceiveBufferOption(true)
	ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &mOpt)
	rOpt := tcpip.TCPRecovery(0)
	ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &rOpt)

	tcpRXBufOpt := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     tunTCPRXMin,
		Default: tunTCPRXDef,
		Max:     tunTCPRXMax,
	}
	if err := ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpRXBufOpt); err != nil {
		return nil, errors.New(err.String())
	}

	tcpTXBufOpt := tcpip.TCPSendBufferSizeRangeOption{
		Min:     tunTCPTXMin,
		Default: tunTCPTXDef,
		Max:     tunTCPTXMax,
	}
	if err := ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpTXBufOpt); err != nil {
		return nil, errors.New(err.String())
	}

	return ipStack, nil
}

func writeRawUDPPacket(ipStack *stack.Stack, payload []byte, src xrayNet.Destination, dst xrayNet.Destination) error {
	if len(payload) > 65507 {
		return fmt.Errorf("UDP payload too large (%d bytes)", len(payload))
	}
	udpLen := header.UDPMinimumSize + len(payload)
	srcIP := tcpip.AddrFromSlice(src.Address.IP())
	dstIP := tcpip.AddrFromSlice(dst.Address.IP())

	isIPv4 := dst.Address.Family().IsIPv4()
	ipHdrSize := header.IPv6MinimumSize
	ipProtocol := header.IPv6ProtocolNumber
	if isIPv4 {
		ipHdrSize = header.IPv4MinimumSize
		ipProtocol = header.IPv4ProtocolNumber
	}

	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: ipHdrSize + header.UDPMinimumSize,
		Payload:            buffer.MakeWithData(payload),
	})
	defer pkt.DecRef()

	udpHdr := header.UDP(pkt.TransportHeader().Push(header.UDPMinimumSize))
	udpHdr.Encode(&header.UDPFields{
		SrcPort: uint16(src.Port),
		DstPort: uint16(dst.Port),
		Length:  uint16(udpLen),
	})

	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, srcIP, dstIP, uint16(udpLen))
	udpHdr.SetChecksum(^udpHdr.CalculateChecksum(checksum.Checksum(payload, xsum)))

	if isIPv4 {
		ipHdr := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
		ipHdr.Encode(&header.IPv4Fields{
			TotalLength: uint16(header.IPv4MinimumSize + udpLen),
			TTL:         64,
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     srcIP,
			DstAddr:     dstIP,
		})
		ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	} else {
		ipHdr := header.IPv6(pkt.NetworkHeader().Push(header.IPv6MinimumSize))
		ipHdr.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(udpLen),
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          64,
			SrcAddr:           srcIP,
			DstAddr:           dstIP,
		})
	}

	if err := ipStack.WriteRawPacket(tunDefaultNIC, ipProtocol, pkt.ToBuffer()); err != nil {
		return errors.New(err.String())
	}
	return nil
}

type closableTunEndpoint struct {
	mu               sync.Mutex
	deviceMTU        uint32
	device           tun.GVisorDevice
	dispatcherCancel context.CancelFunc
}

var _ stack.LinkEndpoint = (*closableTunEndpoint)(nil)

func (e *closableTunEndpoint) MTU() uint32                                  { return e.deviceMTU }
func (e *closableTunEndpoint) SetMTU(_ uint32)                              {}
func (e *closableTunEndpoint) MaxHeaderLength() uint16                      { return 0 }
func (e *closableTunEndpoint) LinkAddress() tcpip.LinkAddress               { return "" }
func (e *closableTunEndpoint) SetLinkAddress(_ tcpip.LinkAddress)           {}
func (e *closableTunEndpoint) Capabilities() stack.LinkEndpointCapabilities { return stack.CapabilityRXChecksumOffload }
func (e *closableTunEndpoint) Wait()                                        {}
func (e *closableTunEndpoint) ARPHardwareType() header.ARPHardwareType      { return header.ARPHardwareNone }
func (e *closableTunEndpoint) AddHeader(_ *stack.PacketBuffer)              {}
func (e *closableTunEndpoint) ParseHeader(_ *stack.PacketBuffer) bool       { return true }
func (e *closableTunEndpoint) SetOnCloseAction(_ func())                    {}
func (e *closableTunEndpoint) Close()                                       { e.Attach(nil) }

func (e *closableTunEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.mu.Lock()
	if e.dispatcherCancel != nil {
		e.dispatcherCancel()
		e.dispatcherCancel = nil
	}
	if dispatcher != nil {
		ctx, cancel := context.WithCancel(context.Background())
		e.dispatcherCancel = cancel
		e.mu.Unlock()
		go crashlog.Loop("tun-dispatch", func() { e.dispatchLoop(ctx, dispatcher) })
		return
	}
	e.mu.Unlock()
}

func (e *closableTunEndpoint) IsAttached() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dispatcherCancel != nil
}

func (e *closableTunEndpoint) WritePackets(packetBufferList stack.PacketBufferList) (int, tcpip.Error) {
	var n int
	for _, packetBuffer := range packetBufferList.AsSlice() {
		if err := e.device.WritePacket(packetBuffer); err != nil {
			return n, &tcpip.ErrAborted{}
		}
		n++
	}
	return n, nil
}

func (e *closableTunEndpoint) dispatchLoop(ctx context.Context, dispatcher stack.NetworkDispatcher) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
			version, packet, err := e.device.ReadPacket()
			if errors.Is(err, tun.ErrQueueEmpty) {
				e.device.Wait()
				continue
			}
			if err != nil {
				e.Attach(nil)
				return
			}

			var netProto tcpip.NetworkProtocolNumber
			switch version {
			case 4:
				netProto = header.IPv4ProtocolNumber
			case 6:
				netProto = header.IPv6ProtocolNumber
			default:
				packet.DecRef()
				continue
			}

			dispatcher.DeliverNetworkPacket(netProto, packet)
			packet.DecRef()
		}
	}
}

// udpFlowKey keys UDP sessions by the full 4-tuple (src + dst) so a single local UDP socket
// talking to multiple remote peers (WebRTC/STUN/QUIC/Discord/Games) routes each peer independently.
type udpFlowKey struct {
	src xrayNet.Destination
	dst xrayNet.Destination
}

type closableUDPHandler struct {
	mu               sync.Mutex
	udpConns         map[udpFlowKey]*closableUDPConn
	handleConnection func(conn net.Conn, dest xrayNet.Destination)
	writePacket      func(data []byte, src xrayNet.Destination, dst xrayNet.Destination) error
}

func newClosableUDPHandler(
	handleConnection func(conn net.Conn, dest xrayNet.Destination),
	writePacket func(data []byte, src xrayNet.Destination, dst xrayNet.Destination) error,
) *closableUDPHandler {
	return &closableUDPHandler{
		udpConns:         make(map[udpFlowKey]*closableUDPConn),
		handleConnection: handleConnection,
		writePacket:      writePacket,
	}
}

func (u *closableUDPHandler) HandlePacket(src xrayNet.Destination, dst xrayNet.Destination, data []byte) bool {
	key := udpFlowKey{src: src, dst: dst}
	u.mu.Lock()
	conn, found := u.udpConns[key]
	if !found {
		conn = &closableUDPConn{
			handler:  u,
			key:      key,
			egress:   make(chan []byte, 256),
			dlSignal: make(chan struct{}, 1),
			src:      src,
			dst:      dst,
		}
		u.udpConns[key] = conn
		go func(c *closableUDPConn, k udpFlowKey, d xrayNet.Destination) {
			defer u.connectionFinished(k)
			defer crashlog.Recover("tun-udp")
			u.handleConnection(c, d)
		}(conn, key, dst)
	}
	if !conn.closed {
		select {
		case conn.egress <- data:
		default:
		}
	}
	u.mu.Unlock()
	return true
}

func (u *closableUDPHandler) connectionFinished(key udpFlowKey) {
	u.mu.Lock()
	if conn, found := u.udpConns[key]; found && !conn.closed {
		conn.closed = true
		delete(u.udpConns, key)
		close(conn.egress)
	}
	u.mu.Unlock()
}

type closableUDPConn struct {
	net.Conn
	buf.Writer

	handler      *closableUDPHandler
	key          udpFlowKey
	egress       chan []byte
	closed       bool
	src          xrayNet.Destination
	dst          xrayNet.Destination
	dlMu         sync.Mutex
	readDeadline time.Time
	dlSignal     chan struct{}
}

// Read blocks until the next UDP datagram arrives, the connection closes, the caller's read deadline
// expires, or the 90s default idle timeout elapses — preventing permanent UDP goroutine leaks.
func (c *closableUDPConn) Read(p []byte) (int, error) {
	for {
		c.dlMu.Lock()
		dl := c.readDeadline
		c.dlMu.Unlock()

		waitDur := tunUDPIdleTimeout
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			waitDur = rem
		}

		timer := time.NewTimer(waitDur)
		select {
		case data, ok := <-c.egress:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			if !ok {
				return 0, io.EOF
			}
			return copy(p, data), nil
		case <-c.dlSignal:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			continue
		case <-timer.C:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (c *closableUDPConn) Write(p []byte) (int, error) {
	if err := c.handler.writePacket(p, c.dst, c.src); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *closableUDPConn) Close() error {
	c.handler.connectionFinished(c.key)
	return nil
}

func (c *closableUDPConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: c.dst.Address.IP(), Port: int(c.dst.Port.Value())}
}

func (c *closableUDPConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: c.src.Address.IP(), Port: int(c.src.Port.Value())}
}

func (c *closableUDPConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *closableUDPConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDeadline = t
	c.dlMu.Unlock()
	select {
	case c.dlSignal <- struct{}{}:
	default:
	}
	return nil
}

func (c *closableUDPConn) SetWriteDeadline(_ time.Time) error { return nil }

func (c *closableUDPConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	for _, b := range mb {
		dst := c.dst
		if b.UDP != nil {
			dst = *b.UDP
		}
		if dst.Address.Family() != c.dst.Address.Family() {
			continue
		}
		if err := c.handler.writePacket(b.Bytes(), dst, c.src); err != nil {
			return err
		}
	}
	return nil
}
