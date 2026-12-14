package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"tunnelrouter/internal/infra/crashlog"
	"tunnelrouter/internal/ports"
)

const (
	dnsTypeA                = 1
	dnsTypeAAAA             = 28
	dnsTypeSVCB             = 64
	dnsTypeHTTPS            = 65
	dnsClassIN              = 1
	dnsRcodeOK              = 0
	dnsRcodeFail            = 2
	dnsRcodeNX              = 3
	maxLocalDNSCacheEntries = 512
	localDNSCacheTTL        = 30 * time.Second
	maxConcurrentDNSQueries = 64
)

type localDNSCacheEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

var defaultLoopbackCandidates = []string{
	"127.0.0.53",
	"127.0.0.54",
	"127.0.0.55",
}

// LocalUDPServer implements ports.LocalDNSServer with a lightweight pure-Go in-memory UDP DNS responder.
// It serves static CustomIP mappings instantly and dynamically resolves Direct domains via fallback (e.g. Direct DoH),
// eliminating any need to edit the Windows hosts file.
type LocalUDPServer struct {
	candidates []string
	port       int

	mu          sync.RWMutex
	conn        net.PacketConn
	listenIP    string
	records     map[string]netip.Addr
	fallback    ports.LocalDNSLookupFunc
	upstreams   []string
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	querySem    chan struct{}

	cacheMu sync.RWMutex
	cache   map[string]localDNSCacheEntry
	sfGroup singleflight.Group
}

// NewLocalUDPServer constructs a LocalUDPServer binding on port 53 of a dedicated loopback IP.
func NewLocalUDPServer() *LocalUDPServer {
	return &LocalUDPServer{
		candidates: defaultLoopbackCandidates,
		port:       53,
		records:    make(map[string]netip.Addr),
		cache:      make(map[string]localDNSCacheEntry),
		querySem:   make(chan struct{}, maxConcurrentDNSQueries),
	}
}

// NewLocalUDPServerOnPort constructs a LocalUDPServer on a custom port (primarily for unit tests).
func NewLocalUDPServerOnPort(listenIP string, port int) *LocalUDPServer {
	return &LocalUDPServer{
		candidates: []string{listenIP},
		port:       port,
		records:    make(map[string]netip.Addr),
		cache:      make(map[string]localDNSCacheEntry),
		querySem:   make(chan struct{}, maxConcurrentDNSQueries),
	}
}

// SetUpstreamServers configures optional raw UDP DNS servers used to forward non-A queries
// (such as Active Directory SRV/TXT/MX/CNAME records) rather than returning synthetic empty responses.
func (s *LocalUDPServer) SetUpstreamServers(servers []string) {
	cleaned := make([]string, 0, len(servers))
	for _, srv := range servers {
		srv = strings.TrimSpace(srv)
		if srv == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(srv); err != nil {
			srv = net.JoinHostPort(srv, "53")
		}
		cleaned = append(cleaned, srv)
	}
	s.mu.Lock()
	s.upstreams = cleaned
	s.mu.Unlock()
}

// EnsureRunning starts the UDP DNS listener (if not already running) and atomically updates its records.
func (s *LocalUDPServer) EnsureRunning(staticRecords map[string]netip.Addr, fallback ports.LocalDNSLookupFunc) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.records = copyRecords(staticRecords)
	s.fallback = fallback
	s.clearCache()

	if s.conn != nil {
		return s.listenIP, nil
	}

	var (
		pc      net.PacketConn
		boundIP string
		lastErr error
	)
	for _, ip := range s.candidates {
		addr := fmt.Sprintf("%s:%d", ip, s.port)
		c, err := net.ListenPacket("udp4", addr)
		if err != nil {
			lastErr = err
			continue
		}
		pc = c
		boundIP = ip
		break
	}
	if pc == nil {
		return "", fmt.Errorf("failed to start local DNS responder on loopback port %d: %w", s.port, lastErr)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.conn = pc
	s.listenIP = boundIP
	s.cancel = cancel

	s.wg.Add(1)
	go s.serveLoop(ctx, pc)
	return boundIP, nil
}

// Stop shuts down the local UDP DNS listener cleanly.
func (s *LocalUDPServer) Stop() error {
	s.mu.Lock()
	pc := s.conn
	cancel := s.cancel
	s.conn = nil
	s.cancel = nil
	s.listenIP = ""
	s.records = make(map[string]netip.Addr)
	s.fallback = nil
	s.upstreams = nil
	s.mu.Unlock()
	s.clearCache()

	if cancel != nil {
		cancel()
	}
	if pc != nil {
		_ = pc.Close()
		s.wg.Wait()
	}
	return nil
}

// ListenIP returns the active loopback IPv4 address (e.g. "127.0.0.53") or empty if stopped.
func (s *LocalUDPServer) ListenIP() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenIP
}

// ListenAddr returns the full bound host:port (useful for tests on ephemeral port 0).
func (s *LocalUDPServer) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.conn == nil {
		return ""
	}
	return s.conn.LocalAddr().String()
}

func (s *LocalUDPServer) serveLoop(ctx context.Context, pc net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, 2048)

	for {
		n, peer, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}
		packet := append([]byte(nil), buf[:n]...)
		select {
		case s.querySem <- struct{}{}:
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() { <-s.querySem }()
				defer crashlog.Recover("dns-query")
				s.handleQuery(ctx, pc, peer, packet)
			}()
		default:
			// Drop excess packets under flood rather than spawning unbounded goroutines.
		}
	}
}

func (s *LocalUDPServer) handleQuery(ctx context.Context, pc net.PacketConn, peer net.Addr, req []byte) {
	qname, qtype, qEnd, ok := parseDNSQuestion(req)
	if !ok {
		return
	}

	// Suppress IPv6 / HTTPS / SVCB records with clean empty NOERROR so Windows/Chrome uses IPv4 A immediately.
	if qtype == dnsTypeAAAA || qtype == dnsTypeHTTPS || qtype == dnsTypeSVCB {
		resp := buildDNSResponse(req, qEnd, dnsRcodeOK, nil)
		_, _ = pc.WriteTo(resp, peer)
		return
	}

	// Forward other non-A record types (SRV, TXT, MX, CNAME, PTR, SOA) to physical/AD DNS when configured
	// so Active Directory Kerberos/LDAP service discovery keeps working seamlessly.
	if qtype != dnsTypeA {
		s.mu.RLock()
		upstreams := append([]string(nil), s.upstreams...)
		s.mu.RUnlock()
		if rawResp, fwdOK := forwardRawUDPQuery(ctx, upstreams, req); fwdOK {
			_, _ = pc.WriteTo(rawResp, peer)
			return
		}
		resp := buildDNSResponse(req, qEnd, dnsRcodeOK, nil)
		_, _ = pc.WriteTo(resp, peer)
		return
	}

	s.mu.RLock()
	staticIP, matched := lookupStaticRecord(qname, s.records)
	fallback := s.fallback
	s.mu.RUnlock()

	if matched {
		resp := buildDNSResponse(req, qEnd, dnsRcodeOK, []netip.Addr{staticIP})
		_, _ = pc.WriteTo(resp, peer)
		return
	}

	if fallback == nil {
		resp := buildDNSResponse(req, qEnd, dnsRcodeNX, nil)
		_, _ = pc.WriteTo(resp, peer)
		return
	}

	if cached, hit := s.getCachedAddrs(qname); hit {
		resp := buildDNSResponse(req, qEnd, dnsRcodeOK, cached)
		_, _ = pc.WriteTo(resp, peer)
		return
	}

	v, err, _ := s.sfGroup.Do(qname, func() (any, error) {
		if cached, hit := s.getCachedAddrs(qname); hit {
			return cached, nil
		}
		lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		addrs, lErr := fallback(lookupCtx, qname)
		if lErr != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("lookup failed: %w", lErr)
		}
		s.setCachedAddrs(qname, addrs)
		return addrs, nil
	})
	if err != nil {
		resp := buildDNSResponse(req, qEnd, dnsRcodeFail, nil)
		_, _ = pc.WriteTo(resp, peer)
		return
	}
	addrs, _ := v.([]netip.Addr)
	if len(addrs) == 0 {
		resp := buildDNSResponse(req, qEnd, dnsRcodeFail, nil)
		_, _ = pc.WriteTo(resp, peer)
		return
	}

	resp := buildDNSResponse(req, qEnd, dnsRcodeOK, addrs)
	_, _ = pc.WriteTo(resp, peer)
}

func forwardRawUDPQuery(ctx context.Context, upstreams []string, req []byte) ([]byte, bool) {
	if len(upstreams) == 0 {
		return nil, false
	}
	for _, srv := range upstreams {
		d := net.Dialer{Timeout: 1500 * time.Millisecond}
		c, err := d.DialContext(ctx, "udp4", srv)
		if err != nil {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(req); err != nil {
			_ = c.Close()
			continue
		}
		buf := make([]byte, 2048)
		n, err := c.Read(buf)
		_ = c.Close()
		if err == nil && n >= 12 && buf[0] == req[0] && buf[1] == req[1] {
			return buf[:n], true
		}
	}
	return nil, false
}

func (s *LocalUDPServer) getCachedAddrs(qname string) ([]netip.Addr, bool) {
	s.cacheMu.RLock()
	entry, ok := s.cache[qname]
	s.cacheMu.RUnlock()
	if !ok || time.Now().After(entry.expiresAt) {
		return nil, false
	}
	return append([]netip.Addr(nil), entry.addrs...), true
}

func (s *LocalUDPServer) setCachedAddrs(qname string, addrs []netip.Addr) {
	now := time.Now()
	s.cacheMu.Lock()
	if s.cache == nil {
		s.cache = make(map[string]localDNSCacheEntry)
	}
	if len(s.cache) >= maxLocalDNSCacheEntries {
		for k, v := range s.cache {
			if now.After(v.expiresAt) {
				delete(s.cache, k)
			}
		}
		if len(s.cache) >= maxLocalDNSCacheEntries {
			var oldestKey string
			var oldestExp time.Time
			for k, v := range s.cache {
				if oldestKey == "" || v.expiresAt.Before(oldestExp) {
					oldestKey = k
					oldestExp = v.expiresAt
				}
			}
			if oldestKey != "" {
				delete(s.cache, oldestKey)
			}
		}
	}
	s.cache[qname] = localDNSCacheEntry{
		addrs:     append([]netip.Addr(nil), addrs...),
		expiresAt: now.Add(localDNSCacheTTL),
	}
	s.cacheMu.Unlock()
}

func (s *LocalUDPServer) clearCache() {
	s.cacheMu.Lock()
	s.cache = make(map[string]localDNSCacheEntry)
	s.cacheMu.Unlock()
}

func parseDNSQuestion(pkt []byte) (qname string, qtype uint16, qEnd int, ok bool) {
	if len(pkt) < 12 {
		return "", 0, 0, false
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	// Reject responses (QR=1) and non-standard opcodes (OPCODE != 0) to prevent packet loops.
	if flags&0x8000 != 0 || (flags>>11)&0x0F != 0 {
		return "", 0, 0, false
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return "", 0, 0, false
	}

	pos := 12
	var labels []string
	for {
		if pos >= len(pkt) {
			return "", 0, 0, false
		}
		l := int(pkt[pos])
		pos++
		if l == 0 {
			break
		}
		if l&0xC0 != 0 || pos+l > len(pkt) {
			return "", 0, 0, false
		}
		labels = append(labels, strings.ToLower(string(pkt[pos:pos+l])))
		pos += l
	}

	if pos+4 > len(pkt) {
		return "", 0, 0, false
	}
	qtype = binary.BigEndian.Uint16(pkt[pos : pos+2])
	qEnd = pos + 4
	return strings.Join(labels, "."), qtype, qEnd, true
}

func buildDNSResponse(req []byte, qEnd int, rcode uint16, addrs []netip.Addr) []byte {
	// Filter valid IPv4 answers BEFORE emitting ANCOUNT so the DNS header always matches the answer section.
	validIPs := make([]netip.Addr, 0, len(addrs))
	for _, ip := range addrs {
		if ip.IsValid() && ip.Is4() {
			validIPs = append(validIPs, ip)
		}
	}

	question := req[12:qEnd]
	resp := make([]byte, 0, 12+len(question)+len(validIPs)*16)

	// Header (12 bytes)
	var hdr [12]byte
	hdr[0], hdr[1] = req[0], req[1] // Transaction ID
	rdBit := binary.BigEndian.Uint16(req[2:4]) & 0x0100
	flags := uint16(0x8000) | rdBit | 0x0080 | (rcode & 0x000F) // QR=1, RD, RA=1, RCODE
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], 1)                     // QDCOUNT = 1
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(validIPs))) // ANCOUNT
	resp = append(resp, hdr[:]...)

	// Question section
	resp = append(resp, question...)

	// Answer records (A, TTL=30s)
	for _, ip := range validIPs {
		a4 := ip.As4()
		var rr [16]byte
		rr[0], rr[1] = 0xC0, 0x0C // Pointer to QNAME at offset 12
		binary.BigEndian.PutUint16(rr[2:4], dnsTypeA)
		binary.BigEndian.PutUint16(rr[4:6], dnsClassIN)
		binary.BigEndian.PutUint32(rr[6:10], 30) // Short TTL for fast session cleanup
		binary.BigEndian.PutUint16(rr[10:12], 4) // RDLENGTH = 4
		copy(rr[12:16], a4[:])
		resp = append(resp, rr[:]...)
	}
	return resp
}

func lookupStaticRecord(qname string, records map[string]netip.Addr) (netip.Addr, bool) {
	if len(records) == 0 || qname == "" {
		return netip.Addr{}, false
	}
	// Walk from most-specific (exact) to parent labels in O(labels) with zero allocations.
	cur := qname
	for {
		if ip, ok := records[cur]; ok {
			return ip, true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			return netip.Addr{}, false
		}
		cur = cur[dot+1:]
	}
}

func copyRecords(src map[string]netip.Addr) map[string]netip.Addr {
	out := make(map[string]netip.Addr, len(src))
	for k, v := range src {
		norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(k), "."))
		if norm != "" && v.IsValid() && v.Is4() {
			out[norm] = v
		}
	}
	return out
}
