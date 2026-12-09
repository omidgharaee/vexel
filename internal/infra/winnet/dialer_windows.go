//go:build windows

package winnet

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"tunnelrouter/internal/domain"
)

// ipUnicastIF is the Winsock2 IPPROTO_IP option (IP_UNICAST_IF = 31)
// that binds an individual outgoing socket to a specific interface index
// in network byte order, without modifying OS routing tables.
const ipUnicastIF = 31

type dnsCacheEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

// WindowsInterfaceDialer implements ports.OutboundDialer and ports.InterfaceResolver
// using per-socket IP_UNICAST_IF binding without touching OS routing tables.
type WindowsInterfaceDialer struct {
	timeout time.Duration

	dnsMu    sync.RWMutex
	dnsCache map[string]dnsCacheEntry
}

// NewWindowsInterfaceDialer constructs a WindowsInterfaceDialer with a connection timeout.
func NewWindowsInterfaceDialer(timeout time.Duration) *WindowsInterfaceDialer {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &WindowsInterfaceDialer{
		timeout:  timeout,
		dnsCache: make(map[string]dnsCacheEntry),
	}
}

// DialInterface establishes an IPv4 TCP connection strictly through the specified network adapter.
func (d *WindowsInterfaceDialer) DialInterface(ctx context.Context, adapter domain.NetworkAdapter, address string) (net.Conn, error) {
	if !adapter.IsUp {
		return nil, fmt.Errorf("%w: adapter %q is down", domain.ErrAdapterUnavailable, adapter.Name)
	}
	localIP, ok := adapter.PrimaryIPv4()
	if !ok {
		return nil, fmt.Errorf("%w: adapter %q has no IPv4 address", domain.ErrAdapterUnavailable, adapter.Name)
	}

	var idxBytes [4]byte
	binary.BigEndian.PutUint32(idxBytes[:], adapter.Index)
	optVal := *(*int32)(unsafe.Pointer(&idxBytes[0]))

	dialer := net.Dialer{
		Timeout:   d.timeout,
		KeepAlive: 30 * time.Second,
		LocalAddr: &net.TCPAddr{IP: net.IP(localIP.AsSlice())},
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if ctrlErr := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, ipUnicastIF, int(optVal))
			}); ctrlErr != nil {
				return ctrlErr
			}
			return sockErr
		},
	}

	return dialer.DialContext(ctx, "tcp4", address)
}

// ResolveIPv4ViaAdapter resolves a domain strictly via the specified adapter using IP_UNICAST_IF.
// It races IP-based DNS-over-HTTPS (port 443, immune to VPN port-53 DNS leak blocks)
// alongside optional custom DNS and adapter DNS servers, caching results briefly in memory.
func (d *WindowsInterfaceDialer) ResolveIPv4ViaAdapter(
	ctx context.Context,
	host string,
	adapter domain.NetworkAdapter,
	customDNS string,
) ([]netip.Addr, error) {
	if !adapter.IsUp {
		return nil, fmt.Errorf("%w: adapter %q is down", domain.ErrAdapterUnavailable, adapter.Name)
	}
	localIP, ok := adapter.PrimaryIPv4()
	if !ok {
		return nil, fmt.Errorf("%w: adapter %q has no IPv4 address", domain.ErrAdapterUnavailable, adapter.Name)
	}

	cacheKey := fmt.Sprintf("%d|%s|%s", adapter.Index, strings.TrimSpace(customDNS), strings.ToLower(host))
	if cached, found := d.getDNSCache(cacheKey); found {
		return cached, nil
	}

	raceCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	type lookupOutcome struct {
		addrs []netip.Addr
		ttl   time.Duration
		err   error
	}

	var tasks []func(context.Context) lookupOutcome

	if trimmed := strings.TrimSpace(customDNS); trimmed != "" {
		if strings.HasPrefix(trimmed, "https://") {
			ep := trimmed
			tasks = append(tasks, func(c context.Context) lookupOutcome {
				addrs, ttl, err := d.queryDoH(c, adapter, localIP, ep, host)
				return lookupOutcome{addrs: addrs, ttl: ttl, err: err}
			})
		} else {
			srv := trimmed
			tasks = append(tasks, func(c context.Context) lookupOutcome {
				addrs, err := d.queryUDP53(c, adapter, localIP, srv, host)
				return lookupOutcome{addrs: addrs, ttl: 2 * time.Minute, err: err}
			})
		}
	}

	// Zero-bootstrap IP-literal DoH endpoints on port 443 (work even when VPN blocks port 53!).
	dohEndpoints := []string{
		"https://8.8.8.8/resolve",
		"https://1.1.1.1/dns-query",
	}
	for _, ep := range dohEndpoints {
		endpoint := ep
		tasks = append(tasks, func(c context.Context) lookupOutcome {
			addrs, ttl, err := d.queryDoH(c, adapter, localIP, endpoint, host)
			return lookupOutcome{addrs: addrs, ttl: ttl, err: err}
		})
	}

	// Also race the adapter's own DHCP DNS servers in case internal corporate domains live there.
	for _, srv := range adapter.DNSServers {
		dnsIP := srv
		tasks = append(tasks, func(c context.Context) lookupOutcome {
			addrs, err := d.queryUDP53(c, adapter, localIP, dnsIP, host)
			return lookupOutcome{addrs: addrs, ttl: 2 * time.Minute, err: err}
		})
	}

	results := make(chan lookupOutcome, len(tasks))
	for _, fn := range tasks {
		task := fn
		go func() {
			results <- task(raceCtx)
		}()
	}

	var lastErr error
	for range tasks {
		res := <-results
		if res.err == nil && len(res.addrs) > 0 {
			cancel()
			d.setDNSCache(cacheKey, res.addrs, res.ttl)
			return res.addrs, nil
		}
		if res.err != nil {
			lastErr = res.err
		}
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("no IPv4 DNS answer for %q via adapter %s", host, adapter.Name)
}

type dohJSONResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Answer"`
}

func (d *WindowsInterfaceDialer) queryDoH(
	ctx context.Context,
	adapter domain.NetworkAdapter,
	localIP netip.Addr,
	endpoint string,
	host string,
) ([]netip.Addr, time.Duration, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, 0, err
	}
	q := u.Query()
	q.Set("name", host)
	q.Set("type", "A")
	u.RawQuery = q.Encode()

	var idxBytes [4]byte
	binary.BigEndian.PutUint32(idxBytes[:], adapter.Index)
	optVal := *(*int32)(unsafe.Pointer(&idxBytes[0]))

	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			dialer := net.Dialer{
				Timeout:   3 * time.Second,
				LocalAddr: &net.TCPAddr{IP: net.IP(localIP.AsSlice())},
				Control: func(_, _ string, c syscall.RawConn) error {
					var sockErr error
					if ctrlErr := c.Control(func(fd uintptr) {
						sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, ipUnicastIF, int(optVal))
					}); ctrlErr != nil {
						return ctrlErr
					}
					return sockErr
				},
			}
			return dialer.DialContext(dialCtx, "tcp4", addr)
		},
	}
	defer transport.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/dns-json")

	client := &http.Client{Transport: transport, Timeout: 4 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("DoH %s returned HTTP %d", endpoint, resp.StatusCode)
	}

	var payload dohJSONResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&payload); err != nil {
		return nil, 0, err
	}
	if payload.Status != 0 {
		return nil, 0, fmt.Errorf("DoH %s status=%d", endpoint, payload.Status)
	}

	seen := make(map[netip.Addr]struct{})
	var addrs []netip.Addr
	minTTL := 300
	for _, ans := range payload.Answer {
		if ans.Type != 1 {
			continue
		}
		if ip, err := netip.ParseAddr(strings.TrimSpace(ans.Data)); err == nil && ip.Is4() {
			if _, dup := seen[ip]; !dup {
				seen[ip] = struct{}{}
				addrs = append(addrs, ip)
			}
			if ans.TTL > 0 && ans.TTL < minTTL {
				minTTL = ans.TTL
			}
		}
	}
	if len(addrs) == 0 {
		return nil, 0, fmt.Errorf("DoH %s returned no A records", endpoint)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	if minTTL < 30 {
		minTTL = 30
	}
	return addrs, time.Duration(minTTL) * time.Second, nil
}

func (d *WindowsInterfaceDialer) queryUDP53(
	ctx context.Context,
	adapter domain.NetworkAdapter,
	localIP netip.Addr,
	dnsServer string,
	host string,
) ([]netip.Addr, error) {
	dnsAddr := dnsServer
	if _, _, err := net.SplitHostPort(dnsAddr); err != nil {
		dnsAddr = net.JoinHostPort(dnsAddr, "53")
	}

	var idxBytes [4]byte
	binary.BigEndian.PutUint32(idxBytes[:], adapter.Index)
	optVal := *(*int32)(unsafe.Pointer(&idxBytes[0]))

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			dialer := net.Dialer{
				Timeout:   2 * time.Second,
				LocalAddr: &net.UDPAddr{IP: net.IP(localIP.AsSlice())},
				Control: func(_, _ string, c syscall.RawConn) error {
					var sockErr error
					if ctrlErr := c.Control(func(fd uintptr) {
						sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, ipUnicastIF, int(optVal))
					}); ctrlErr != nil {
						return ctrlErr
					}
					return sockErr
				},
			}
			return dialer.DialContext(dialCtx, "udp4", dnsAddr)
		},
	}

	lookupCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	ips, err := resolver.LookupIP(lookupCtx, "ip4", host)
	if err != nil {
		return nil, err
	}

	seen := make(map[netip.Addr]struct{}, len(ips))
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		addr := netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]})
		if _, dup := seen[addr]; !dup {
			seen[addr] = struct{}{}
			out = append(out, addr)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no IPv4 answer from %s", dnsAddr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

func (d *WindowsInterfaceDialer) getDNSCache(key string) ([]netip.Addr, bool) {
	d.dnsMu.RLock()
	entry, ok := d.dnsCache[key]
	d.dnsMu.RUnlock()
	if !ok || time.Now().After(entry.expiresAt) {
		return nil, false
	}
	out := append([]netip.Addr(nil), entry.addrs...)
	return out, true
}

func (d *WindowsInterfaceDialer) setDNSCache(key string, addrs []netip.Addr, ttl time.Duration) {
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	d.dnsMu.Lock()
	d.dnsCache[key] = dnsCacheEntry{
		addrs:     append([]netip.Addr(nil), addrs...),
		expiresAt: time.Now().Add(ttl),
	}
	d.dnsMu.Unlock()
}

// DialUpstreamProxy establishes a TCP connection via an upstream socks5:// or http:// proxy.
func (d *WindowsInterfaceDialer) DialUpstreamProxy(ctx context.Context, rawURL string, targetAddr string) (net.Conn, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid upstream proxy URL: %w", err)
	}

	scheme := strings.ToLower(parsed.Scheme)
	proxyHost := parsed.Host
	if proxyHost == "" {
		return nil, errors.New("upstream proxy URL missing host:port")
	}

	baseDialer := net.Dialer{Timeout: d.timeout, KeepAlive: 30 * time.Second}
	conn, err := baseDialer.DialContext(ctx, "tcp", proxyHost)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to upstream proxy %s: %w", proxyHost, err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(d.timeout))
	}

	switch scheme {
	case "socks5", "socks5h":
		if err := handshakeUpstreamSOCKS5(conn, parsed.User, targetAddr); err != nil {
			_ = conn.Close()
			return nil, err
		}
	case "http", "https":
		if err := handshakeUpstreamHTTP(conn, parsed.User, targetAddr); err != nil {
			_ = conn.Close()
			return nil, err
		}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q (use socks5:// or http://)", scheme)
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func handshakeUpstreamSOCKS5(conn net.Conn, user *url.Userinfo, targetAddr string) error {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid target port %q", portStr)
	}

	hasAuth := user != nil && user.Username() != ""
	if hasAuth {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return err
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return err
		}
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return err
	}
	if methodResp[0] != 0x05 {
		return errors.New("upstream SOCKS5 protocol version mismatch")
	}

	switch methodResp[1] {
	case 0x00:
		// No auth required.
	case 0x02:
		if !hasAuth {
			return errors.New("upstream SOCKS5 requires authentication")
		}
		uname := user.Username()
		passwd, _ := user.Password()
		authReq := make([]byte, 0, 3+len(uname)+len(passwd))
		authReq = append(authReq, 0x01, byte(len(uname)))
		authReq = append(authReq, uname...)
		authReq = append(authReq, byte(len(passwd)))
		authReq = append(authReq, passwd...)
		if _, err := conn.Write(authReq); err != nil {
			return err
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return err
		}
		if authResp[1] != 0x00 {
			return errors.New("upstream SOCKS5 authentication failed")
		}
	default:
		return fmt.Errorf("upstream SOCKS5 rejected auth methods (0x%02x)", methodResp[1])
	}

	// Build CONNECT request.
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, 0x01)
		req = append(req, ip.To4()...)
	} else {
		if len(host) > 255 {
			return errors.New("target hostname too long for SOCKS5")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port&0xff))

	if _, err := conn.Write(req); err != nil {
		return err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("upstream SOCKS5 connect rejected (code 0x%02x)", hdr[1])
	}

	// Drain bound address + port.
	switch hdr[3] {
	case 0x01:
		_, err = io.CopyN(io.Discard, conn, 4+2)
	case 0x03:
		var ln [1]byte
		if _, err = io.ReadFull(conn, ln[:]); err == nil {
			_, err = io.CopyN(io.Discard, conn, int64(ln[0])+2)
		}
	case 0x04:
		_, err = io.CopyN(io.Discard, conn, 16+2)
	default:
		return errors.New("upstream SOCKS5 invalid bound address type")
	}
	return err
}

func handshakeUpstreamHTTP(conn net.Conn, user *url.Userinfo, targetAddr string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if user != nil && user.Username() != "" {
		pw, _ := user.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(user.Username() + ":" + pw))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("\r\n")

	if _, err := io.WriteString(conn, b.String()); err != nil {
		return err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("upstream HTTP CONNECT failed: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upstream HTTP proxy returned %s", resp.Status)
	}
	return nil
}
