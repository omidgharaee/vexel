package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/ports"
)

const (
	socks5Version        = 0x05
	socks5MethodNoAuth   = 0x00
	socks5MethodNoAccept = 0xFF
	socks5CmdConnect     = 0x01
	socks5CmdUDPAssoc    = 0x03
	socks5AddrIPv4       = 0x01
	socks5AddrDomain     = 0x03
	socks5AddrIPv6       = 0x04
	socks5RepSucceeded   = 0x00
	socks5RepGeneralFail = 0x01
	socks5RepNotAllowed  = 0x02
	socks5RepCmdUnsupp   = 0x07
	socks5RepAddrUnsupp  = 0x08
)

func (s *MixedServer) handleSOCKS5(ctx context.Context, client net.Conn, br *bufio.Reader, router ports.ConnectionRouter) {
	// 1. Greeting: VER | NMETHODS | METHODS...
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != socks5Version {
		return
	}
	nMethods := int(hdr[1])
	if nMethods == 0 {
		_, _ = client.Write([]byte{socks5Version, socks5MethodNoAccept})
		return
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	offersNoAuth := false
	for _, m := range methods {
		if m == socks5MethodNoAuth {
			offersNoAuth = true
			break
		}
	}
	if !offersNoAuth {
		_, _ = client.Write([]byte{socks5Version, socks5MethodNoAccept})
		return
	}
	if _, err := client.Write([]byte{socks5Version, socks5MethodNoAuth}); err != nil {
		return
	}

	// 2. Request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil || reqHdr[0] != socks5Version {
		return
	}

	var host string
	switch reqHdr[3] {
	case socks5AddrIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case socks5AddrDomain:
		var ln [1]byte
		if _, err := io.ReadFull(br, ln[:]); err != nil {
			return
		}
		if ln[0] == 0 {
			_ = writeSOCKS5Reply(client, socks5RepAddrUnsupp)
			return
		}
		buf := make([]byte, ln[0])
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		host = string(buf)
	case socks5AddrIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_ = writeSOCKS5Reply(client, socks5RepAddrUnsupp)
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:])))

	switch reqHdr[1] {
	case socks5CmdConnect:
		s.handleSOCKS5Connect(ctx, client, br, router, host, port)
	case socks5CmdUDPAssoc:
		s.handleSOCKS5UDPAssociate(ctx, client)
	default:
		_ = writeSOCKS5Reply(client, socks5RepCmdUnsupp)
	}
}

func (s *MixedServer) handleSOCKS5Connect(ctx context.Context, client net.Conn, br *bufio.Reader, router ports.ConnectionRouter, host, port string) {
	started := time.Now()
	upstream, decision, err := router.DialForTarget(ctx, client.RemoteAddr().String(), host, port)
	if err != nil {
		if errors.Is(err, domain.ErrConnectionBlocked) {
			s.recordStart("SOCKS5", client, host, port, decision, "blocked", err.Error())
			_ = writeSOCKS5Reply(client, socks5RepNotAllowed)
			return
		}
		s.recordStart("SOCKS5", client, host, port, decision, "error", err.Error())
		_ = writeSOCKS5Reply(client, socks5RepGeneralFail)
		return
	}
	s.trackConn(upstream)
	defer func() {
		s.untrackConn(upstream)
		_ = upstream.Close()
	}()

	if err := writeSOCKS5Reply(client, socks5RepSucceeded); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})

	logID := s.recordStart("SOCKS5", client, host, port, decision, "active", "")
	sent, recv := relayBiDirectional(br, client, upstream)
	s.recordFinish(logID, sent, recv, started, "closed", "")
}

// handleSOCKS5UDPAssociate implements RFC 1928 §7 UDP ASSOCIATE on a local UDP relay socket
// matching the TCP control connection's bound interface, torn down when the TCP session closes.
func (s *MixedServer) handleSOCKS5UDPAssociate(ctx context.Context, client net.Conn) {
	bindIP := "127.0.0.1"
	if tcpLocal, ok := client.LocalAddr().(*net.TCPAddr); ok && tcpLocal.IP != nil {
		if ip4 := tcpLocal.IP.To4(); ip4 != nil {
			bindIP = ip4.String()
		}
	}
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(bindIP), Port: 0})
	if err != nil {
		_ = writeSOCKS5Reply(client, socks5RepGeneralFail)
		return
	}
	defer func() { _ = udpConn.Close() }()

	bound := udpConn.LocalAddr().(*net.UDPAddr)
	ip4 := bound.IP.To4()
	if ip4 == nil {
		ip4 = net.IPv4(127, 0, 0, 1)
	}
	resp := []byte{
		socks5Version, socks5RepSucceeded, 0x00, socks5AddrIPv4,
		ip4[0], ip4[1], ip4[2], ip4[3],
		byte(bound.Port >> 8), byte(bound.Port & 0xff),
	}
	if _, err := client.Write(resp); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})

	var clientIP net.IP
	if tcpRem, ok := client.RemoteAddr().(*net.TCPAddr); ok {
		clientIP = tcpRem.IP
	}

	relayCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Relay UDP datagrams while TCP control connection remains open.
	go func() {
		defer cancel()
		buf := make([]byte, 65535)
		var clientUDPAddr *net.UDPAddr
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(2 * time.Minute))
			n, from, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if relayCtx.Err() != nil {
				return
			}
			if clientIP != nil && !from.IP.Equal(clientIP) && !from.IP.IsLoopback() {
				continue
			}
			// Client -> Target SOCKS5 UDP packet: RSV(2) | FRAG(1) | ATYP(1) | DST.ADDR | DST.PORT | DATA
			if clientUDPAddr == nil || (from.IP.Equal(clientUDPAddr.IP) && from.Port == clientUDPAddr.Port) {
				if n < 10 || buf[2] != 0 { // fragmentation unsupported per RFC 1928
					continue
				}
				clientUDPAddr = from
				dstAddr, payloadOff, ok := parseSOCKS5UDPHeader(buf[:n])
				if !ok || payloadOff >= n {
					continue
				}
				_, _ = udpConn.WriteToUDP(buf[payloadOff:n], dstAddr)
				continue
			}
			// Target -> Client reply: wrap with SOCKS5 UDP header.
			if clientUDPAddr != nil {
				if f4 := from.IP.To4(); f4 != nil {
					pkt := make([]byte, 10+n)
					pkt[3] = socks5AddrIPv4
					copy(pkt[4:8], f4)
					binary.BigEndian.PutUint16(pkt[8:10], uint16(from.Port))
					copy(pkt[10:], buf[:n])
					_, _ = udpConn.WriteToUDP(pkt, clientUDPAddr)
				}
			}
		}
	}()

	// Block until TCP control connection closes or context cancels (RFC 1928 §7).
	var drain [1]byte
	_, _ = client.Read(drain[:])
	cancel()
}

func parseSOCKS5UDPHeader(pkt []byte) (*net.UDPAddr, int, bool) {
	if len(pkt) < 7 {
		return nil, 0, false
	}
	switch pkt[3] {
	case socks5AddrIPv4:
		if len(pkt) < 10 {
			return nil, 0, false
		}
		ip := make(net.IP, 4)
		copy(ip, pkt[4:8])
		port := int(binary.BigEndian.Uint16(pkt[8:10]))
		return &net.UDPAddr{IP: ip, Port: port}, 10, true
	case socks5AddrDomain:
		dLen := int(pkt[4])
		if dLen == 0 || len(pkt) < 7+dLen {
			return nil, 0, false
		}
		host := string(pkt[5 : 5+dLen])
		port := int(binary.BigEndian.Uint16(pkt[5+dLen : 7+dLen]))
		ips, err := net.LookupIP(host)
		if err != nil {
			return nil, 0, false
		}
		for _, ip := range ips {
			if ip4 := ip.To4(); ip4 != nil {
				return &net.UDPAddr{IP: ip4, Port: port}, 7 + dLen, true
			}
		}
		return nil, 0, false
	case socks5AddrIPv6:
		if len(pkt) < 22 {
			return nil, 0, false
		}
		ip := make(net.IP, 16)
		copy(ip, pkt[4:20])
		port := int(binary.BigEndian.Uint16(pkt[20:22]))
		return &net.UDPAddr{IP: ip, Port: port}, 22, true
	default:
		return nil, 0, false
	}
}

func writeSOCKS5Reply(w io.Writer, rep byte) error {
	resp := []byte{socks5Version, rep, 0x00, socks5AddrIPv4, 0, 0, 0, 0, 0, 0}
	_, err := w.Write(resp)
	return err
}
