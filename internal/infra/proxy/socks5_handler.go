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
	socks5CmdConnect     = 0x01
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
	if nMethods > 0 {
		if _, err := io.CopyN(io.Discard, br, int64(nMethods)); err != nil {
			return
		}
	}
	// Select "No Authentication Required" (0x00).
	if _, err := client.Write([]byte{socks5Version, 0x00}); err != nil {
		return
	}

	// 2. Request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil || reqHdr[0] != socks5Version {
		return
	}
	if reqHdr[1] != socks5CmdConnect {
		writeSOCKS5Reply(client, socks5RepCmdUnsupp)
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
		writeSOCKS5Reply(client, socks5RepAddrUnsupp)
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:])))

	started := time.Now()
	upstream, decision, err := router.DialForTarget(ctx, client.RemoteAddr().String(), host, port)
	if err != nil {
		if errors.Is(err, domain.ErrConnectionBlocked) {
			s.recordStart("SOCKS5", client, host, port, decision, "blocked", err.Error())
			writeSOCKS5Reply(client, socks5RepNotAllowed)
			return
		}
		s.recordStart("SOCKS5", client, host, port, decision, "error", err.Error())
		writeSOCKS5Reply(client, socks5RepGeneralFail)
		return
	}
	defer func() { _ = upstream.Close() }()

	if err := writeSOCKS5Reply(client, socks5RepSucceeded); err != nil {
		return
	}

	logID := s.recordStart("SOCKS5", client, host, port, decision, "active", "")
	sent, recv := relayBiDirectional(br, client, upstream)
	s.recordFinish(logID, sent, recv, started, "closed", "")
}

func writeSOCKS5Reply(w io.Writer, rep byte) error {
	resp := []byte{socks5Version, rep, 0x00, socks5AddrIPv4, 0, 0, 0, 0, 0, 0}
	_, err := w.Write(resp)
	return err
}
