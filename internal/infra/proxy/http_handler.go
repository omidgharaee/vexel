package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/ports"
)

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func (s *MixedServer) handleHTTP(ctx context.Context, client net.Conn, br *bufio.Reader, router ports.ConnectionRouter) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	// Reject origin-form requests (e.g. direct browser DNS-rebinding GET /path) — require
	// CONNECT or absolute-form HTTP proxy requests (RFC 9110 §9.3 / SSRF mitigation).
	if req.Method != http.MethodConnect && (req.URL == nil || !req.URL.IsAbs()) {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\nProxy request requires CONNECT or absolute URI\r\n")
		return
	}

	host, port := extractHTTPTarget(req)
	if host == "" {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}

	started := time.Now()
	upstream, decision, err := router.DialForTarget(ctx, client.RemoteAddr().String(), host, port)
	if err != nil {
		if errors.Is(err, domain.ErrConnectionBlocked) {
			s.recordStart("HTTP", client, host, port, decision, "blocked", err.Error())
			_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\nBlocked by Vexel rule\r\n")
			return
		}
		s.recordStart("HTTP", client, host, port, decision, "error", err.Error())
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	s.trackConn(upstream)
	defer func() {
		s.untrackConn(upstream)
		_ = upstream.Close()
	}()

	if req.Method == http.MethodConnect {
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		_ = client.SetDeadline(time.Time{})
		logID := s.recordStart("HTTP", client, host, port, decision, "active", "")
		sent, recv := relayBiDirectional(br, client, upstream)
		s.recordFinish(logID, sent, recv, started, "closed", "")
		return
	}

	// Plain HTTP proxy request: strip hop-by-hop proxy headers and preserve Upgrade (WebSocket) if present.
	isUpgrade := strings.Contains(strings.ToLower(req.Header.Get("Connection")), "upgrade") || req.Header.Get("Upgrade") != ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authenticate")
	req.Header.Del("Proxy-Authorization")
	if req.URL.Scheme != "" {
		req.URL.Scheme = ""
		req.URL.Host = ""
	}
	req.RequestURI = ""
	if !isUpgrade {
		req.Header.Set("Connection", "close")
	}

	_ = client.SetDeadline(time.Time{})
	logID := s.recordStart("HTTP", client, host, port, decision, "active", "")
	cw := &countingWriter{w: upstream}
	if err := req.Write(cw); err != nil {
		s.recordFinish(logID, cw.n, 0, started, "error", err.Error())
		return
	}

	if isUpgrade {
		sentMore, recv := relayBiDirectional(br, client, upstream)
		s.recordFinish(logID, cw.n+sentMore, recv, started, "closed", "")
		return
	}

	bp := relayBufPool.Get().(*[]byte)
	recv, copyErr := io.CopyBuffer(client, upstream, *bp)
	relayBufPool.Put(bp)
	status := "closed"
	errMsg := ""
	if copyErr != nil {
		status = "error"
		errMsg = copyErr.Error()
	}
	s.recordFinish(logID, cw.n, recv, started, status, errMsg)
}

func extractHTTPTarget(req *http.Request) (string, string) {
	target := req.Host
	if target == "" && req.URL != nil {
		target = req.URL.Host
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return "", ""
	}

	host, port, err := net.SplitHostPort(target)
	if err == nil {
		return strings.Trim(host, "[]"), port
	}

	// Strip brackets from bare IPv6 literals (e.g. "[2001:db8::1]") so net.JoinHostPort doesn't double-bracket.
	cleanHost := strings.Trim(target, "[]")
	if req.Method == http.MethodConnect {
		return cleanHost, "443"
	}
	if req.URL != nil && strings.EqualFold(req.URL.Scheme, "https") {
		return cleanHost, "443"
	}
	return cleanHost, "80"
}
