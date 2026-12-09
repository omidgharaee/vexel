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

func (s *MixedServer) handleHTTP(ctx context.Context, client net.Conn, br *bufio.Reader, router ports.ConnectionRouter) {
	req, err := http.ReadRequest(br)
	if err != nil {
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
	defer func() { _ = upstream.Close() }()

	if req.Method == http.MethodConnect {
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		logID := s.recordStart("HTTP", client, host, port, decision, "active", "")
		sent, recv := relayBiDirectional(br, client, upstream)
		s.recordFinish(logID, sent, recv, started, "closed", "")
		return
	}

	// Plain HTTP proxy request: strip hop-by-hop proxy headers and forward request.
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authenticate")
	req.Header.Del("Proxy-Authorization")
	if req.URL.Scheme != "" {
		req.URL.Scheme = ""
		req.URL.Host = ""
	}
	req.RequestURI = ""
	req.Header.Set("Connection", "close")

	logID := s.recordStart("HTTP", client, host, port, decision, "active", "")
	if err := req.Write(upstream); err != nil {
		s.recordFinish(logID, 0, 0, started, "error", err.Error())
		return
	}
	recv, copyErr := io.Copy(client, upstream)
	status := "closed"
	errMsg := ""
	if copyErr != nil {
		status = "error"
		errMsg = copyErr.Error()
	}
	s.recordFinish(logID, 0, recv, started, status, errMsg)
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
		return host, port
	}

	if req.Method == http.MethodConnect {
		return target, "443"
	}
	return target, "80"
}
