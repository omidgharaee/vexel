package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/infra/telemetry"
)

type stubRouter struct {
	blockHost string
}

func (r *stubRouter) DialForTarget(ctx context.Context, _ string, host, port string) (net.Conn, domain.RouteDecision, error) {
	if host == r.blockHost {
		return nil, domain.RouteDecision{
			Action: domain.ActionBlock,
			Reason: "blocked by test rule",
		}, domain.ErrConnectionBlocked
	}
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	return conn, domain.RouteDecision{
		Action:       domain.ActionDirect,
		Reason:       "test direct",
		OutboundName: "Loopback",
	}, err
}

func startEchoServer(t *testing.T) (string, int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen failed: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, func() { _ = ln.Close() }
}

func TestMixedServerHTTPConnectAndSOCKS5(t *testing.T) {
	echoHost, echoPort, stopEcho := startEchoServer(t)
	defer stopEcho()
	echoAddr := net.JoinHostPort(echoHost, strconv.Itoa(echoPort))

	rec := telemetry.NewRingRecorder(50)
	srv := NewMixedServer(rec)
	if err := srv.Start("127.0.0.1:0", &stubRouter{blockHost: "blocked.test"}); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = srv.Stop(context.Background()) }()

	// 1. Verify HTTP CONNECT tunnel
	c1, err := net.DialTimeout("tcp", srv.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy failed: %v", err)
	}
	defer c1.Close()

	_, _ = io.WriteString(c1, "CONNECT "+echoAddr+" HTTP/1.1\r\nHost: "+echoAddr+"\r\n\r\n")
	br1 := bufio.NewReader(c1)
	resp, err := http.ReadResponse(br1, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("HTTP CONNECT failed: resp=%v err=%v", resp, err)
	}
	_, _ = io.WriteString(c1, "hello-http")
	buf := make([]byte, 10)
	if _, err := io.ReadFull(br1, buf); err != nil || string(buf) != "hello-http" {
		t.Fatalf("HTTP CONNECT echo mismatch: got %q err=%v", string(buf), err)
	}
	_ = c1.Close()

	// 2. Verify SOCKS5 CONNECT tunnel
	c2, err := net.DialTimeout("tcp", srv.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy for socks5 failed: %v", err)
	}
	defer c2.Close()

	_, _ = c2.Write([]byte{0x05, 0x01, 0x00})
	var m [2]byte
	if _, err := io.ReadFull(c2, m[:]); err != nil || m[0] != 0x05 || m[1] != 0x00 {
		t.Fatalf("SOCKS5 greeting failed: %v %v", m, err)
	}
	ip4 := net.ParseIP(echoHost).To4()
	req := []byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(echoPort >> 8), byte(echoPort & 0xff)}
	_, _ = c2.Write(req)
	var rep [10]byte
	if _, err := io.ReadFull(c2, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("SOCKS5 connect failed: rep=%v err=%v", rep, err)
	}
	_, _ = io.WriteString(c2, "hello-s5!!")
	buf2 := make([]byte, 10)
	if _, err := io.ReadFull(c2, buf2); err != nil || string(buf2) != "hello-s5!!" {
		t.Fatalf("SOCKS5 echo mismatch: got %q err=%v", string(buf2), err)
	}
	_ = c2.Close()

	// 3. Verify HTTP CONNECT block rule
	c3, err := net.DialTimeout("tcp", srv.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy for block test failed: %v", err)
	}
	defer c3.Close()
	_, _ = io.WriteString(c3, "CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\r\n")
	br3 := bufio.NewReader(c3)
	line, _ := br3.ReadString('\n')
	if !strings.Contains(line, "403") {
		t.Fatalf("expected 403 Forbidden for blocked host, got %q", line)
	}

	stats, _ := rec.Snapshot(10)
	if stats.TotalConnections != 3 || stats.BlockedCount != 1 {
		t.Fatalf("unexpected telemetry stats: %+v", stats)
	}
}

func TestMixedServerHardeningRejectsMalformedRequests(t *testing.T) {
	rec := telemetry.NewRingRecorder(20)
	srv := NewMixedServer(rec)
	if err := srv.Start("127.0.0.1:0", &stubRouter{}); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = srv.Stop(context.Background()) }()

	// 1. Origin-form HTTP request (non-proxy GET /path) must return 400 Bad Request, not leak/proxy!
	c1, err := net.DialTimeout("tcp", srv.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy failed: %v", err)
	}
	defer c1.Close()
	_, _ = io.WriteString(c1, "GET /admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
	line, _ := bufio.NewReader(c1).ReadString('\n')
	if !strings.Contains(line, "400") {
		t.Fatalf("expected 400 Bad Request for origin-form HTTP request, got %q", line)
	}

	// 2. SOCKS5 client offering ONLY username/password (0x02, no 0x00) must get 0x05 0xFF rejection.
	c2, err := net.DialTimeout("tcp", srv.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy failed: %v", err)
	}
	defer c2.Close()
	_, _ = c2.Write([]byte{0x05, 0x01, 0x02})
	var m [2]byte
	if _, err := io.ReadFull(c2, m[:]); err != nil || m[0] != 0x05 || m[1] != 0xFF {
		t.Fatalf("expected SOCKS5 [0x05, 0xFF] when 0x00 not offered, got %v err=%v", m, err)
	}
}
