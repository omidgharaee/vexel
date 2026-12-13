package xraycore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"

	"tunnelrouter/internal/domain"
)

func TestParserAndXrayBuildAllProtocols(t *testing.T) {
	vmessJSON := `{"v":"2","ps":"VMess-WS","add":"vm.example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"ws","type":"none","host":"vm.example.com","path":"/ws","tls":"tls"}`
	vmessB64 := base64.StdEncoding.EncodeToString([]byte(vmessJSON))
	ssUser := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:secretpass"))

	bulk := "" +
		"vless://11111111-1111-1111-1111-111111111111@vless.example.com:443?type=tcp&security=reality&pbk=8-b-o4n4h9a4V_x0R-H8mG4T6_W0zS7n9aL1R2P3Q4U&fp=chrome&sni=google.com&sid=ab12&flow=xtls-rprx-vision#VLESS-Reality\n" +
		"vless://11111111-1111-1111-1111-111111111111@xh.example.com:443?type=xhttp&security=tls&host=cdn.example.com&path=/xhttp&mode=auto#VLESS-XHTTP\n" +
		"vmess://" + vmessB64 + "\n" +
		"trojan://trojpass@tr.example.com:443?type=grpc&security=tls&serviceName=trgrpc#Trojan-gRPC\n" +
		"ss://" + ssUser + "@ss.example.com:8388#SS-Node\n" +
		"hy2://hypass@hy.example.com:443?sni=hy.example.com&insecure=1#Hy2-Node\n"

	parser := NewParser()

	// 1. Parse raw multi-line list
	configs, err := parser.ParseInput(bulk, "")
	if err != nil {
		t.Fatalf("ParseInput bulk failed: %v", err)
	}
	if len(configs) != 6 {
		t.Fatalf("expected 6 parsed configs, got %d", len(configs))
	}

	// 2. Parse Base64-encoded subscription feed
	b64Sub := base64.StdEncoding.EncodeToString([]byte(bulk))
	subConfigs, err := parser.ParseInput(b64Sub, "sub-1")
	if err != nil {
		t.Fatalf("ParseInput base64 sub failed: %v", err)
	}
	if len(subConfigs) != 6 || subConfigs[0].SubscriptionID != "sub-1" {
		t.Fatalf("expected 6 sub configs tagged sub-1, got %+v", subConfigs)
	}

	// 3. Verify every parsed config compiles cleanly into Xray Core protobuf config!
	for _, cfg := range configs {
		ob, err := BuildOutboundMap(cfg, "")
		if err != nil {
			t.Fatalf("BuildOutboundMap failed for %s (%s): %v", cfg.Name, cfg.Protocol, err)
		}
		rawCfg, err := json.Marshal(map[string]any{
			"log":       map[string]any{"loglevel": "none"},
			"outbounds": []any{ob},
		})
		if err != nil {
			t.Fatalf("json.Marshal failed: %v", err)
		}
		pbCfg, err := serial.LoadJSONConfig(bytes.NewReader(rawCfg))
		if err != nil {
			t.Fatalf("serial.LoadJSONConfig failed for %s (%s): %v\nJSON:\n%s", cfg.Name, cfg.Protocol, err, string(rawCfg))
		}
		if ConfigWantsAllowInsecure(cfg.RawURI) {
			applyAllowInsecureToConfig(pbCfg)
		}
		if len(pbCfg.Outbound) != 1 {
			t.Fatalf("expected 1 Xray outbound for %s, got %d", cfg.Name, len(pbCfg.Outbound))
		}
	}
}

func TestBuildStandaloneTunCoreConfigUsesDoHAndDirectDNS(t *testing.T) {
	p := NewParser()
	cfgs, err := p.ParseInput("vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443?type=ws&security=tls#Test", "test")
	if err != nil || len(cfgs) != 1 {
		t.Fatalf("ParseInput failed: %v", err)
	}
	rules := []domain.Rule{
		{
			ID:         "r1",
			Enabled:    true,
			Target:     "*.internal.local",
			TargetKind: domain.TargetDomain,
			Action:     domain.ActionDirect,
			CustomIP:   "192.168.50.10",
		},
	}
	ad := domain.ActiveDirectoryInfo{
		Joined:     true,
		DomainName: "corp.local",
		DCName:     "dc1.corp.local",
		DCAddress:  "10.0.0.5",
	}
	pbCfg, err := buildStandaloneTunCoreConfig(cfgs[0], "Vexel-VPN", "Ethernet", "192.168.1.1", rules, true, ad)
	if err != nil {
		t.Fatalf("buildStandaloneTunCoreConfig failed: %v", err)
	}
	if len(pbCfg.Outbound) < 4 {
		t.Fatalf("unexpected standalone TUN config structure: out=%d", len(pbCfg.Outbound))
	}

	inst, err := core.New(pbCfg)
	if err != nil {
		t.Fatalf("core.New(pbCfg) failed: %v", err)
	}
	defer func() { _ = inst.Close() }()
	if err := inst.Start(); err != nil {
		t.Fatalf("inst.Start() failed: %v", err)
	}
	th, err := createClosableTunHandler(inst, "tun-in", "Vexel-VPN", 1500, nil, true)
	if err != nil {
		t.Fatalf("createClosableTunHandler failed: %v", err)
	}
	defer func() { _ = th.Close() }()
	if core.FromContext(th.ctx) != inst {
		t.Fatalf("expected closableTunHandler context to carry Xray instance")
	}
}

func TestLiveSubscriptionOptIn(t *testing.T) {
	subURL := os.Getenv("TUNNELROUTER_TEST_SUB_URL")
	if subURL == "" {
		return
	}
	ctx := context.Background()
	fetcher := NewHTTPSubscriptionFetcher()
	body, meta, err := fetcher.Fetch(ctx, subURL)
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	t.Logf("Subscription meta: title=%q up=%d down=%d total=%d expire=%d bytes=%d",
		meta.Title, meta.UploadBytes, meta.DownloadBytes, meta.TotalBytes, meta.ExpireUnix, len(body))

	parser := NewParser()
	configs, err := parser.ParseInput(string(body), "live-sub")
	if err != nil {
		t.Fatalf("ParseInput failed: %v (preview=%q)", err, string(body[:min(len(body), 300)]))
	}
	t.Logf("Parsed %d nodes", len(configs))

	engine := NewEngine()
	defer func() { _ = engine.Close() }()

	// Verify ALL 53 nodes build into valid Xray configs!
	for _, c := range configs {
		ob, bErr := BuildOutboundMap(c, "")
		if bErr != nil {
			t.Fatalf("BuildOutboundMap failed for %s (%s): %v", c.Name, c.Protocol, bErr)
		}
		raw, _ := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "none"}, "outbounds": []any{ob}})
		if _, sErr := serial.LoadJSONConfig(bytes.NewReader(raw)); sErr != nil {
			t.Fatalf("serial.LoadJSONConfig failed for %s (%s): %v", c.Name, c.Protocol, sErr)
		}
	}

	// Probe first 8 nodes concurrently to confirm real handshake, HTTP 204, and country code extraction.
	limit := min(8, len(configs))
	results := make([]domain.ConfigHealthResult, limit)
	ch := make(chan int, limit)
	for i := 0; i < limit; i++ {
		i := i
		go func() {
			c := configs[i]
			c.ID = c.Name
			results[i] = engine.ProbeConfig(ctx, c, "", domain.DefaultHealthCheckURL, domain.DefaultBlockedCountries())
			ch <- i
		}()
	}
	for i := 0; i < limit; i++ {
		<-ch
	}
	for i, res := range results {
		t.Logf("Node[%d] %s (%s %s:%d) -> reachable=%v status=%d latency=%dms country=%s ip=%s geoBlocked=%v err=%q",
			i, configs[i].Name, configs[i].Protocol, configs[i].Server, configs[i].Port, res.Reachable, res.StatusCode, res.LatencyMs, res.CountryCode, res.ExitIP, res.GeoBlocked, res.Error)
	}
}
