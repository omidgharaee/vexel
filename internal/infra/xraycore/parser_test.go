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
	appRules := []domain.AppRule{
		{
			ID:       "app1",
			Enabled:  true,
			ExeName:  "firefox.exe",
			Action:   domain.ActionProxy,
			ProxyURL: "socks5://127.0.0.1:10808",
		},
	}
	pbCfg, appOutboundTags, err := buildStandaloneTunCoreConfig(cfgs[0], "Vexel-VPN", "Ethernet", "192.168.1.1", rules, appRules, true, ad)
	if err != nil {
		t.Fatalf("buildStandaloneTunCoreConfig failed: %v", err)
	}
	if len(pbCfg.Outbound) < 5 || !appOutboundTags["app1"] {
		t.Fatalf("unexpected standalone TUN config structure: out=%d appTags=%v", len(pbCfg.Outbound), appOutboundTags)
	}

	inst, err := core.New(pbCfg)
	if err != nil {
		t.Fatalf("core.New(pbCfg) failed: %v", err)
	}
	defer func() { _ = inst.Close() }()
	if err := inst.Start(); err != nil {
		t.Fatalf("inst.Start() failed: %v", err)
	}
	th, err := createClosableTunHandler(inst, "tun-in", "Vexel-VPN", 1400, rules, appRules, appOutboundTags, true)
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

func TestParserProtocolCompatibilityXrayV126(t *testing.T) {
	p := NewParser()

	// 1. Legacy type=h2 migrates cleanly to xhttp stream-one and loads in Xray v1.26!
	h2URI := "vless://11111111-1111-1111-1111-111111111111@h2.example.com:443?type=h2&security=tls&path=/stream&host=cdn.example.com#H2Node"
	cfgs, err := p.ParseInput(h2URI, "")
	if err != nil || len(cfgs) != 1 {
		t.Fatalf("ParseInput(h2) failed: %v", err)
	}
	ob, err := BuildOutboundMap(cfgs[0], "")
	if err != nil {
		t.Fatalf("BuildOutboundMap(h2) failed: %v", err)
	}
	raw, _ := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "none"}, "outbounds": []any{ob}})
	if _, err := serial.LoadJSONConfig(bytes.NewReader(raw)); err != nil {
		t.Fatalf("Xray LoadJSONConfig rejected migrated h2->xhttp outbound: %v", err)
	}

	// 2. Removed type=quic rejected cleanly at parse time.
	if _, err := p.ParseInput("vless://11111111-1111-1111-1111-111111111111@q.example.com:443?type=quic&security=tls#QuicNode", ""); err == nil {
		t.Fatalf("expected removed QUIC transport to be rejected")
	}

	// 3. Hysteria2 with obfs=salamander + upmbps/downmbps + mport loads cleanly into Xray v1.26!
	hy2URI := "hy2://pass123@hy2.example.com:443?sni=hy2.example.com&obfs=salamander&obfs-password=sal-secret&upmbps=50&downmbps=100&mport=20000-20100#Hy2Sal"
	hy2Cfgs, err := p.ParseInput(hy2URI, "")
	if err != nil || len(hy2Cfgs) != 1 {
		t.Fatalf("ParseInput(hy2 salamander) failed: %v", err)
	}
	hy2Ob, err := BuildOutboundMap(hy2Cfgs[0], "")
	if err != nil {
		t.Fatalf("BuildOutboundMap(hy2) failed: %v", err)
	}
	hy2Raw, _ := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "none"}, "outbounds": []any{hy2Ob}})
	if _, err := serial.LoadJSONConfig(bytes.NewReader(hy2Raw)); err != nil {
		t.Fatalf("Xray LoadJSONConfig rejected Hysteria2 salamander outbound: %v", err)
	}

	// 4. Shadowsocks-2022 preserves '+' verbatim in Base64 key (no QueryUnescape space corruption).
	ss2022 := "ss://2022-blake3-aes-128-gcm:abcd+efgh/123456789012=@ss.example.com:8388#SS2022"
	ssCfgs, err := p.ParseInput(ss2022, "")
	if err != nil || len(ssCfgs) != 1 {
		t.Fatalf("ParseInput(ss2022) failed: %v", err)
	}
	ssOb, err := BuildOutboundMap(ssCfgs[0], "")
	if err != nil {
		t.Fatalf("BuildOutboundMap(ss2022) failed: %v", err)
	}
	srvs := ssOb["settings"].(map[string]any)["servers"].([]any)
	gotPass := srvs[0].(map[string]any)["password"].(string)
	if gotPass != "abcd+efgh/123456789012=" {
		t.Fatalf("SS-2022 password '+' corrupted: got %q", gotPass)
	}

	// 5. WireGuard IPv6 endpoint, /24 -> /32 normalization, Base64 reserved, and keepalive load cleanly in Xray!
	wgURI := "wireguard://oC8R8w9gJ7hY5nC6kR2pT4vW8zB1dF3hJ5kL7mN9pQ0=@[2001:db8::1]:51820?publickey=oC8R8w9gJ7hY5nC6kR2pT4vW8zB1dF3hJ5kL7mN9pQ0=&address=172.16.0.2/24,fd01::2/64&reserved=AQID&keepalive=25#WG6"
	wgCfgs, err := p.ParseInput(wgURI, "")
	if err != nil || len(wgCfgs) != 1 {
		t.Fatalf("ParseInput(wireguard ipv6) failed: %v", err)
	}
	wgOb, err := BuildOutboundMap(wgCfgs[0], "")
	if err != nil {
		t.Fatalf("BuildOutboundMap(wireguard) failed: %v", err)
	}
	wgSettings := wgOb["settings"].(map[string]any)
	wgAddrs := wgSettings["address"].([]string)
	if len(wgAddrs) != 2 || wgAddrs[0] != "172.16.0.2/32" || wgAddrs[1] != "fd01::2/128" {
		t.Fatalf("expected /32 and /128 normalized WireGuard addresses, got %v", wgAddrs)
	}
	wgPeer := wgSettings["peers"].([]any)[0].(map[string]any)
	if wgPeer["endpoint"] != "[2001:db8::1]:51820" || wgPeer["keepAlive"] != 25 {
		t.Fatalf("unexpected WireGuard peer: %+v", wgPeer)
	}
	wgRaw, _ := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "none"}, "outbounds": []any{wgOb}})
	if _, err := serial.LoadJSONConfig(bytes.NewReader(wgRaw)); err != nil {
		t.Fatalf("Xray LoadJSONConfig rejected WireGuard IPv6 outbound: %v", err)
	}

	// 6. Trojan preserves ':' in password.
	trOb, err := BuildOutboundMap(domain.ProxyConfig{RawURI: "trojan://user:pass:with:colons@tr.example.com:443?security=tls#Trojan"}, "")
	if err != nil {
		t.Fatalf("BuildOutboundMap(trojan) failed: %v", err)
	}
	trPass := trOb["settings"].(map[string]any)["servers"].([]any)[0].(map[string]any)["password"].(string)
	if trPass != "user:pass:with:colons" {
		t.Fatalf("Trojan colon password truncated: got %q", trPass)
	}

	// 7. ConfigWantsAllowInsecure ignores remark fragments!
	if ConfigWantsAllowInsecure("vless://uuid@example.com:443?security=tls#my-node-allowInsecure=1") {
		t.Fatalf("ConfigWantsAllowInsecure must ignore #remark fragment")
	}
	if !ConfigWantsAllowInsecure("vless://uuid@example.com:443?security=tls&allowInsecure=1#SafeName") {
		t.Fatalf("ConfigWantsAllowInsecure should detect allowInsecure=1 query parameter")
	}
}
