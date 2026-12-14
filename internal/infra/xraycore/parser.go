package xraycore

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"tunnelrouter/internal/domain"
)

const maxParsedSubscriptionNodes = 5000

// Parser converts single share links, base64/text subscription feeds, and Xray JSON configs
// into normalized domain.ProxyConfig items and Xray JSON outbound maps.
type Parser struct{}

// NewParser constructs a Parser instance.
func NewParser() *Parser {
	return &Parser{}
}

// ParseInput extracts one or more ProxyConfig entries from raw share links, base64 subscriptions, or Xray JSON.
func (p *Parser) ParseInput(raw string, subscriptionID string) ([]domain.ProxyConfig, error) {
	cleaned := strings.TrimPrefix(strings.TrimSpace(raw), "\ufeff")
	if cleaned == "" {
		return nil, domain.ErrInvalidConfigURI
	}

	if strings.HasPrefix(cleaned, "{") || strings.HasPrefix(cleaned, "[") {
		if items, ok := parseJSONConfigs(cleaned, subscriptionID); ok && len(items) > 0 {
			return items, nil
		}
	}

	// Standard subscription feeds are often Base64-encoded newline-separated share links.
	textPayload := cleaned
	if !strings.Contains(cleaned, "://") {
		if decoded, err := decodeFlexibleBase64(cleaned); err == nil {
			decStr := strings.TrimSpace(string(decoded))
			if strings.HasPrefix(decStr, "{") || strings.HasPrefix(decStr, "[") {
				if items, ok := parseJSONConfigs(decStr, subscriptionID); ok && len(items) > 0 {
					return items, nil
				}
			}
			if strings.Contains(decStr, "://") {
				textPayload = decStr
			}
		}
	}

	lines := splitNonEmptyLines(textPayload)
	limit := len(lines)
	if limit > maxParsedSubscriptionNodes {
		limit = maxParsedSubscriptionNodes
	}
	out := make([]domain.ProxyConfig, 0, limit)
	now := time.Now().UTC()

	for _, line := range lines {
		if len(out) >= maxParsedSubscriptionNodes {
			break
		}
		cfg, err := parseSingleURI(line, subscriptionID, now)
		if err != nil {
			continue
		}
		out = append(out, cfg)
	}

	if len(out) == 0 {
		return nil, domain.ErrInvalidConfigURI
	}
	return out, nil
}

// BuildOutboundMap converts any domain.ProxyConfig into an Xray JSON outbound object.
func BuildOutboundMap(cfg domain.ProxyConfig, directIface string) (map[string]any, error) {
	raw := strings.TrimSpace(cfg.RawURI)
	if raw == "" {
		return nil, domain.ErrInvalidConfigURI
	}

	var outbound map[string]any
	var err error

	if strings.HasPrefix(raw, "{") {
		var parsed map[string]any
		if jsonErr := json.Unmarshal([]byte(raw), &parsed); jsonErr != nil {
			return nil, fmt.Errorf("%w: %v", domain.ErrInvalidConfigURI, jsonErr)
		}
		outbound = parsed
	} else {
		outbound, err = uriToOutboundMap(raw)
		if err != nil {
			return nil, err
		}
	}

	outbound["tag"] = "proxy"
	if ss, ok := outbound["streamSettings"].(map[string]any); ok && ss != nil {
		if ts, ok := ss["tlsSettings"].(map[string]any); ok && ts != nil {
			delete(ts, "allowInsecure")
			delete(ts, "verifyPeerCertInNames")
		}
	}
	if directIface != "" {
		ss, _ := outbound["streamSettings"].(map[string]any)
		if ss == nil {
			ss = map[string]any{}
			outbound["streamSettings"] = ss
		}
		sockopt, _ := ss["sockopt"].(map[string]any)
		if sockopt == nil {
			sockopt = map[string]any{}
			ss["sockopt"] = sockopt
		}
		sockopt["interface"] = directIface
	}
	return outbound, nil
}

// ConfigWantsAllowInsecure checks whether a raw share link or JSON explicitly requested allowInsecure/insecure TLS.
// It inspects parsed query parameters or JSON fields rather than substring-matching remarks/fragments.
func ConfigWantsAllowInsecure(rawURI string) bool {
	trimmed := strings.TrimSpace(rawURI)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
			return false
		}
		return jsonMapWantsAllowInsecure(obj)
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "vmess://") {
		body := strings.TrimPrefix(trimmed, "vmess://")
		if hash := strings.IndexByte(body, '#'); hash >= 0 {
			body = body[:hash]
		}
		if dec, err := decodeFlexibleBase64(body); err == nil {
			var obj map[string]any
			if json.Unmarshal(dec, &obj) == nil {
				return jsonMapWantsAllowInsecure(obj)
			}
		}
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	for key, vals := range u.Query() {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "allowinsecure", "insecure", "skip-cert-verify", "skip_cert_verify":
			for _, v := range vals {
				lv := strings.ToLower(strings.TrimSpace(v))
				if lv == "1" || lv == "true" || lv == "yes" {
					return true
				}
			}
		}
	}
	return false
}

func jsonMapWantsAllowInsecure(m map[string]any) bool {
	for k, v := range m {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "allowinsecure" || lk == "insecure" || lk == "skip-cert-verify" {
			switch tv := v.(type) {
			case bool:
				if tv {
					return true
				}
			case string:
				lv := strings.ToLower(strings.TrimSpace(tv))
				if lv == "1" || lv == "true" {
					return true
				}
			case float64:
				if tv == 1 {
					return true
				}
			}
		}
		if sub, ok := v.(map[string]any); ok {
			if jsonMapWantsAllowInsecure(sub) {
				return true
			}
		}
	}
	return false
}

// ConfigFingerprint computes a stable hash for caching Xray instances cleanly.
func ConfigFingerprint(cfg domain.ProxyConfig, directIface string) string {
	h := sha256.Sum256([]byte(cfg.RawURI + "|" + directIface))
	return hex.EncodeToString(h[:12])
}

func parseJSONConfigs(rawJSON string, subscriptionID string) ([]domain.ProxyConfig, bool) {
	now := time.Now().UTC()
	var items []domain.ProxyConfig

	var singleObj map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &singleObj); err == nil {
		if rawOutbounds, ok := singleObj["outbounds"].([]any); ok {
			defaultName, _ := singleObj["remarks"].(string)
			for _, ob := range rawOutbounds {
				if len(items) >= maxParsedSubscriptionNodes {
					break
				}
				if obMap, ok := ob.(map[string]any); ok {
					if cfg, ok := jsonOutboundToProxyConfig(obMap, defaultName, subscriptionID, now); ok {
						items = append(items, cfg)
					}
				}
			}
			return items, len(items) > 0
		}
		if cfg, ok := jsonOutboundToProxyConfig(singleObj, "", subscriptionID, now); ok {
			return []domain.ProxyConfig{cfg}, true
		}
	}

	var list []map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &list); err == nil {
		for _, ob := range list {
			if len(items) >= maxParsedSubscriptionNodes {
				break
			}
			if rawOutbounds, ok := ob["outbounds"].([]any); ok {
				rem, _ := ob["remarks"].(string)
				for _, subOb := range rawOutbounds {
					if len(items) >= maxParsedSubscriptionNodes {
						break
					}
					if obMap, ok := subOb.(map[string]any); ok {
						if cfg, ok := jsonOutboundToProxyConfig(obMap, rem, subscriptionID, now); ok {
							items = append(items, cfg)
						}
					}
				}
				continue
			}
			if cfg, ok := jsonOutboundToProxyConfig(ob, "", subscriptionID, now); ok {
				items = append(items, cfg)
			}
		}
		return items, len(items) > 0
	}

	return nil, false
}

func jsonOutboundToProxyConfig(ob map[string]any, fallbackRemark, subscriptionID string, now time.Time) (domain.ProxyConfig, bool) {
	proto, _ := ob["protocol"].(string)
	proto = strings.ToLower(strings.TrimSpace(proto))
	switch proto {
	case "", "freedom", "blackhole", "dns", "loopback":
		return domain.ProxyConfig{}, false
	}

	b, err := json.Marshal(ob)
	if err != nil {
		return domain.ProxyConfig{}, false
	}

	name, _ := ob["remarks"].(string)
	if name == "" {
		name = fallbackRemark
	}
	if name == "" {
		name, _ = ob["tag"].(string)
	}
	server, port := extractServerPortFromJSON(ob)
	if name == "" {
		name = fmt.Sprintf("%s (%s:%d)", strings.ToUpper(proto), server, port)
	}

	return domain.ProxyConfig{
		Name:           name,
		Protocol:       proto,
		Server:         server,
		Port:           port,
		RawURI:         string(b),
		SubscriptionID: subscriptionID,
		Enabled:        true,
		CreatedAt:      now,
	}, true
}

func extractServerPortFromJSON(ob map[string]any) (string, int) {
	settings, _ := ob["settings"].(map[string]any)
	if settings == nil {
		return "", 0
	}
	for _, key := range []string{"vnext", "servers"} {
		if arr, ok := settings[key].([]any); ok && len(arr) > 0 {
			if m, ok := arr[0].(map[string]any); ok {
				addr, _ := m["address"].(string)
				return addr, anyToInt(m["port"])
			}
		}
	}
	if peers, ok := settings["peers"].([]any); ok && len(peers) > 0 {
		if m, ok := peers[0].(map[string]any); ok {
			ep, _ := m["endpoint"].(string)
			return splitHostPortString(ep)
		}
	}
	if addr, ok := settings["address"].(string); ok {
		return addr, anyToInt(settings["port"])
	}
	return "", 0
}

func parseSingleURI(line string, subscriptionID string, now time.Time) (domain.ProxyConfig, error) {
	var proto, server, name string
	var port int

	lowerPrefix := strings.ToLower(strings.TrimSpace(line))
	switch {
	case strings.HasPrefix(lowerPrefix, "vmess://"):
		ob, rem, srv, prt, err := parseVMessURI(line)
		if err != nil {
			return domain.ProxyConfig{}, err
		}
		_ = ob
		proto, name, server, port = "vmess", rem, srv, prt
	case strings.HasPrefix(lowerPrefix, "ss://"):
		// Handle Shadowsocks before url.Parse because SS-2022 Base64 keys may contain '/' and '+'.
		if _, err := buildShadowsocksOutbound(line); err != nil {
			return domain.ProxyConfig{}, err
		}
		srv, prt, rem, err := parseShadowsocksParts(line)
		if err != nil {
			return domain.ProxyConfig{}, err
		}
		proto, server, port, name = "shadowsocks", srv, prt, rem
	default:
		u, err := url.Parse(line)
		if err != nil {
			return domain.ProxyConfig{}, err
		}
		scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
		switch scheme {
		case "vless", "trojan", "hy2", "hysteria2", "wireguard", "socks", "socks5", "http", "https":
			ob, err := uriToOutboundMap(line)
			if err != nil {
				return domain.ProxyConfig{}, err
			}
			_ = ob
			proto = normalizeSchemeName(scheme)
			server = u.Hostname()
			port = parsePortDefault(u.Port(), defaultPortForScheme(proto))
			name, _ = url.QueryUnescape(u.Fragment)
		default:
			return domain.ProxyConfig{}, domain.ErrInvalidConfigURI
		}
	}

	if server == "" || port <= 0 {
		return domain.ProxyConfig{}, domain.ErrInvalidConfigURI
	}
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("%s-%s:%d", strings.ToUpper(proto), server, port)
	}

	return domain.ProxyConfig{
		Name:           strings.TrimSpace(name),
		Protocol:       proto,
		Server:         server,
		Port:           port,
		RawURI:         line,
		SubscriptionID: subscriptionID,
		Enabled:        true,
		CreatedAt:      now,
	}, nil
}

func uriToOutboundMap(raw string) (map[string]any, error) {
	lowerRaw := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(lowerRaw, "vmess://") {
		ob, _, _, _, err := parseVMessURI(raw)
		return ob, err
	}
	if strings.HasPrefix(lowerRaw, "ss://") {
		return buildShadowsocksOutbound(raw)
	}

	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrInvalidConfigURI, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "vless":
		return buildVLESSOutbound(u)
	case "trojan":
		return buildTrojanOutbound(u)
	case "hy2", "hysteria2":
		return buildHysteria2Outbound(u)
	case "wireguard":
		return buildWireGuardOutbound(u)
	case "socks", "socks5":
		return buildSocksOrHTTPOutbound("socks", u)
	case "http", "https":
		return buildSocksOrHTTPOutbound("http", u)
	default:
		return nil, fmt.Errorf("%w: unsupported protocol %q", domain.ErrInvalidConfigURI, scheme)
	}
}

func buildVLESSOutbound(u *url.URL) (map[string]any, error) {
	host := u.Hostname()
	port := parsePortDefault(u.Port(), 443)
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	if host == "" || uuid == "" {
		return nil, domain.ErrInvalidConfigURI
	}

	q := u.Query()
	encryption := firstNonEmpty(q.Get("encryption"), "none")
	userObj := map[string]any{
		"id":         uuid,
		"encryption": encryption,
	}
	if flow := strings.TrimSpace(q.Get("flow")); flow != "" {
		userObj["flow"] = flow
	}

	stream, err := buildStreamSettings(host, q, false)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []any{
				map[string]any{
					"address": host,
					"port":    port,
					"users":   []any{userObj},
				},
			},
		},
		"streamSettings": stream,
	}, nil
}

func buildTrojanOutbound(u *url.URL) (map[string]any, error) {
	host := u.Hostname()
	port := parsePortDefault(u.Port(), 443)
	password := ""
	if u.User != nil {
		if pw, hasPw := u.User.Password(); hasPw {
			password = u.User.Username() + ":" + pw
		} else {
			password = u.User.Username()
		}
	}
	if host == "" || password == "" {
		return nil, domain.ErrInvalidConfigURI
	}

	q := u.Query()
	stream, err := buildStreamSettings(host, q, true)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"protocol": "trojan",
		"settings": map[string]any{
			"servers": []any{
				map[string]any{
					"address":  host,
					"port":     port,
					"password": password,
				},
			},
		},
		"streamSettings": stream,
	}, nil
}

func buildHysteria2Outbound(u *url.URL) (map[string]any, error) {
	host := u.Hostname()
	port := parsePortDefault(u.Port(), 443)
	auth := ""
	if u.User != nil {
		if p, ok := u.User.Password(); ok && p != "" {
			auth = u.User.Username() + ":" + p
		} else {
			auth = u.User.Username()
		}
	}
	if host == "" || auth == "" {
		return nil, domain.ErrInvalidConfigURI
	}

	q := u.Query()
	sni := firstNonEmpty(q.Get("sni"), q.Get("peer"), host)
	alpn := []string{"h3"}
	if rawALPN := strings.TrimSpace(q.Get("alpn")); rawALPN != "" {
		if parsedALPN := splitCommaList(rawALPN); len(parsedALPN) > 0 {
			alpn = parsedALPN
		}
	}

	tlsSettings := map[string]any{
		"serverName": sni,
		"alpn":       alpn,
	}
	if pcs := firstNonEmpty(q.Get("pcs"), q.Get("pinnedPeerCertSha256"), q.Get("pinSHA256")); pcs != "" {
		tlsSettings["pinnedPeerCertSha256"] = pcs
	}
	if vcn := firstNonEmpty(q.Get("vcn"), q.Get("verifyPeerCertByName")); vcn != "" {
		tlsSettings["verifyPeerCertByName"] = vcn
	}

	stream := map[string]any{
		"network": "hysteria",
		"hysteriaSettings": map[string]any{
			"version": 2,
			"auth":    auth,
		},
		"security":    "tls",
		"tlsSettings": tlsSettings,
	}

	finalMask := map[string]any{}
	obfsType := strings.ToLower(strings.TrimSpace(q.Get("obfs")))
	if obfsType != "" && obfsType != "none" {
		if obfsType == "salamander" {
			obfsPass := firstNonEmpty(q.Get("obfs-password"), q.Get("obfs_password"))
			if obfsPass == "" {
				return nil, fmt.Errorf("%w: hysteria2 salamander obfs missing obfs-password", domain.ErrInvalidConfigURI)
			}
			finalMask["udp"] = []any{
				map[string]any{
					"type":     "salamander",
					"settings": map[string]any{"password": obfsPass},
				},
			}
		} else {
			return nil, fmt.Errorf("%w: unsupported hysteria2 obfs %q", domain.ErrInvalidConfigURI, obfsType)
		}
	}

	quicParams := map[string]any{}
	if up := formatHysteriaBandwidth(firstNonEmpty(q.Get("upmbps"), q.Get("up"))); up != "" {
		quicParams["brutalUp"] = up
	}
	if down := formatHysteriaBandwidth(firstNonEmpty(q.Get("downmbps"), q.Get("down"))); down != "" {
		quicParams["brutalDown"] = down
	}
	if mport := strings.TrimSpace(q.Get("mport")); mport != "" {
		quicParams["udpHop"] = map[string]any{
			"ports":    mport,
			"interval": "30",
		}
	}
	if len(quicParams) > 0 {
		finalMask["quicParams"] = quicParams
	}
	if len(finalMask) > 0 {
		stream["finalmask"] = finalMask
	}

	return map[string]any{
		"protocol": "hysteria",
		"settings": map[string]any{
			"version": 2,
			"address": host,
			"port":    port,
		},
		"streamSettings": stream,
	}, nil
}

func formatHysteriaBandwidth(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		if f <= 0 {
			return ""
		}
		// Xray requires brutalUp/brutalDown >= 65536 B/s (~0.53 mbps); floor at 1 mbps.
		if f < 1 {
			f = 1
		}
		return strconv.FormatFloat(f, 'f', -1, 64) + " mbps"
	}
	return s
}

func buildWireGuardOutbound(u *url.URL) (map[string]any, error) {
	host := u.Hostname()
	port := parsePortDefault(u.Port(), 51820)
	q := u.Query()
	privKey := ""
	if u.User != nil {
		privKey = u.User.Username()
	}
	if privKey == "" {
		privKey = firstNonEmpty(q.Get("privatekey"), q.Get("privateKey"), q.Get("secretkey"), q.Get("secretKey"))
	}
	pubKey := firstNonEmpty(q.Get("publickey"), q.Get("publicKey"), q.Get("pbk"))
	if host == "" || privKey == "" || pubKey == "" {
		return nil, domain.ErrInvalidConfigURI
	}

	rawAddrs := splitCommaList(firstNonEmpty(q.Get("address"), "10.0.0.2/32"))
	addrs := make([]string, 0, len(rawAddrs))
	for _, rawAddr := range rawAddrs {
		if norm := normalizeWireGuardAddress(rawAddr); norm != "" {
			addrs = append(addrs, norm)
		}
	}
	if len(addrs) == 0 {
		addrs = []string{"10.0.0.2/32"}
	}

	mtu := parsePortDefault(q.Get("mtu"), 1420)
	if mtu < 576 || mtu > 1500 {
		mtu = 1420
	}
	peer := map[string]any{
		"endpoint":  net.JoinHostPort(host, strconv.Itoa(port)),
		"publicKey": pubKey,
	}
	if psk := firstNonEmpty(q.Get("presharedkey"), q.Get("preSharedKey"), q.Get("psk")); psk != "" {
		peer["preSharedKey"] = psk
	}
	if kaStr := firstNonEmpty(q.Get("keepalive"), q.Get("keepAlive")); kaStr != "" {
		if ka, err := strconv.Atoi(strings.TrimSpace(kaStr)); err == nil && ka > 0 && ka <= 3600 {
			peer["keepAlive"] = ka
		}
	}
	settings := map[string]any{
		"secretKey": privKey,
		"address":   addrs,
		"mtu":       mtu,
		"peers":     []any{peer},
	}
	if res := strings.TrimSpace(q.Get("reserved")); res != "" {
		if resNums := parseWireGuardReserved(res); len(resNums) == 3 {
			settings["reserved"] = resNums
		}
	}

	return map[string]any{
		"protocol": "wireguard",
		"settings": settings,
	}, nil
}

func normalizeWireGuardAddress(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if prefix, err := netip.ParsePrefix(s); err == nil {
		addr := prefix.Addr().Unmap()
		if addr.Is4() {
			return addr.String() + "/32"
		}
		if addr.Is6() {
			return addr.String() + "/128"
		}
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			return addr.String() + "/32"
		}
		if addr.Is6() {
			return addr.String() + "/128"
		}
	}
	return s
}

func parseWireGuardReserved(res string) []int {
	if strings.Contains(res, ",") {
		parts := splitCommaList(res)
		out := make([]int, 0, len(parts))
		for _, p := range parts {
			if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && n >= 0 && n <= 255 {
				out = append(out, n)
			}
		}
		return out
	}
	if dec, err := decodeFlexibleBase64(res); err == nil && len(dec) == 3 {
		return []int{int(dec[0]), int(dec[1]), int(dec[2])}
	}
	return nil
}

func buildSocksOrHTTPOutbound(proto string, u *url.URL) (map[string]any, error) {
	host := u.Hostname()
	port := parsePortDefault(u.Port(), defaultPortForScheme(proto))
	if host == "" {
		return nil, domain.ErrInvalidConfigURI
	}

	srv := map[string]any{
		"address": host,
		"port":    port,
	}
	if u.User != nil && u.User.Username() != "" {
		user := u.User.Username()
		pass, _ := u.User.Password()
		if pass == "" && !strings.Contains(u.String(), ":") {
			if dec, err := decodeFlexibleBase64(user); err == nil && strings.Contains(string(dec), ":") {
				parts := strings.SplitN(string(dec), ":", 2)
				user, pass = parts[0], parts[1]
			}
		}
		srv["users"] = []any{map[string]any{"user": user, "pass": pass}}
	}

	ob := map[string]any{
		"protocol": proto,
		"settings": map[string]any{"servers": []any{srv}},
	}
	if strings.EqualFold(u.Scheme, "https") {
		ob["streamSettings"] = map[string]any{
			"security":    "tls",
			"tlsSettings": map[string]any{"serverName": host},
		}
	}
	return ob, nil
}

func buildStreamSettings(serverHost string, q url.Values, defaultTLS bool) (map[string]any, error) {
	rawType := strings.ToLower(firstNonEmpty(q.Get("type"), q.Get("net"), "tcp"))
	netType := rawType
	migratedH2 := false
	switch rawType {
	case "raw", "":
		netType = "tcp"
	case "splithttp":
		netType = "xhttp"
	case "h2", "http":
		// Xray-core v1.26 removed the legacy "http"/"h2" transport; xhttp stream-one is the supported successor.
		netType = "xhttp"
		migratedH2 = true
	case "quic":
		return nil, fmt.Errorf("%w: QUIC transport is no longer supported by Xray-core v1.26", domain.ErrInvalidConfigURI)
	}

	stream := map[string]any{
		"network": netType,
	}

	path := firstNonEmpty(q.Get("path"), "/")
	hostHeader := q.Get("host")

	switch netType {
	case "ws":
		ws := map[string]any{"path": path}
		if hostHeader != "" {
			ws["host"] = hostHeader
		}
		stream["wsSettings"] = ws
	case "httpupgrade":
		hu := map[string]any{"path": path}
		if hostHeader != "" {
			hu["host"] = hostHeader
		}
		stream["httpupgradeSettings"] = hu
	case "xhttp":
		xh := map[string]any{"path": path}
		if hostHeader != "" {
			// Take first host if a comma-separated list was used for legacy h2.
			hosts := splitCommaList(hostHeader)
			if len(hosts) > 0 {
				xh["host"] = hosts[0]
			}
		}
		if mode := q.Get("mode"); mode != "" {
			xh["mode"] = mode
		} else if migratedH2 {
			xh["mode"] = "stream-one"
		}
		if extra := q.Get("extra"); extra != "" {
			var rawExtra json.RawMessage
			if json.Unmarshal([]byte(extra), &rawExtra) == nil {
				xh["extra"] = rawExtra
			}
		}
		stream["xhttpSettings"] = xh
	case "grpc":
		grpc := map[string]any{
			"serviceName": firstNonEmpty(q.Get("serviceName"), q.Get("path")),
		}
		if strings.EqualFold(q.Get("mode"), "multi") {
			grpc["multiMode"] = true
		}
		if auth := q.Get("authority"); auth != "" {
			grpc["authority"] = auth
		}
		stream["grpcSettings"] = grpc
	case "kcp":
		// Xray-core v1.26 moved mKCP header & seed into finalmask.udp.
		stream["kcpSettings"] = map[string]any{}
		var udpMasks []any
		if seed := strings.TrimSpace(q.Get("seed")); seed != "" {
			udpMasks = append(udpMasks, map[string]any{
				"type":     "mkcp-aes128gcm",
				"settings": map[string]any{"password": seed},
			})
		}
		if ht := strings.ToLower(strings.TrimSpace(q.Get("headerType"))); ht != "" && ht != "none" {
			maskType := mapKCPHeaderMask(ht)
			if maskType != "" {
				udpMasks = append(udpMasks, map[string]any{"type": maskType})
			}
		}
		if len(udpMasks) > 0 {
			stream["finalmask"] = map[string]any{"udp": udpMasks}
		}
	case "tcp":
		if strings.EqualFold(q.Get("headerType"), "http") {
			req := map[string]any{}
			if path != "" {
				req["path"] = []string{path}
			}
			if hostHeader != "" {
				req["headers"] = map[string]any{"Host": splitCommaList(hostHeader)}
			}
			stream["tcpSettings"] = map[string]any{
				"header": map[string]any{"type": "http", "request": req},
			}
		}
	}

	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "" && defaultTLS {
		sec = "tls"
	}

	sni := firstNonEmpty(q.Get("sni"), q.Get("serverName"), hostHeader, serverHost)
	fp := firstNonEmpty(q.Get("fp"), "chrome")

	switch sec {
	case "tls":
		tlsCfg := map[string]any{
			"serverName":  sni,
			"fingerprint": fp,
		}
		if alpn := q.Get("alpn"); alpn != "" {
			tlsCfg["alpn"] = splitCommaList(alpn)
		}
		if pcs := firstNonEmpty(q.Get("pcs"), q.Get("pinnedPeerCertSha256")); pcs != "" {
			tlsCfg["pinnedPeerCertSha256"] = pcs
		}
		if vcn := firstNonEmpty(q.Get("vcn"), q.Get("verifyPeerCertByName")); vcn != "" {
			tlsCfg["verifyPeerCertByName"] = vcn
		}
		stream["security"] = "tls"
		stream["tlsSettings"] = tlsCfg
	case "reality":
		relCfg := map[string]any{
			"serverName":  sni,
			"fingerprint": fp,
			"publicKey":   firstNonEmpty(q.Get("pbk"), q.Get("publicKey")),
			"shortId":     firstNonEmpty(q.Get("sid"), q.Get("shortId")),
			"spiderX":     firstNonEmpty(q.Get("spx"), q.Get("spiderX")),
		}
		if pqv := q.Get("pqv"); pqv != "" {
			relCfg["mldsa65Verify"] = pqv
		}
		stream["security"] = "reality"
		stream["realitySettings"] = relCfg
	default:
		stream["security"] = "none"
	}

	return stream, nil
}

func mapKCPHeaderMask(ht string) string {
	switch ht {
	case "dtls":
		return "header-dtls"
	case "srtp":
		return "header-srtp"
	case "utp":
		return "header-utp"
	case "wechat-video", "wechat":
		return "header-wechat"
	case "wireguard":
		return "header-wireguard"
	case "dns":
		return "header-dns"
	default:
		return ""
	}
}

type vmessPayload struct {
	Ps   string          `json:"ps"`
	Add  string          `json:"add"`
	Port json.RawMessage `json:"port"`
	ID   string          `json:"id"`
	Aid  json.RawMessage `json:"aid"`
	Scy  string          `json:"scy"`
	Net  string          `json:"net"`
	Type string          `json:"type"`
	Host string          `json:"host"`
	Path string          `json:"path"`
	TLS  string          `json:"tls"`
	SNI  string          `json:"sni"`
	ALPN string          `json:"alpn"`
	Fp   string          `json:"fp"`
}

func parseVMessURI(raw string) (map[string]any, string, string, int, error) {
	body := strings.TrimPrefix(raw, "vmess://")
	if hash := strings.IndexByte(body, '#'); hash >= 0 {
		body = body[:hash]
	}
	decoded, err := decodeFlexibleBase64(body)
	if err != nil {
		return nil, "", "", 0, domain.ErrInvalidConfigURI
	}

	var p vmessPayload
	if err := json.Unmarshal(decoded, &p); err != nil {
		return nil, "", "", 0, domain.ErrInvalidConfigURI
	}

	port := jsonRawToInt(p.Port)
	if p.Add == "" || port <= 0 || p.ID == "" {
		return nil, "", "", 0, domain.ErrInvalidConfigURI
	}

	q := url.Values{}
	q.Set("type", firstNonEmpty(p.Net, "tcp"))
	q.Set("headerType", p.Type)
	q.Set("host", p.Host)
	q.Set("path", p.Path)
	if strings.EqualFold(p.TLS, "tls") {
		q.Set("security", "tls")
	}
	if p.SNI != "" {
		q.Set("sni", p.SNI)
	}
	if p.ALPN != "" {
		q.Set("alpn", p.ALPN)
	}
	if p.Fp != "" {
		q.Set("fp", p.Fp)
	}

	stream, err := buildStreamSettings(p.Add, q, false)
	if err != nil {
		return nil, "", "", 0, err
	}
	sec := firstNonEmpty(p.Scy, "auto")
	ob := map[string]any{
		"protocol": "vmess",
		"settings": map[string]any{
			"vnext": []any{
				map[string]any{
					"address": p.Add,
					"port":    port,
					"users": []any{
						map[string]any{
							"id":       p.ID,
							"security": sec,
							"alterId":  jsonRawToInt(p.Aid),
						},
					},
				},
			},
		},
		"streamSettings": stream,
	}
	return ob, strings.TrimSpace(p.Ps), p.Add, port, nil
}

func parseShadowsocksParts(raw string) (server string, port int, remark string, err error) {
	_, _, _, srv, prt, rem, err := decodeShadowsocksDetails(raw)
	return srv, prt, rem, err
}

func buildShadowsocksOutbound(raw string) (map[string]any, error) {
	method, pass, rawQuery, srv, prt, _, err := decodeShadowsocksDetails(raw)
	if err != nil {
		return nil, err
	}
	ob := map[string]any{
		"protocol": "shadowsocks",
		"settings": map[string]any{
			"servers": []any{
				map[string]any{
					"address":  srv,
					"port":     prt,
					"method":   method,
					"password": pass,
				},
			},
		},
	}

	if rawQuery != "" {
		if q, qErr := url.ParseQuery(rawQuery); qErr == nil {
			if pluginRaw := strings.TrimSpace(q.Get("plugin")); pluginRaw != "" {
				stream, pErr := parseShadowsocksPlugin(pluginRaw, srv)
				if pErr != nil {
					return nil, pErr
				}
				if stream != nil {
					ob["streamSettings"] = stream
				}
			}
		}
	}
	return ob, nil
}

func parseShadowsocksPlugin(pluginRaw, serverHost string) (map[string]any, error) {
	parts := strings.Split(pluginRaw, ";")
	pluginName := strings.ToLower(strings.TrimSpace(parts[0]))
	if pluginName == "" || pluginName == "none" {
		return nil, nil
	}
	if pluginName != "v2ray-plugin" && pluginName != "xray-plugin" {
		return nil, fmt.Errorf("%w: unsupported Shadowsocks SIP003 plugin %q", domain.ErrInvalidConfigURI, pluginName)
	}
	opts := make(map[string]string)
	tlsEnabled := false
	for _, kv := range parts[1:] {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		if eq := strings.IndexByte(kv, '='); eq >= 0 {
			opts[strings.ToLower(strings.TrimSpace(kv[:eq]))] = strings.TrimSpace(kv[eq+1:])
		} else if strings.EqualFold(kv, "tls") {
			tlsEnabled = true
		}
	}
	mode := strings.ToLower(firstNonEmpty(opts["mode"], "websocket"))
	if mode != "websocket" && mode != "ws" {
		return nil, fmt.Errorf("%w: unsupported %s mode %q", domain.ErrInvalidConfigURI, pluginName, mode)
	}
	q := url.Values{}
	q.Set("type", "ws")
	q.Set("path", firstNonEmpty(opts["path"], "/"))
	if h := opts["host"]; h != "" {
		q.Set("host", h)
	}
	if tlsEnabled {
		q.Set("security", "tls")
	}
	return buildStreamSettings(serverHost, q, false)
}

func decodeShadowsocksDetails(raw string) (method, pass, query, server string, port int, remark string, err error) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(raw), "ss://")
	if hash := strings.IndexByte(trimmed, '#'); hash >= 0 {
		remark, _ = url.QueryUnescape(trimmed[hash+1:])
		trimmed = trimmed[:hash]
	}
	if qIdx := strings.IndexByte(trimmed, '?'); qIdx >= 0 {
		query = trimmed[qIdx+1:]
		trimmed = trimmed[:qIdx]
	}

	if !strings.Contains(trimmed, "@") {
		dec, bErr := decodeFlexibleBase64(trimmed)
		if bErr != nil {
			return "", "", "", "", 0, "", domain.ErrInvalidConfigURI
		}
		trimmed = string(dec)
	}

	at := strings.LastIndexByte(trimmed, '@')
	if at <= 0 {
		return "", "", "", "", 0, "", domain.ErrInvalidConfigURI
	}
	userInfo := trimmed[:at]
	hostPort := trimmed[at+1:]

	if !strings.Contains(userInfo, ":") {
		if dec, bErr := decodeFlexibleBase64(userInfo); bErr == nil {
			userInfo = string(dec)
		}
	}
	parts := strings.SplitN(userInfo, ":", 2)
	if len(parts) != 2 {
		return "", "", "", "", 0, "", domain.ErrInvalidConfigURI
	}
	// Use PathUnescape (NOT QueryUnescape) so Base64 '+' in SS-2022 PSKs is preserved verbatim.
	if decMethod, uErr := url.PathUnescape(parts[0]); uErr == nil {
		method = decMethod
	} else {
		method = parts[0]
	}
	if decPass, uErr := url.PathUnescape(parts[1]); uErr == nil {
		pass = decPass
	} else {
		pass = parts[1]
	}

	server, port = splitHostPortString(hostPort)
	if method == "" || server == "" || port <= 0 {
		return "", "", "", "", 0, "", domain.ErrInvalidConfigURI
	}
	return method, pass, query, server, port, remark, nil
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	cleaned := strings.NewReplacer("\r", "", "\n", "", " ", "", "\t", "").Replace(strings.TrimSpace(s))
	if rem := len(cleaned) % 4; rem != 0 {
		cleaned += strings.Repeat("=", 4-rem)
	}
	if strings.ContainsAny(cleaned, "-_") {
		return base64.URLEncoding.DecodeString(cleaned)
	}
	return base64.StdEncoding.DecodeString(cleaned)
}

func splitNonEmptyLines(s string) []string {
	rawLines := strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' })
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
			continue
		}
		out = append(out, t)
	}
	return out
}

func splitCommaList(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func splitHostPortString(hp string) (string, int) {
	hp = strings.TrimSpace(strings.TrimSuffix(hp, "/"))
	if strings.HasPrefix(hp, "[") {
		if end := strings.IndexByte(hp, ']'); end > 0 {
			host := hp[1:end]
			rest := strings.TrimPrefix(hp[end+1:], ":")
			return host, parsePortDefault(rest, 0)
		}
	}
	if colon := strings.LastIndexByte(hp, ':'); colon > 0 {
		return hp[:colon], parsePortDefault(hp[colon+1:], 0)
	}
	return hp, 0
}

func jsonRawToInt(r json.RawMessage) int {
	if len(r) == 0 {
		return 0
	}
	s := strings.Trim(strings.TrimSpace(string(r)), `"`)
	n, _ := strconv.Atoi(s)
	return n
}

func anyToInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func parsePortDefault(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 || n > 65535 {
		return def
	}
	return n
}

func defaultPortForScheme(proto string) int {
	switch proto {
	case "http":
		return 80
	case "socks", "socks5":
		return 1080
	case "wireguard":
		return 51820
	default:
		return 443
	}
}

func normalizeSchemeName(s string) string {
	switch s {
	case "hy2", "hysteria2":
		return "hysteria2"
	case "socks5":
		return "socks"
	case "https":
		return "http"
	default:
		return s
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
