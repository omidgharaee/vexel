package xraycore

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"tunnelrouter/internal/domain"
)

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
	out := make([]domain.ProxyConfig, 0, len(lines))
	now := time.Now().UTC()

	for _, line := range lines {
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

// ConfigWantsAllowInsecure checks whether a raw share link or JSON requested allowInsecure/insecure TLS.
func ConfigWantsAllowInsecure(rawURI string) bool {
	lower := strings.ToLower(rawURI)
	return strings.Contains(lower, "allowinsecure=1") ||
		strings.Contains(lower, "allowinsecure=true") ||
		strings.Contains(lower, "insecure=1") ||
		strings.Contains(lower, "insecure=true") ||
		strings.Contains(lower, `"allowinsecure":true`) ||
		strings.Contains(lower, `"allowinsecure": true`)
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
			if rawOutbounds, ok := ob["outbounds"].([]any); ok {
				rem, _ := ob["remarks"].(string)
				for _, subOb := range rawOutbounds {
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
	u, err := url.Parse(line)
	if err != nil {
		return domain.ProxyConfig{}, err
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	var proto, server, name string
	var port int

	switch scheme {
	case "vmess":
		ob, rem, srv, prt, err := parseVMessURI(line)
		if err != nil {
			return domain.ProxyConfig{}, err
		}
		_ = ob
		proto, name, server, port = "vmess", rem, srv, prt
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
	case "ss":
		srv, prt, rem, err := parseShadowsocksParts(line)
		if err != nil {
			return domain.ProxyConfig{}, err
		}
		proto, server, port, name = "shadowsocks", srv, prt, rem
	default:
		return domain.ProxyConfig{}, domain.ErrInvalidConfigURI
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
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrInvalidConfigURI, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "vless":
		return buildVLESSOutbound(u)
	case "vmess":
		ob, _, _, _, err := parseVMessURI(raw)
		return ob, err
	case "trojan":
		return buildTrojanOutbound(u)
	case "ss":
		return buildShadowsocksOutbound(raw)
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

	stream := buildStreamSettings(host, q, false)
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
		password = u.User.Username()
	}
	if host == "" || password == "" {
		return nil, domain.ErrInvalidConfigURI
	}

	q := u.Query()
	stream := buildStreamSettings(host, q, true)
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

	tlsSettings := map[string]any{
		"serverName": sni,
		"alpn":       []string{"h3"},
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

func buildWireGuardOutbound(u *url.URL) (map[string]any, error) {
	host := u.Hostname()
	port := parsePortDefault(u.Port(), 51820)
	privKey := ""
	if u.User != nil {
		privKey = u.User.Username()
	}
	q := u.Query()
	pubKey := firstNonEmpty(q.Get("publickey"), q.Get("publicKey"), q.Get("pbk"))
	if host == "" || privKey == "" || pubKey == "" {
		return nil, domain.ErrInvalidConfigURI
	}

	addrs := splitCommaList(firstNonEmpty(q.Get("address"), "10.0.0.2/32"))
	mtu := parsePortDefault(q.Get("mtu"), 1420)
	peer := map[string]any{
		"endpoint":  fmt.Sprintf("%s:%d", host, port),
		"publicKey": pubKey,
	}
	if psk := q.Get("presharedkey"); psk != "" {
		peer["preSharedKey"] = psk
	}
	settings := map[string]any{
		"secretKey": privKey,
		"address":   addrs,
		"mtu":       mtu,
		"peers":     []any{peer},
	}
	if res := q.Get("reserved"); res != "" {
		parts := splitCommaList(res)
		resNums := make([]int, 0, len(parts))
		for _, p := range parts {
			if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
				resNums = append(resNums, n)
			}
		}
		if len(resNums) > 0 {
			settings["reserved"] = resNums
		}
	}

	return map[string]any{
		"protocol": "wireguard",
		"settings": settings,
	}, nil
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

func buildStreamSettings(serverHost string, q url.Values, defaultTLS bool) map[string]any {
	netType := strings.ToLower(firstNonEmpty(q.Get("type"), q.Get("net"), "tcp"))
	switch netType {
	case "raw", "":
		netType = "tcp"
	case "splithttp":
		netType = "xhttp"
	case "h2":
		netType = "http"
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
			ws["headers"] = map[string]any{"Host": hostHeader}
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
			xh["host"] = hostHeader
		}
		if mode := q.Get("mode"); mode != "" {
			xh["mode"] = mode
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
	case "http":
		h := map[string]any{"path": path}
		if hostHeader != "" {
			h["host"] = splitCommaList(hostHeader)
		}
		stream["httpSettings"] = h
	case "kcp":
		kcp := map[string]any{}
		if ht := q.Get("headerType"); ht != "" {
			kcp["header"] = map[string]any{"type": ht}
		}
		if seed := q.Get("seed"); seed != "" {
			kcp["seed"] = seed
		}
		stream["kcpSettings"] = kcp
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

	return stream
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
		"streamSettings": buildStreamSettings(p.Add, q, false),
	}
	return ob, strings.TrimSpace(p.Ps), p.Add, port, nil
}

func parseShadowsocksParts(raw string) (server string, port int, remark string, err error) {
	_, _, _, srv, prt, rem, err := decodeShadowsocksDetails(raw)
	return srv, prt, rem, err
}

func buildShadowsocksOutbound(raw string) (map[string]any, error) {
	method, pass, _, srv, prt, _, err := decodeShadowsocksDetails(raw)
	if err != nil {
		return nil, err
	}
	return map[string]any{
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
	}, nil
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
	method, _ = url.QueryUnescape(parts[0])
	pass, _ = url.QueryUnescape(parts[1])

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
