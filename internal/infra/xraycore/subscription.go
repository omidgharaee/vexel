package xraycore

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"tunnelrouter/internal/domain"
)

// HTTPSubscriptionFetcher downloads v2ray/xray subscription feeds over HTTP(S).
type HTTPSubscriptionFetcher struct {
	client *http.Client
}

// NewHTTPSubscriptionFetcher constructs a subscription fetcher with sensible timeouts.
func NewHTTPSubscriptionFetcher() *HTTPSubscriptionFetcher {
	return &HTTPSubscriptionFetcher{
		client: &http.Client{
			Timeout: 20 * time.Second,
		},
	}
}

// Fetch retrieves the subscription body and header metadata (usage, expiry, profile title).
func (f *HTTPSubscriptionFetcher) Fetch(ctx context.Context, rawURL string) ([]byte, domain.SubscriptionFetchMeta, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, domain.SubscriptionFetchMeta{}, domain.ErrInvalidSubscriptionURL
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, domain.SubscriptionFetchMeta{}, err
	}
	req.Header.Set("User-Agent", "Vexel/2.0 (v2rayNG compatible)")

	resp, err := f.client.Do(req)
	if err != nil {
		return nil, domain.SubscriptionFetchMeta{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, domain.SubscriptionFetchMeta{}, fmt.Errorf("subscription HTTP %d %s", resp.StatusCode, resp.Status)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, domain.SubscriptionFetchMeta{}, err
	}

	meta := domain.SubscriptionFetchMeta{
		Title: decodeProfileTitle(resp.Header.Get("Profile-Title")),
	}
	if userInfo := resp.Header.Get("Subscription-Userinfo"); userInfo != "" {
		parseSubscriptionUserInfo(userInfo, &meta)
	}
	return body, meta, nil
}

func decodeProfileTitle(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(t), "base64:") {
		if dec, err := decodeFlexibleBase64(t[7:]); err == nil {
			return strings.TrimSpace(string(dec))
		}
	}
	return t
}

func parseSubscriptionUserInfo(header string, meta *domain.SubscriptionFetchMeta) {
	for _, part := range strings.Split(header, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		val, err := strconv.ParseInt(strings.TrimSpace(kv[1]), 10, 64)
		if err != nil || val < 0 {
			continue
		}
		switch key {
		case "upload":
			meta.UploadBytes = val
		case "download":
			meta.DownloadBytes = val
		case "total":
			meta.TotalBytes = val
		case "expire":
			meta.ExpireUnix = val
		}
	}
}
