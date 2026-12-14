package usecase

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/ports"
)

const failoverFailureCooldown = 90 * time.Second

// CoreSettingsUpdate describes mutable configuration for standalone config VPN and subscription auto-update.
type CoreSettingsUpdate struct {
	CoreMode             *domain.CoreMode          `json:"coreMode"`
	CoreSelectionMode    *domain.CoreSelectionMode `json:"coreSelectionMode"`
	CoreSelectedConfigID *string                   `json:"coreSelectedConfigId"`
	CoreSetSystemProxy   *bool                     `json:"coreSetSystemProxy"`
	CoreAllowLAN         *bool                     `json:"coreAllowLan"`
	CoreKillSwitch       *bool                     `json:"coreKillSwitch"`
	CoreBlockIPv6        *bool                     `json:"coreBlockIpv6"`
	SubAutoUpdateEnabled *bool                     `json:"subAutoUpdateEnabled"`
	SubAutoUpdateMinutes *int                      `json:"subAutoUpdateMinutes"`
	HealthCheckURL       *string                   `json:"healthCheckUrl"`
	BlockedCountries     *[]string                 `json:"blockedCountries"`
}

// ConfigOrchestrator manages built-in Xray configs, subscriptions, geo/latency probing,
// standalone Core mode (Proxy / TUN / Hybrid), and real-time mid-connection auto-failover.
type ConfigOrchestrator struct {
	svc        *GatewayService
	parser     ports.ConfigParser
	fetcher    ports.SubscriptionFetcher
	engine     ports.ConfigRuntimeEngine
	sysProxy   ports.SystemProxyManager

	mu                   sync.Mutex
	coreStatus           domain.CoreStatus
	standaloneViaService bool
	killSwitchViaService bool
	appActiveIDs   map[string]string
	appGeoLabels   map[string]string
	failedAt       map[string]time.Time // key: scopeKey + ":" + configID
	selectSF       singleflight.Group
	lastSubSweepAt time.Time

	lastStatsAt   time.Time
	lastBytesSent int64
	lastBytesRecv int64
	speedUpBps    int64
	speedDownBps  int64
}

func newConfigOrchestrator(
	svc *GatewayService,
	parser ports.ConfigParser,
	fetcher ports.SubscriptionFetcher,
	engine ports.ConfigRuntimeEngine,
	sysProxy ports.SystemProxyManager,
) *ConfigOrchestrator {
	return &ConfigOrchestrator{
		svc:           svc,
		parser:        parser,
		fetcher:       fetcher,
		engine:        engine,
		sysProxy:      sysProxy,
		appActiveIDs: make(map[string]string),
		appGeoLabels: make(map[string]string),
		failedAt:     make(map[string]time.Time),
	}
}

// ResetRuntimeState clears transient failover/scope tracking maps on full config reset.
func (o *ConfigOrchestrator) ResetRuntimeState() {
	o.mu.Lock()
	o.appActiveIDs = make(map[string]string)
	o.appGeoLabels = make(map[string]string)
	o.failedAt = make(map[string]time.Time)
	o.coreStatus.FailoverCount = 0
	o.coreStatus.LastFailoverReason = ""
	o.coreStatus.LastError = ""
	o.mu.Unlock()
}

// StartMonitor runs scheduled subscription updates and the mid-session failover watchdog
// on independent loops so slow subscription HTTP requests never starve the 25s failover monitor.
func (o *ConfigOrchestrator) StartMonitor(ctx context.Context) {
	go func() {
		defer recoverPanic("sub-auto-update")
		subTicker := time.NewTicker(60 * time.Second)
		defer subTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-subTicker.C:
				subCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				o.runScheduledSubscriptionUpdates(subCtx)
				cancel()
			}
		}
	}()

	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			o.pruneExpiredFailures()
			o.runFailoverWatchdog(ctx)
		}
	}
}

func (o *ConfigOrchestrator) pruneExpiredFailures() {
	o.mu.Lock()
	for k, ts := range o.failedAt {
		if time.Since(ts) >= failoverFailureCooldown {
			delete(o.failedAt, k)
		}
	}
	o.mu.Unlock()
}

// AddConfigsRaw parses one or more share links / JSON configs and adds unique entries cleanly.
func (o *ConfigOrchestrator) AddConfigsRaw(_ context.Context, raw string) ([]domain.ProxyConfig, error) {
	if o.parser == nil {
		return nil, fmt.Errorf("config parser not configured")
	}
	parsed, err := o.parser.ParseInput(raw, "")
	if err != nil {
		return nil, err
	}

	o.svc.mu.Lock()
	existingURI := make(map[string]struct{}, len(o.svc.cfg.Configs))
	for _, c := range o.svc.cfg.Configs {
		existingURI[c.RawURI] = struct{}{}
	}
	added := make([]domain.ProxyConfig, 0, len(parsed))
	for _, c := range parsed {
		if _, dup := existingURI[c.RawURI]; dup {
			continue
		}
		existingURI[c.RawURI] = struct{}{}
		c.ID = generateID()
		if c.CreatedAt.IsZero() {
			c.CreatedAt = time.Now().UTC()
		}
		o.svc.cfg.Configs = append(o.svc.cfg.Configs, c)
		added = append(added, c)
	}
	var saveErr error
	if len(added) > 0 {
		saveErr = o.svc.repo.Save(o.svc.cfg)
	}
	o.svc.mu.Unlock()

	if saveErr != nil {
		return nil, saveErr
	}
	if len(added) == 0 && len(parsed) > 0 {
		return parsed, nil
	}
	return added, nil
}

// SmartImportResult summarizes an auto-detected import of subscription URLs, proxy URIs, and/or JSON.
type SmartImportResult struct {
	Subscriptions []domain.Subscription `json:"subscriptions"`
	Configs       []domain.ProxyConfig  `json:"configs"`
	SubCount      int                   `json:"subCount"`
	SubNodeCount  int                   `json:"subNodeCount"`
	ConfigCount   int                   `json:"configCount"`
	ConfigIDs     []string              `json:"configIds"`
	Warnings      []string              `json:"warnings,omitempty"`
}

// SmartImport inspects raw pasted text, automatically separating subscription URLs from single/bulk
// proxy configs (or Xray JSON / Base64), imports each with the right flow, and returns combined results.
func (o *ConfigOrchestrator) SmartImport(ctx context.Context, raw string, subName string) (SmartImportResult, error) {
	cleaned := strings.TrimPrefix(strings.TrimSpace(raw), "\ufeff")
	if cleaned == "" {
		return SmartImportResult{}, domain.ErrInvalidConfigURI
	}

	var result SmartImportResult
	seenID := make(map[string]struct{})
	addID := func(id string) {
		if id == "" {
			return
		}
		if _, ok := seenID[id]; !ok {
			seenID[id] = struct{}{}
			result.ConfigIDs = append(result.ConfigIDs, id)
		}
	}

	// JSON object/array is always config(s).
	if strings.HasPrefix(cleaned, "{") || strings.HasPrefix(cleaned, "[") {
		added, err := o.AddConfigsRaw(ctx, cleaned)
		if err != nil {
			return SmartImportResult{}, err
		}
		result.Configs = added
		result.ConfigCount = len(added)
		for _, c := range added {
			addID(c.ID)
		}
		return result, nil
	}

	var subURLs []string
	var configLines []string
	seenSubURL := make(map[string]struct{})
	for _, line := range strings.Split(strings.ReplaceAll(cleaned, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if looksLikeSubscriptionURL(trimmed) {
			if _, dup := seenSubURL[trimmed]; !dup {
				seenSubURL[trimmed] = struct{}{}
				subURLs = append(subURLs, trimmed)
			}
		} else {
			configLines = append(configLines, trimmed)
		}
	}

	var lastSubErr error
	for i, subURL := range subURLs {
		name := ""
		if len(subURLs) == 1 && i == 0 {
			name = strings.TrimSpace(subName)
		}
		sub, nodes, err := o.AddSubscription(ctx, name, subURL)
		if err != nil {
			lastSubErr = err
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s: %v", subURL, err))
			continue
		}
		result.Subscriptions = append(result.Subscriptions, sub)
		result.SubCount++
		result.SubNodeCount += len(nodes)
		for _, n := range nodes {
			addID(n.ID)
		}
	}

	var cfgErr error
	if len(configLines) > 0 {
		added, err := o.AddConfigsRaw(ctx, strings.Join(configLines, "\n"))
		if err != nil {
			cfgErr = err
			result.Warnings = append(result.Warnings, err.Error())
		} else {
			result.Configs = added
			result.ConfigCount = len(added)
			for _, c := range added {
				addID(c.ID)
			}
		}
	}

	if result.SubCount == 0 && result.ConfigCount == 0 {
		if lastSubErr != nil {
			return result, lastSubErr
		}
		if cfgErr != nil {
			return result, cfgErr
		}
		return result, domain.ErrInvalidConfigURI
	}
	return result, nil
}

// looksLikeSubscriptionURL distinguishes HTTP(S) subscription feeds from HTTP proxy URIs (http://user:pass@host:port).
func looksLikeSubscriptionURL(line string) bool {
	lower := strings.ToLower(line)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return false
	}
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return false
	}
	// Bare http(s)://user:pass@host:port or http://ip:port without path/query is a proxy URI, not a subscription.
	hasPath := u.Path != "" && u.Path != "/"
	hasQuery := u.RawQuery != ""
	if !hasPath && !hasQuery && (u.User != nil || u.Port() != "") {
		return false
	}
	return true
}

// ToggleConfig enables or disables a single ProxyConfig and reconciles failover if needed.
func (o *ConfigOrchestrator) ToggleConfig(ctx context.Context, id string, enabled bool) (domain.ProxyConfig, error) {
	return o.UpdateConfig(ctx, id, &enabled, nil, nil, nil)
}

// UpdateConfig updates enabled, favorite, name, and/or rawUri on a single ProxyConfig.
// If rawUri is edited, it is re-parsed and validated; if this config is active, it hot-swaps live.
func (o *ConfigOrchestrator) UpdateConfig(ctx context.Context, id string, enabled *bool, favorite *bool, name *string, rawURI *string) (domain.ProxyConfig, error) {
	var reparsed *domain.ProxyConfig
	if rawURI != nil {
		trimmed := strings.TrimSpace(*rawURI)
		if trimmed == "" || o.parser == nil {
			return domain.ProxyConfig{}, domain.ErrInvalidConfigURI
		}
		parsed, err := o.parser.ParseInput(trimmed, "")
		if err != nil || len(parsed) == 0 {
			return domain.ProxyConfig{}, domain.ErrInvalidConfigURI
		}
		cp := parsed[0]
		reparsed = &cp
	}

	o.svc.mu.Lock()
	idx := -1
	for i := range o.svc.cfg.Configs {
		if o.svc.cfg.Configs[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		o.svc.mu.Unlock()
		return domain.ProxyConfig{}, domain.ErrConfigNotFound
	}
	uriChanged := false
	if reparsed != nil && reparsed.RawURI != o.svc.cfg.Configs[idx].RawURI {
		o.svc.cfg.Configs[idx].Protocol = reparsed.Protocol
		o.svc.cfg.Configs[idx].Server = reparsed.Server
		o.svc.cfg.Configs[idx].Port = reparsed.Port
		o.svc.cfg.Configs[idx].RawURI = reparsed.RawURI
		if name == nil && reparsed.Name != "" {
			o.svc.cfg.Configs[idx].Name = reparsed.Name
		}
		o.svc.cfg.Configs[idx].LastHealth = nil
		uriChanged = true
	}
	if name != nil {
		if cleaned := strings.TrimSpace(*name); cleaned != "" {
			o.svc.cfg.Configs[idx].Name = cleaned
		}
	}
	if enabled != nil {
		o.svc.cfg.Configs[idx].Enabled = *enabled
	}
	if favorite != nil {
		o.svc.cfg.Configs[idx].Favorite = *favorite
	}
	updated := o.svc.cfg.Configs[idx]
	saveErr := o.svc.repo.Save(o.svc.cfg)
	o.svc.mu.Unlock()

	if saveErr != nil {
		return domain.ProxyConfig{}, saveErr
	}
	if enabled != nil && !*enabled {
		o.handleConfigRemovedOrDisabled(ctx, id)
	} else if uriChanged && o.isStandaloneActive() && o.activeStandaloneID() == id {
		_ = o.applyStandaloneNodeSwitch(ctx, updated, "config edited")
	}
	return updated, nil
}

// PruneConfigs disables or deletes all tested dead configs (and optionally geo-blocked configs).
// Never touches untested configs; disconnects standalone cleanly if the active config is pruned.
func (o *ConfigOrchestrator) PruneConfigs(ctx context.Context, mode string, includeGeoBlocked bool) (int, error) {
	deleteMode := strings.EqualFold(strings.TrimSpace(mode), "delete")
	affectedIDs := make(map[string]bool)

	o.svc.mu.Lock()
	kept := make([]domain.ProxyConfig, 0, len(o.svc.cfg.Configs))
	for _, c := range o.svc.cfg.Configs {
		isDead := c.LastHealth != nil && !c.LastHealth.Reachable
		isGeo := includeGeoBlocked && c.LastHealth != nil && c.LastHealth.GeoBlocked
		if isDead || isGeo {
			if deleteMode {
				affectedIDs[c.ID] = true
				if o.svc.cfg.CoreSelectedConfigID == c.ID {
					o.svc.cfg.CoreSelectedConfigID = ""
				}
				continue
			}
			if c.Enabled {
				c.Enabled = false
				affectedIDs[c.ID] = true
			}
		}
		kept = append(kept, c)
	}
	if deleteMode {
		o.svc.cfg.Configs = kept
	} else {
		o.svc.cfg.Configs = kept
	}
	saveErr := o.svc.repo.Save(o.svc.cfg)
	o.svc.mu.Unlock()

	if saveErr != nil {
		return 0, saveErr
	}
	if len(affectedIDs) > 0 {
		o.mu.Lock()
		wasStandaloneActive := o.coreStatus.Active && affectedIDs[o.coreStatus.ActiveConfigID]
		o.mu.Unlock()
		if wasStandaloneActive {
			_ = o.StopStandalone(ctx, true)
		}
		o.ensureActiveConfigsValid(ctx)
	}
	return len(affectedIDs), nil
}

// DeleteConfig deletes a single ProxyConfig and disconnects standalone if it was active.
func (o *ConfigOrchestrator) DeleteConfig(ctx context.Context, id string) error {
	o.svc.mu.Lock()
	idx := -1
	for i := range o.svc.cfg.Configs {
		if o.svc.cfg.Configs[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		o.svc.mu.Unlock()
		return domain.ErrConfigNotFound
	}
	o.svc.cfg.Configs = append(o.svc.cfg.Configs[:idx], o.svc.cfg.Configs[idx+1:]...)
	if o.svc.cfg.CoreSelectedConfigID == id {
		o.svc.cfg.CoreSelectedConfigID = ""
	}
	saveErr := o.svc.repo.Save(o.svc.cfg)
	o.svc.mu.Unlock()

	if saveErr != nil {
		return saveErr
	}
	o.mu.Lock()
	wasStandaloneActive := o.coreStatus.Active && o.coreStatus.ActiveConfigID == id
	o.mu.Unlock()
	if wasStandaloneActive {
		_ = o.StopStandalone(ctx, true)
	}
	o.handleConfigRemovedOrDisabled(ctx, id)
	return nil
}

// AddSubscription validates, fetches, parses, and saves a remote subscription feed.
func (o *ConfigOrchestrator) AddSubscription(ctx context.Context, name, rawURL string) (domain.Subscription, []domain.ProxyConfig, error) {
	if o.fetcher == nil || o.parser == nil {
		return domain.Subscription{}, nil, fmt.Errorf("subscription services not configured")
	}

	subID := generateID()
	body, meta, err := o.fetcher.Fetch(ctx, rawURL)
	if err != nil {
		return domain.Subscription{}, nil, err
	}

	nodes, err := o.parser.ParseInput(string(body), subID)
	if err != nil {
		return domain.Subscription{}, nil, fmt.Errorf("subscription parsed zero configs: %w", err)
	}

	now := time.Now().UTC()
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		cleanName = strings.TrimSpace(meta.Title)
	}
	if cleanName == "" {
		cleanName = "اشتراک " + now.Format("15:04")
	}

	sub := domain.Subscription{
		ID:            subID,
		Name:          cleanName,
		URL:           strings.TrimSpace(rawURL),
		Enabled:       true,
		NodeCount:     len(nodes),
		UploadBytes:   meta.UploadBytes,
		DownloadBytes: meta.DownloadBytes,
		TotalBytes:    meta.TotalBytes,
		ExpireUnix:    meta.ExpireUnix,
		LastUpdatedAt: now,
		CreatedAt:     now,
	}

	for i := range nodes {
		nodes[i].ID = generateID()
		nodes[i].SubscriptionID = subID
		if nodes[i].CreatedAt.IsZero() {
			nodes[i].CreatedAt = now
		}
	}

	o.svc.mu.Lock()
	o.svc.cfg.Subscriptions = append(o.svc.cfg.Subscriptions, sub)
	o.svc.cfg.Configs = append(o.svc.cfg.Configs, nodes...)
	saveErr := o.svc.repo.Save(o.svc.cfg)
	o.svc.mu.Unlock()

	if saveErr != nil {
		return domain.Subscription{}, nil, saveErr
	}
	return sub, nodes, nil
}

// RefreshSubscription re-fetches one subscription, preserving existing node IDs/health where RawURI matches.
func (o *ConfigOrchestrator) RefreshSubscription(ctx context.Context, subID string) (domain.Subscription, error) {
	if o.fetcher == nil || o.parser == nil {
		return domain.Subscription{}, fmt.Errorf("subscription services not configured")
	}

	o.svc.mu.RLock()
	var subURL string
	found := false
	for _, sub := range o.svc.cfg.Subscriptions {
		if sub.ID == subID {
			subURL = sub.URL
			found = true
			break
		}
	}
	o.svc.mu.RUnlock()

	if !found {
		return domain.Subscription{}, domain.ErrSubscriptionNotFound
	}

	body, meta, fetchErr := o.fetcher.Fetch(ctx, subURL)
	if fetchErr != nil {
		o.svc.mu.Lock()
		for i := range o.svc.cfg.Subscriptions {
			if o.svc.cfg.Subscriptions[i].ID == subID {
				o.svc.cfg.Subscriptions[i].LastError = fetchErr.Error()
				updated := o.svc.cfg.Subscriptions[i]
				_ = o.svc.repo.Save(o.svc.cfg)
				o.svc.mu.Unlock()
				return updated, fetchErr
			}
		}
		o.svc.mu.Unlock()
		return domain.Subscription{}, fetchErr
	}

	nodes, parseErr := o.parser.ParseInput(string(body), subID)
	if parseErr != nil {
		o.svc.mu.Lock()
		for i := range o.svc.cfg.Subscriptions {
			if o.svc.cfg.Subscriptions[i].ID == subID {
				o.svc.cfg.Subscriptions[i].LastError = parseErr.Error()
				updated := o.svc.cfg.Subscriptions[i]
				_ = o.svc.repo.Save(o.svc.cfg)
				o.svc.mu.Unlock()
				return updated, parseErr
			}
		}
		o.svc.mu.Unlock()
		return domain.Subscription{}, parseErr
	}

	now := time.Now().UTC()

	o.svc.mu.Lock()
	var prevSubNodes []domain.ProxyConfig
	keptConfigs := make([]domain.ProxyConfig, 0, len(o.svc.cfg.Configs))
	for _, c := range o.svc.cfg.Configs {
		if c.SubscriptionID == subID {
			prevSubNodes = append(prevSubNodes, c)
		} else {
			keptConfigs = append(keptConfigs, c)
		}
	}
	reconcileSubscriptionNodes(prevSubNodes, nodes, subID, now, false, true)
	o.svc.cfg.Configs = append(keptConfigs, nodes...)

	var updatedSub domain.Subscription
	for i := range o.svc.cfg.Subscriptions {
		if o.svc.cfg.Subscriptions[i].ID == subID {
			if meta.Title != "" && strings.HasPrefix(o.svc.cfg.Subscriptions[i].Name, "اشتراک ") {
				o.svc.cfg.Subscriptions[i].Name = meta.Title
			}
			o.svc.cfg.Subscriptions[i].NodeCount = len(nodes)
			o.svc.cfg.Subscriptions[i].UploadBytes = meta.UploadBytes
			o.svc.cfg.Subscriptions[i].DownloadBytes = meta.DownloadBytes
			o.svc.cfg.Subscriptions[i].TotalBytes = meta.TotalBytes
			o.svc.cfg.Subscriptions[i].ExpireUnix = meta.ExpireUnix
			o.svc.cfg.Subscriptions[i].LastUpdatedAt = now
			o.svc.cfg.Subscriptions[i].LastError = ""
			updatedSub = o.svc.cfg.Subscriptions[i]
			break
		}
	}
	saveErr := o.svc.repo.Save(o.svc.cfg)
	o.svc.mu.Unlock()

	if saveErr != nil {
		return domain.Subscription{}, saveErr
	}
	o.ensureActiveConfigsValid(ctx)
	return updatedSub, nil
}

// RefreshAllSubscriptions fetches all enabled subscriptions sequentially or concurrently.
func (o *ConfigOrchestrator) RefreshAllSubscriptions(ctx context.Context) (int, error) {
	o.svc.mu.RLock()
	var ids []string
	for _, s := range o.svc.cfg.Subscriptions {
		if s.Enabled {
			ids = append(ids, s.ID)
		}
	}
	o.svc.mu.RUnlock()

	updated := 0
	var lastErr error
	for _, id := range ids {
		if _, err := o.RefreshSubscription(ctx, id); err != nil {
			lastErr = err
		} else {
			updated++
		}
	}
	return updated, lastErr
}

// ToggleSubscription enables or disables a subscription and its nodes.
func (o *ConfigOrchestrator) ToggleSubscription(ctx context.Context, subID string, enabled bool) (domain.Subscription, error) {
	return o.UpdateSubscription(ctx, subID, &enabled, nil, nil)
}

// UpdateSubscription updates a subscription's enabled flag, display name, and/or URL (re-fetching if the URL changed).
func (o *ConfigOrchestrator) UpdateSubscription(
	ctx context.Context,
	subID string,
	enabled *bool,
	name *string,
	rawURL *string,
) (domain.Subscription, error) {
	o.svc.mu.RLock()
	var current domain.Subscription
	found := false
	for _, s := range o.svc.cfg.Subscriptions {
		if s.ID == subID {
			current = s
			found = true
			break
		}
	}
	o.svc.mu.RUnlock()
	if !found {
		return domain.Subscription{}, domain.ErrSubscriptionNotFound
	}

	var fetchedBody []byte
	var fetchedMeta domain.SubscriptionFetchMeta
	var parsedNodes []domain.ProxyConfig
	urlChanged := false
	cleanNewURL := ""
	if rawURL != nil {
		cleanNewURL = strings.TrimSpace(*rawURL)
		if cleanNewURL == "" {
			return domain.Subscription{}, fmt.Errorf("subscription URL cannot be empty")
		}
		if cleanNewURL != current.URL {
			if o.fetcher == nil || o.parser == nil {
				return domain.Subscription{}, fmt.Errorf("subscription services not configured")
			}
			var err error
			fetchedBody, fetchedMeta, err = o.fetcher.Fetch(ctx, cleanNewURL)
			if err != nil {
				return domain.Subscription{}, err
			}
			parsedNodes, err = o.parser.ParseInput(string(fetchedBody), subID)
			if err != nil {
				return domain.Subscription{}, fmt.Errorf("subscription parsed zero configs: %w", err)
			}
			urlChanged = true
		}
	}

	now := time.Now().UTC()
	o.svc.mu.Lock()
	idx := -1
	for i := range o.svc.cfg.Subscriptions {
		if o.svc.cfg.Subscriptions[i].ID == subID {
			idx = i
			break
		}
	}
	if idx == -1 {
		o.svc.mu.Unlock()
		return domain.Subscription{}, domain.ErrSubscriptionNotFound
	}

	if urlChanged {
		o.svc.cfg.Subscriptions[idx].URL = cleanNewURL
		var prevSubNodes []domain.ProxyConfig
		keptConfigs := make([]domain.ProxyConfig, 0, len(o.svc.cfg.Configs))
		for _, c := range o.svc.cfg.Configs {
			if c.SubscriptionID == subID {
				prevSubNodes = append(prevSubNodes, c)
			} else {
				keptConfigs = append(keptConfigs, c)
			}
		}
		subEnabled := o.svc.cfg.Subscriptions[idx].Enabled
		if enabled != nil {
			subEnabled = *enabled
		}
		reconcileSubscriptionNodes(prevSubNodes, parsedNodes, subID, now, true, subEnabled)
		o.svc.cfg.Configs = append(keptConfigs, parsedNodes...)
		o.svc.cfg.Subscriptions[idx].NodeCount = len(parsedNodes)
		o.svc.cfg.Subscriptions[idx].UploadBytes = fetchedMeta.UploadBytes
		o.svc.cfg.Subscriptions[idx].DownloadBytes = fetchedMeta.DownloadBytes
		o.svc.cfg.Subscriptions[idx].TotalBytes = fetchedMeta.TotalBytes
		o.svc.cfg.Subscriptions[idx].ExpireUnix = fetchedMeta.ExpireUnix
		o.svc.cfg.Subscriptions[idx].LastUpdatedAt = now
		o.svc.cfg.Subscriptions[idx].LastError = ""
	}

	if name != nil {
		cleanName := strings.TrimSpace(*name)
		if cleanName != "" {
			o.svc.cfg.Subscriptions[idx].Name = cleanName
		} else if urlChanged && strings.TrimSpace(fetchedMeta.Title) != "" {
			o.svc.cfg.Subscriptions[idx].Name = strings.TrimSpace(fetchedMeta.Title)
		}
	}

	finalEnabled := o.svc.cfg.Subscriptions[idx].Enabled
	if enabled != nil {
		finalEnabled = *enabled
		o.svc.cfg.Subscriptions[idx].Enabled = finalEnabled
		for i := range o.svc.cfg.Configs {
			if o.svc.cfg.Configs[i].SubscriptionID == subID {
				o.svc.cfg.Configs[i].Enabled = finalEnabled
			}
		}
	}

	updated := o.svc.cfg.Subscriptions[idx]
	saveErr := o.svc.repo.Save(o.svc.cfg)
	o.svc.mu.Unlock()

	if saveErr != nil {
		return domain.Subscription{}, saveErr
	}
	if (enabled != nil && !*enabled) || urlChanged {
		o.ensureActiveConfigsValid(ctx)
	}
	return updated, nil
}

// DeleteSubscription removes a subscription and all nodes imported from it.
func (o *ConfigOrchestrator) DeleteSubscription(ctx context.Context, subID string) error {
	o.svc.mu.Lock()
	idx := -1
	for i := range o.svc.cfg.Subscriptions {
		if o.svc.cfg.Subscriptions[i].ID == subID {
			idx = i
			break
		}
	}
	if idx == -1 {
		o.svc.mu.Unlock()
		return domain.ErrSubscriptionNotFound
	}
	o.svc.cfg.Subscriptions = append(o.svc.cfg.Subscriptions[:idx], o.svc.cfg.Subscriptions[idx+1:]...)

	kept := make([]domain.ProxyConfig, 0, len(o.svc.cfg.Configs))
	deletedIDs := make(map[string]bool)
	for _, c := range o.svc.cfg.Configs {
		if c.SubscriptionID != subID {
			kept = append(kept, c)
		} else {
			deletedIDs[c.ID] = true
			if o.svc.cfg.CoreSelectedConfigID == c.ID {
				o.svc.cfg.CoreSelectedConfigID = ""
			}
		}
	}
	o.svc.cfg.Configs = kept
	saveErr := o.svc.repo.Save(o.svc.cfg)
	o.svc.mu.Unlock()

	if saveErr != nil {
		return saveErr
	}
	o.mu.Lock()
	wasStandaloneActive := o.coreStatus.Active && deletedIDs[o.coreStatus.ActiveConfigID]
	o.mu.Unlock()
	if wasStandaloneActive {
		_ = o.StopStandalone(ctx, true)
	}
	o.ensureActiveConfigsValid(ctx)
	return nil
}

// UpdateSettings updates core VPN mode, auto-failover options, and subscription auto-update interval.
func (o *ConfigOrchestrator) UpdateSettings(ctx context.Context, upd CoreSettingsUpdate) error {
	o.svc.mu.Lock()
	prevMode := o.svc.cfg.CoreMode
	prevSelectionMode := o.svc.cfg.CoreSelectionMode
	prevSelectedID := o.svc.cfg.CoreSelectedConfigID
	prevSysProxy := o.svc.cfg.CoreSetSystemProxy
	prevAllowLAN := o.svc.cfg.CoreAllowLAN
	prevKillSwitch := o.svc.cfg.CoreKillSwitch
	prevBlockIPv6 := o.svc.cfg.CoreBlockIPv6

	if upd.CoreMode != nil {
		if err := domain.ValidateCoreMode(*upd.CoreMode); err != nil {
			o.svc.mu.Unlock()
			return err
		}
		o.svc.cfg.CoreMode = *upd.CoreMode
	}
	if upd.CoreSelectionMode != nil {
		if *upd.CoreSelectionMode == domain.CoreSelectManual {
			o.svc.cfg.CoreSelectionMode = domain.CoreSelectManual
		} else {
			o.svc.cfg.CoreSelectionMode = domain.CoreSelectAuto
		}
	}
	if upd.CoreSelectedConfigID != nil {
		o.svc.cfg.CoreSelectedConfigID = strings.TrimSpace(*upd.CoreSelectedConfigID)
	}
	if upd.CoreSetSystemProxy != nil {
		o.svc.cfg.CoreSetSystemProxy = *upd.CoreSetSystemProxy
	}
	if upd.CoreAllowLAN != nil {
		o.svc.cfg.CoreAllowLAN = *upd.CoreAllowLAN
	}
	if upd.CoreKillSwitch != nil {
		o.svc.cfg.CoreKillSwitch = *upd.CoreKillSwitch
	}
	if upd.CoreBlockIPv6 != nil {
		o.svc.cfg.CoreBlockIPv6 = *upd.CoreBlockIPv6
	}
	if upd.SubAutoUpdateEnabled != nil {
		o.svc.cfg.SubAutoUpdateEnabled = *upd.SubAutoUpdateEnabled
	}
	if upd.SubAutoUpdateMinutes != nil {
		mins := *upd.SubAutoUpdateMinutes
		if mins < 5 {
			mins = 5
		}
		o.svc.cfg.SubAutoUpdateMinutes = mins
	}
	if upd.HealthCheckURL != nil {
		u := strings.TrimSpace(*upd.HealthCheckURL)
		if u == "" {
			u = domain.DefaultHealthCheckURL
		}
		o.svc.cfg.HealthCheckURL = u
	}
	if upd.BlockedCountries != nil {
		cleaned := make([]string, 0, len(*upd.BlockedCountries))
		for _, c := range *upd.BlockedCountries {
			if code := strings.ToUpper(strings.TrimSpace(c)); len(code) == 2 {
				cleaned = append(cleaned, code)
			}
		}
		o.svc.cfg.BlockedCountries = cleaned
	}

	coreEnabled := o.svc.cfg.CoreEnabled
	newMode := o.svc.cfg.CoreMode
	newSelectionMode := o.svc.cfg.CoreSelectionMode
	newSelectedID := o.svc.cfg.CoreSelectedConfigID
	newSysProxy := o.svc.cfg.CoreSetSystemProxy
	newAllowLAN := o.svc.cfg.CoreAllowLAN
	newKillSwitch := o.svc.cfg.CoreKillSwitch
	newBlockIPv6 := o.svc.cfg.CoreBlockIPv6
	saveErr := o.svc.repo.Save(o.svc.cfg)
	o.svc.mu.Unlock()

	o.mu.Lock()
	o.coreStatus.Mode = newMode
	o.mu.Unlock()

	if saveErr != nil {
		return saveErr
	}

	// Enforce/release TUN Kill-Switch transitions safely.
	if prevKillSwitch != newKillSwitch {
		if !newKillSwitch {
			_ = o.DisableKillSwitch(ctx)
		} else {
			if !o.canManageKillSwitch() {
				o.svc.mu.Lock()
				o.svc.cfg.CoreKillSwitch = prevKillSwitch
				_ = o.svc.repo.Save(o.svc.cfg)
				o.svc.mu.Unlock()
				if o.svc.Language() == "fa" {
					o.setCoreError("قابلیت Kill-Switch نیاز به دسترسی Administrator یا نصب سرویس Vexel دارد.")
				} else {
					o.setCoreError("Kill-Switch requires Administrator privileges or the Vexel Background Service installed.")
				}
				return domain.ErrNotAdmin
			}
			if o.isStandaloneActive() && newMode != domain.CoreModeProxy {
				if err := o.applyKillSwitch(ctx, true, o.activeStandaloneServerHost()); err != nil {
					o.svc.mu.Lock()
					o.svc.cfg.CoreKillSwitch = prevKillSwitch
					_ = o.svc.repo.Save(o.svc.cfg)
					o.svc.mu.Unlock()
					o.setCoreError(err.Error())
					return err
				}
			}
		}
	} else if newMode == domain.CoreModeProxy && o.isKillSwitchActive() {
		// Proxy-only mode does not use TUN; never leave direct NIC blocked in Proxy-only mode.
		_ = o.DisableKillSwitch(ctx)
	}

	if prevAllowLAN != newAllowLAN && o.svc.proxy != nil && o.svc.proxy.IsRunning() {
		_ = o.svc.proxy.Stop(ctx)
		_ = o.svc.StartGateway()
	}

	if (coreEnabled || o.isStandaloneActive()) && (prevMode != newMode || prevSysProxy != newSysProxy || prevAllowLAN != newAllowLAN || prevBlockIPv6 != newBlockIPv6) {
		return o.StartStandalone(ctx)
	}
	if (coreEnabled || o.isStandaloneActive()) && (prevSelectionMode != newSelectionMode || (newSelectionMode == domain.CoreSelectManual && (prevSelectedID != newSelectedID || o.activeStandaloneID() != newSelectedID))) {
		return o.SelectStandaloneConfig(ctx, newSelectionMode, newSelectedID)
	}
	return nil
}

// TestConfig probes a single ProxyConfig for HTTP reachability, latency, exit IP/country, and geo-blocks.
func (o *ConfigOrchestrator) TestConfig(ctx context.Context, configID string, targetURL string) (domain.ConfigHealthResult, error) {
	if o.engine == nil {
		return domain.ConfigHealthResult{}, fmt.Errorf("config runtime engine not configured")
	}

	o.svc.mu.RLock()
	var targetCfg *domain.ProxyConfig
	for i := range o.svc.cfg.Configs {
		if o.svc.cfg.Configs[i].ID == configID {
			cp := o.svc.cfg.Configs[i]
			targetCfg = &cp
			break
		}
	}
	if targetURL == "" {
		targetURL = o.svc.cfg.HealthCheckURL
	}
	blocked := append([]string(nil), o.svc.cfg.BlockedCountries...)
	o.svc.mu.RUnlock()

	if targetCfg == nil {
		return domain.ConfigHealthResult{}, domain.ErrConfigNotFound
	}

	directIface := o.directInterfaceName()
	res := o.engine.ProbeConfig(ctx, *targetCfg, directIface, targetURL, blocked)
	o.storeHealthResults([]domain.ConfigHealthResult{res})
	return res, nil
}

// TestAllConfigs benchmarks all enabled configs concurrently against targetURL & geo restrictions.
func (o *ConfigOrchestrator) TestAllConfigs(ctx context.Context, targetURL string) ([]domain.ConfigHealthResult, error) {
	return o.TestConfigsByIDs(ctx, nil, targetURL)
}

// TestConfigsByIDs benchmarks the specified config IDs (or all enabled configs if configIDs is empty)
// concurrently against targetURL & geo restrictions.
func (o *ConfigOrchestrator) TestConfigsByIDs(ctx context.Context, configIDs []string, targetURL string) ([]domain.ConfigHealthResult, error) {
	return o.TestConfigsStream(ctx, configIDs, targetURL, nil)
}

// TestConfigsStream benchmarks the specified config IDs (or all enabled configs if configIDs is empty)
// concurrently and invokes onResult immediately as each individual node completes, updating in-memory
// health state right away and persisting once at the end to avoid disk-lock contention during probing.
func (o *ConfigOrchestrator) TestConfigsStream(
	ctx context.Context,
	configIDs []string,
	targetURL string,
	onResult func(domain.ConfigHealthResult),
) ([]domain.ConfigHealthResult, error) {
	if o.engine == nil {
		return nil, fmt.Errorf("config runtime engine not configured")
	}

	var idSet map[string]bool
	if len(configIDs) > 0 {
		idSet = make(map[string]bool, len(configIDs))
		for _, id := range configIDs {
			if strings.TrimSpace(id) != "" {
				idSet[id] = true
			}
		}
	}

	o.svc.mu.RLock()
	configs := make([]domain.ProxyConfig, 0, len(o.svc.cfg.Configs))
	for _, c := range o.svc.cfg.Configs {
		if len(idSet) > 0 {
			if idSet[c.ID] {
				configs = append(configs, c)
			}
		} else if c.Enabled {
			configs = append(configs, c)
		}
	}
	if targetURL == "" {
		targetURL = o.svc.cfg.HealthCheckURL
	}
	blocked := append([]string(nil), o.svc.cfg.BlockedCountries...)
	o.svc.mu.RUnlock()

	if len(configs) == 0 {
		return []domain.ConfigHealthResult{}, nil
	}

	directIface := o.directInterfaceName()
	results := o.probeSliceConcurrently(ctx, configs, directIface, targetURL, blocked, onResult)
	o.storeHealthResults(results)
	return results, nil
}

// StartStandalone starts the standalone Config VPN in Proxy, Tunnel (Wintun), or Hybrid mode.
func (o *ConfigOrchestrator) StartStandalone(ctx context.Context) error {
	return o.startStandaloneInternal(ctx, "")
}

// SyncStandaloneRules reloads an active TUN/Hybrid instance cleanly so updated IP/domain/LAN rules
// take effect immediately while preserving the active node.
func (o *ConfigOrchestrator) SyncStandaloneRules(ctx context.Context) error {
	o.mu.Lock()
	active := o.coreStatus.Active
	tunActive := o.coreStatus.TunnelActive
	activeID := o.coreStatus.ActiveConfigID
	ksActive := o.coreStatus.KillSwitchActive
	o.mu.Unlock()
	if !active || !tunActive {
		if ksActive {
			return o.applyKillSwitch(ctx, true, o.activeStandaloneServerHost())
		}
		return nil
	}
	return o.startStandaloneInternal(ctx, activeID)
}

// RecoverStandaloneAfterServiceRestart re-establishes standalone TUN and/or Kill-Switch on the new
// VexelService instance if the background service unexpectedly restarted while active.
func (o *ConfigOrchestrator) RecoverStandaloneAfterServiceRestart(ctx context.Context) error {
	o.mu.Lock()
	active := o.coreStatus.Active
	viaService := o.standaloneViaService
	ksViaService := o.killSwitchViaService
	activeID := o.coreStatus.ActiveConfigID
	o.mu.Unlock()

	if active && viaService {
		return o.startStandaloneInternal(ctx, activeID)
	}
	if ksViaService {
		return o.applyKillSwitch(ctx, true, o.activeStandaloneServerHost())
	}
	return nil
}

func (o *ConfigOrchestrator) startStandaloneInternal(ctx context.Context, preferredConfigID string) error {
	if o.engine == nil {
		return fmt.Errorf("config runtime engine not configured")
	}

	o.svc.mu.RLock()
	cfg := o.svc.cfg
	o.svc.mu.RUnlock()

	useService := false
	if cfg.CoreMode != domain.CoreModeProxy && !o.svc.transparent.IsAdmin() {
		if o.svc.helperService != nil && o.svc.helperService.IsHelperAvailable() {
			useService = true
		} else {
			if o.svc.Language() == "fa" {
				o.setCoreError("حالت تانل (TUN) و ترکیبی نیاز به دسترسی Administrator یا نصب سرویس Vexel دارد.")
			} else {
				o.setCoreError("System TUN / Hybrid mode requires Administrator privileges or the Vexel Background Service installed.")
			}
			return domain.ErrNotAdmin
		}
	}

	var chosen domain.ProxyConfig
	var err error
	if cfg.CoreSelectionMode == domain.CoreSelectManual && cfg.CoreSelectedConfigID != "" {
		var ok bool
		chosen, ok = o.findConfigByID(cfg.CoreSelectedConfigID)
		if !ok || !chosen.Enabled {
			return domain.ErrConfigNotFound
		}
	} else if preferredConfigID != "" {
		if preferred, ok := o.findConfigByID(preferredConfigID); ok && preferred.Enabled {
			chosen = preferred
		} else {
			chosen, err = o.SelectBestConfig(ctx, "standalone", cfg.HealthCheckURL, "", true)
			if err != nil {
				o.setCoreError(err.Error())
				return err
			}
		}
	} else {
		chosen, err = o.SelectBestConfig(ctx, "standalone", cfg.HealthCheckURL, "", true)
		if err != nil {
			o.setCoreError(err.Error())
			return err
		}
	}

	adapters, _ := o.svc.discoverAdapters(true)
	tunnelAd := pickTunnelAdapter(adapters, cfg.TunnelAdapterName)
	directAd := pickDirectAdapter(adapters, cfg.DirectAdapterName, tunnelAd)
	adInfo := o.svc.discoverAD(false, directAd, cfg.DirectDNS)

	// Start local mixed proxy when in Proxy, Hybrid, or AllowLAN mode.
	proxyActive := false
	sysProxyActive := false
	if cfg.CoreMode == domain.CoreModeProxy || cfg.CoreMode == domain.CoreModeHybrid || cfg.CoreAllowLAN {
		wantBind := effectiveProxyBindAddr(o.svc.cfg.ListenAddr, cfg.CoreAllowLAN)
		if o.svc.proxy.IsRunning() && o.svc.proxy.ListenAddr() != wantBind {
			_ = o.svc.proxy.Stop(ctx)
		}
		if err := o.svc.StartGateway(); err != nil {
			o.setCoreError(err.Error())
			return err
		}
		proxyActive = true
		if cfg.CoreSetSystemProxy && cfg.CoreMode != domain.CoreModeTunnel && o.sysProxy != nil {
			listenAddr := localLoopbackAddr(o.svc.cfg.ListenAddr)
			if act := o.svc.proxy.ListenAddr(); act != "" {
				listenAddr = localLoopbackAddr(act)
			}
			if sErr := o.sysProxy.Enable(listenAddr); sErr != nil {
				if o.svc.Language() == "fa" {
					o.setCoreError("خطا در تنظیم پروکسی سیستم: " + sErr.Error())
				} else {
					o.setCoreError("Failed to set Windows System Proxy: " + sErr.Error())
				}
			} else {
				sysProxyActive = true
			}
		}
	}
	if (!cfg.CoreSetSystemProxy || cfg.CoreMode == domain.CoreModeTunnel) && o.sysProxy != nil && o.sysProxy.IsActive() {
		_ = o.sysProxy.Restore()
	}

	// If Kill-Switch is enabled for TUN/Hybrid, arm or refresh its allow-list with the chosen server IP
	// BEFORE starting Xray TUN so the new server IP can connect even when reconnecting under an active Kill-Switch.
	cfg.Rules = standaloneRules(cfg.Rules)
	ksWasActive := o.isKillSwitchActive()
	if cfg.CoreKillSwitch && cfg.CoreMode != domain.CoreModeProxy {
		if ksErr := o.applyKillSwitchWithContext(ctx, true, directAd, chosen.Server, cfg.Rules, cfg.BypassLocalNetworks, adInfo); ksErr != nil {
			if sysProxyActive && o.sysProxy != nil {
				_ = o.sysProxy.Restore()
			}
			o.setCoreError(ksErr.Error())
			return ksErr
		}
	} else if ksWasActive {
		_ = o.DisableKillSwitch(ctx)
	}

	resolvedAppRules := resolveAppRulesForTUN(cfg.AppRules, cfg.Configs, chosen)
	var tunIface string
	if useService && cfg.CoreMode != domain.CoreModeProxy {
		tunIface, err = o.svc.helperService.StartStandaloneTUN(ctx, cfg.CoreMode, chosen, directAd, cfg.Rules, resolvedAppRules, cfg.BypassLocalNetworks, cfg.CoreBlockIPv6, adInfo)
	} else {
		tunIface, err = o.engine.StartStandalone(ctx, cfg.CoreMode, chosen, directAd, cfg.Rules, resolvedAppRules, cfg.BypassLocalNetworks, cfg.CoreBlockIPv6, adInfo)
	}
	if err != nil {
		if sysProxyActive && o.sysProxy != nil {
			_ = o.sysProxy.Restore()
		}
		// Roll back Kill-Switch if it wasn't already active before this failed connect attempt.
		if !ksWasActive && o.isKillSwitchActive() {
			_ = o.DisableKillSwitch(ctx)
		}
		o.setCoreError(err.Error())
		return err
	}

	o.svc.mu.Lock()
	o.svc.cfg.CoreEnabled = true
	_ = o.svc.repo.Save(o.svc.cfg)
	o.svc.mu.Unlock()

	o.mu.Lock()
	o.standaloneViaService = useService && cfg.CoreMode != domain.CoreModeProxy
	if !o.coreStatus.Active || o.coreStatus.ConnectedAtUnix == 0 {
		o.coreStatus.ConnectedAtUnix = time.Now().Unix()
	}
	o.coreStatus.Active = true
	o.coreStatus.Mode = cfg.CoreMode
	o.coreStatus.ProxyActive = proxyActive
	o.coreStatus.TunnelActive = cfg.CoreMode == domain.CoreModeTunnel || cfg.CoreMode == domain.CoreModeHybrid
	o.coreStatus.IPv6Blocked = o.coreStatus.TunnelActive && cfg.CoreBlockIPv6
	o.coreStatus.SystemProxySet = sysProxyActive
	o.coreStatus.TunInterface = tunIface
	o.coreStatus.ActiveConfigID = chosen.ID
	o.coreStatus.ActiveConfigName = chosen.Name
	if chosen.LastHealth != nil {
		o.coreStatus.ActiveCountry = chosen.LastHealth.CountryCode
		o.coreStatus.ActiveLatencyMs = chosen.LastHealth.LatencyMs
	}
	o.coreStatus.LastError = ""
	o.mu.Unlock()

	return nil
}

// StopStandalone stops standalone TUN, restores Windows System Proxy if set, and updates config state.
func (o *ConfigOrchestrator) StopStandalone(ctx context.Context, persistDisabled bool) error {
	o.mu.Lock()
	viaService := o.standaloneViaService
	o.standaloneViaService = false
	o.mu.Unlock()

	if viaService && o.svc.helperService != nil {
		_ = o.svc.helperService.StopStandaloneTUN(ctx)
	}
	if o.engine != nil {
		_ = o.engine.StopStandalone(ctx)
	}
	if o.sysProxy != nil && o.sysProxy.IsActive() {
		_ = o.sysProxy.Restore()
	}

	if persistDisabled {
		o.svc.mu.Lock()
		o.svc.cfg.CoreEnabled = false
		_ = o.svc.repo.Save(o.svc.cfg)
		o.svc.mu.Unlock()
	}

	o.mu.Lock()
	o.coreStatus.Active = false
	o.coreStatus.ProxyActive = false
	o.coreStatus.TunnelActive = false
	o.coreStatus.IPv6Blocked = false
	o.coreStatus.SystemProxySet = false
	o.coreStatus.TunInterface = ""
	o.coreStatus.ConnectedAtUnix = 0
	o.coreStatus.BytesSent = 0
	o.coreStatus.BytesRecv = 0
	o.coreStatus.SpeedUpBps = 0
	o.coreStatus.SpeedDownBps = 0
	o.coreStatus.ActiveTunConns = 0
	o.coreStatus.LastError = ""
	o.lastStatsAt = time.Time{}
	o.lastBytesSent = 0
	o.lastBytesRecv = 0
	o.speedUpBps = 0
	o.speedDownBps = 0
	o.mu.Unlock()

	return nil
}

// DisableKillSwitch unconditionally removes the Windows Firewall Kill-Switch rule (if active).
// Always called on StopAll (app exit), ResetConfig, or when the user disables Kill-Switch.
func (o *ConfigOrchestrator) DisableKillSwitch(ctx context.Context) error {
	o.mu.Lock()
	viaService := o.killSwitchViaService
	o.killSwitchViaService = false
	o.coreStatus.KillSwitchActive = false
	o.mu.Unlock()

	var lastErr error
	if viaService && o.svc.helperService != nil {
		if err := o.svc.helperService.SetKillSwitch(ctx, false, nil, "", nil, false, domain.ActiveDirectoryInfo{}); err != nil {
			lastErr = err
		}
	} else if !o.svc.transparent.IsAdmin() && o.svc.helperService != nil && o.svc.helperService.IsHelperAvailable() {
		if err := o.svc.helperService.SetKillSwitch(ctx, false, nil, "", nil, false, domain.ActiveDirectoryInfo{}); err != nil {
			lastErr = err
		}
	}
	if o.engine != nil {
		if err := o.engine.SetKillSwitch(ctx, false, nil, "", nil, false, domain.ActiveDirectoryInfo{}); err != nil && lastErr == nil {
			lastErr = err
		}
	}
	return lastErr
}

func (o *ConfigOrchestrator) isKillSwitchActive() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.coreStatus.KillSwitchActive
}

func (o *ConfigOrchestrator) canManageKillSwitch() bool {
	if o.svc.transparent != nil && o.svc.transparent.IsAdmin() {
		return true
	}
	return o.svc.helperService != nil && o.svc.helperService.IsHelperAvailable()
}

func (o *ConfigOrchestrator) activeStandaloneServerHost() string {
	id := o.activeStandaloneID()
	if id == "" {
		o.svc.mu.RLock()
		id = o.svc.cfg.CoreSelectedConfigID
		o.svc.mu.RUnlock()
	}
	if id != "" {
		if cfg, ok := o.findConfigByID(id); ok {
			return cfg.Server
		}
	}
	return ""
}

func (o *ConfigOrchestrator) applyKillSwitch(ctx context.Context, enabled bool, serverHost string) error {
	if !enabled {
		return o.DisableKillSwitch(ctx)
	}
	o.svc.mu.RLock()
	cfg := o.svc.cfg
	o.svc.mu.RUnlock()

	adapters, _ := o.svc.discoverAdapters(true)
	tunnelAd := pickTunnelAdapter(adapters, cfg.TunnelAdapterName)
	directAd := pickDirectAdapter(adapters, cfg.DirectAdapterName, tunnelAd)
	adInfo := o.svc.discoverAD(false, directAd, cfg.DirectDNS)
	return o.applyKillSwitchWithContext(ctx, true, directAd, serverHost, standaloneRules(cfg.Rules), cfg.BypassLocalNetworks, adInfo)
}

func (o *ConfigOrchestrator) applyKillSwitchWithContext(
	ctx context.Context,
	enabled bool,
	directAd *domain.NetworkAdapter,
	serverHost string,
	rules []domain.Rule,
	bypassLocal bool,
	adInfo domain.ActiveDirectoryInfo,
) error {
	if !enabled {
		return o.DisableKillSwitch(ctx)
	}
	useService := false
	if o.svc.transparent == nil || !o.svc.transparent.IsAdmin() {
		if o.svc.helperService != nil && o.svc.helperService.IsHelperAvailable() {
			useService = true
		} else {
			return domain.ErrNotAdmin
		}
	}

	var err error
	if useService {
		err = o.svc.helperService.SetKillSwitch(ctx, true, directAd, serverHost, rules, bypassLocal, adInfo)
	} else if o.engine != nil {
		err = o.engine.SetKillSwitch(ctx, true, directAd, serverHost, rules, bypassLocal, adInfo)
	}
	if err != nil {
		return err
	}

	o.mu.Lock()
	o.killSwitchViaService = useService
	o.coreStatus.KillSwitchActive = true
	o.mu.Unlock()
	return nil
}

// SelectStandaloneConfig sets the standalone selected node (or re-triggers Auto selection) and applies immediately.
func (o *ConfigOrchestrator) SelectStandaloneConfig(ctx context.Context, mode domain.CoreSelectionMode, configID string) error {
	// Read current standalone ID BEFORE acquiring o.svc.mu to preserve strict lock hierarchy (o.svc.mu -> o.mu).
	curActiveID := o.activeStandaloneID()

	o.svc.mu.Lock()
	o.svc.cfg.CoreSelectionMode = mode
	if mode == domain.CoreSelectManual {
		if configID != "" {
			o.svc.cfg.CoreSelectedConfigID = configID
		} else if o.svc.cfg.CoreSelectedConfigID == "" && curActiveID != "" {
			o.svc.cfg.CoreSelectedConfigID = curActiveID
		}
		configID = o.svc.cfg.CoreSelectedConfigID
	}
	coreEnabled := o.svc.cfg.CoreEnabled
	healthURL := o.svc.cfg.HealthCheckURL
	isFA := domain.NormalizeLanguage(o.svc.cfg.Language) == "fa"
	_ = o.svc.repo.Save(o.svc.cfg)
	o.svc.mu.Unlock()

	if !coreEnabled && !o.isStandaloneActive() {
		return nil
	}

	if mode == domain.CoreSelectManual && configID != "" {
		chosen, ok := o.findConfigByID(configID)
		if !ok {
			return domain.ErrConfigNotFound
		}
		reason := "Manual user selection"
		if isFA {
			reason = "انتخاب دستی کاربر"
		}
		return o.applyStandaloneNodeSwitch(ctx, chosen, reason)
	}
	best, err := o.SelectBestConfig(ctx, "standalone", healthURL, "", true)
	if err != nil {
		return err
	}
	reason := "Auto-selected fastest healthy config"
	if isFA {
		reason = "انتخاب خودکار سریع‌ترین کانفیگ"
	}
	return o.applyStandaloneNodeSwitch(ctx, best, reason)
}

// EnsureAppConfigReady verifies or selects a usable config for an ActionConfig AppRule before launching the app.
func (o *ConfigOrchestrator) EnsureAppConfigReady(ctx context.Context, rule domain.AppRule) (domain.ProxyConfig, error) {
	if o.engine == nil {
		return domain.ProxyConfig{}, fmt.Errorf("config runtime engine not configured")
	}

	mode := domain.NormalizeAppConfigMode(string(rule.ConfigMode))
	if mode == domain.AppConfigSpecific {
		if strings.TrimSpace(rule.ConfigID) == "" {
			return domain.ProxyConfig{}, domain.ErrConfigNotFound
		}
		cfg, ok := o.findConfigByID(rule.ConfigID)
		if !ok || !cfg.Enabled {
			return domain.ProxyConfig{}, domain.ErrConfigNotFound
		}
		o.setActiveForScope(rule.ID, cfg)
		return cfg, nil
	}

	requireUnrestricted := mode == domain.AppConfigAuto
	chosen, err := o.SelectBestConfig(ctx, rule.ID, rule.ConfigTestURL, "", requireUnrestricted)
	if err != nil {
		return domain.ProxyConfig{}, err
	}

	// Re-probe stale cached nodes right before launching the app so geo-blocked or dead nodes never slip through.
	if chosen.LastHealth == nil || time.Since(chosen.LastHealth.TestedAt) > 15*time.Second {
		res, pErr := o.TestConfig(ctx, chosen.ID, rule.ConfigTestURL)
		if pErr == nil && res.Reachable && (!requireUnrestricted || !res.GeoBlocked) {
			chosen.LastHealth = &res
			o.setActiveForScope(rule.ID, chosen)
			return chosen, nil
		}
		reason := ""
		if pErr != nil {
			reason = pErr.Error()
		} else if res.GeoBlocked {
			reason = res.GeoReason
		} else {
			reason = res.Error
		}
		o.markConfigFailed(rule.ID, chosen.ID, reason)

		retry, rErr := o.SelectBestConfig(ctx, rule.ID, rule.ConfigTestURL, chosen.ID, requireUnrestricted)
		if rErr != nil {
			return domain.ProxyConfig{}, rErr
		}
		chosen = retry
	}

	o.setActiveForScope(rule.ID, chosen)
	return chosen, nil
}

// DialViaConfig routes a TCP/UDP connection through the designated or auto-selected built-in Xray config,
// failing over instantaneously to the next healthy node if Auto mode encounters a connection error.
func (o *ConfigOrchestrator) DialViaConfig(
	ctx context.Context,
	scopeKey string,
	mode domain.AppConfigMode,
	pinnedID string,
	testURL string,
	host string,
	port string,
) (net.Conn, domain.ProxyConfig, error) {
	if o.engine == nil {
		return nil, domain.ProxyConfig{}, fmt.Errorf("config runtime engine not configured")
	}

	directIface := o.directInterfaceName()

	if mode == domain.AppConfigSpecific && pinnedID != "" {
		cfg, ok := o.findConfigByID(pinnedID)
		if !ok || !cfg.Enabled {
			return nil, domain.ProxyConfig{}, domain.ErrConfigNotFound
		}
		conn, err := o.engine.DialThroughConfig(ctx, cfg, directIface, "tcp", host, port)
		return conn, cfg, err
	}

	requireUnrestricted := mode == domain.AppConfigAuto
	chosen, err := o.getOrSelectAutoConfig(ctx, scopeKey, testURL, requireUnrestricted)
	if err != nil {
		return nil, domain.ProxyConfig{}, err
	}

	conn, dialErr := o.engine.DialThroughConfig(ctx, chosen, directIface, "tcp", host, port)
	if dialErr == nil {
		return conn, chosen, nil
	}

	// Don't switch configs if caller cancelled or target host was invalid; retry on actual proxy/upstream errors.
	if ctx.Err() != nil {
		return nil, chosen, dialErr
	}

	o.markConfigFailed(scopeKey, chosen.ID, dialErr.Error())
	backup, bErr := o.SelectBestConfig(ctx, scopeKey, testURL, chosen.ID, requireUnrestricted)
	if bErr != nil {
		return nil, chosen, dialErr
	}

	o.recordFailover(scopeKey, chosen, backup, dialErr.Error())
	conn2, dialErr2 := o.engine.DialThroughConfig(ctx, backup, directIface, "tcp", host, port)
	if dialErr2 != nil {
		return nil, backup, dialErr2
	}
	return conn2, backup, nil
}

// SelectBestConfig finds the fastest reachable config, optionally enforcing zero geo/location restrictions.
func (o *ConfigOrchestrator) SelectBestConfig(ctx context.Context, scopeKey, targetURL, excludeID string, requireUnrestricted bool) (domain.ProxyConfig, error) {
	o.svc.mu.RLock()
	var candidates []domain.ProxyConfig
	for _, c := range o.svc.cfg.Configs {
		if c.Enabled && c.ID != excludeID {
			candidates = append(candidates, c)
		}
	}
	if targetURL == "" {
		targetURL = o.svc.cfg.HealthCheckURL
	}
	blocked := append([]string(nil), o.svc.cfg.BlockedCountries...)
	o.svc.mu.RUnlock()

	if len(candidates) == 0 {
		return domain.ProxyConfig{}, domain.ErrNoHealthyConfig
	}

	// Fast path: check already-tested healthy nodes (not in recent failure cooldown).
	o.mu.Lock()
	var ready []domain.ProxyConfig
	for _, c := range candidates {
		if c.LastHealth == nil || !c.LastHealth.Reachable {
			continue
		}
		if requireUnrestricted && c.LastHealth.GeoBlocked {
			continue
		}
		if t, failed := o.failedAt[scopeKey+":"+c.ID]; failed && time.Since(t) < failoverFailureCooldown {
			continue
		}
		// Ensure target-specific test matches if this scope specifies a custom test URL.
		if targetURL != "" && c.LastHealth.TargetURL == targetURL && time.Since(c.LastHealth.TestedAt) < 5*time.Minute {
			ready = append(ready, c)
		} else if targetURL == domain.DefaultHealthCheckURL && time.Since(c.LastHealth.TestedAt) < 5*time.Minute {
			ready = append(ready, c)
		}
	}
	o.mu.Unlock()

	if len(ready) > 0 {
		sort.Slice(ready, func(i, j int) bool {
			return ready[i].LastHealth.LatencyMs < ready[j].LastHealth.LatencyMs
		})
		o.setActiveForScope(scopeKey, ready[0])
		return ready[0], nil
	}

	// Coalesce concurrent full-fleet sweeps for identical scope/target to prevent probe thundering herds.
	sfKey := scopeKey + "|" + targetURL + "|" + excludeID + "|" + strconv.FormatBool(requireUnrestricted)
	val, err, _ := o.selectSF.Do(sfKey, func() (any, error) {
		directIface := o.directInterfaceName()
		results := o.probeSliceConcurrently(ctx, candidates, directIface, targetURL, blocked, nil)
		o.storeHealthResults(results)

		resByID := make(map[string]domain.ConfigHealthResult, len(results))
		for _, r := range results {
			resByID[r.ConfigID] = r
		}

		var healthy []domain.ProxyConfig
		for i := range candidates {
			if r, ok := resByID[candidates[i].ID]; ok && r.Reachable && (!requireUnrestricted || !r.GeoBlocked) {
				cp := candidates[i]
				rCopy := r
				cp.LastHealth = &rCopy
				healthy = append(healthy, cp)
			}
		}
		if len(healthy) == 0 {
			return domain.ProxyConfig{}, domain.ErrNoHealthyConfig
		}

		sort.Slice(healthy, func(i, j int) bool {
			return healthy[i].LastHealth.LatencyMs < healthy[j].LastHealth.LatencyMs
		})
		o.setActiveForScope(scopeKey, healthy[0])
		return healthy[0], nil
	})
	if err != nil {
		return domain.ProxyConfig{}, err
	}
	return val.(domain.ProxyConfig), nil
}

// Status returns the live CoreStatus and per-app active failover map for StatusSnapshot.
func (o *ConfigOrchestrator) Status() (domain.CoreStatus, map[string]string, map[string]string) {
	o.mu.Lock()
	active := o.coreStatus.Active
	tunActive := o.coreStatus.TunnelActive
	viaService := o.standaloneViaService
	o.mu.Unlock()

	// Sample live TUN byte/connection counters outside the mutex when TUN is active.
	var tunStats domain.TUNStats
	var hasTunStats bool
	if active && tunActive {
		if viaService && o.svc.helperService != nil {
			qCtx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
			if ts, err := o.svc.helperService.GetTUNStats(qCtx); err == nil {
				tunStats = ts
				hasTunStats = true
			}
			cancel()
		} else if o.engine != nil {
			tunStats = o.engine.TUNStats()
			hasTunStats = true
		}
	}

	o.mu.Lock()

	if hasTunStats {
		now := time.Now()
		if !o.lastStatsAt.IsZero() {
			dt := now.Sub(o.lastStatsAt).Seconds()
			if dt >= 0.25 {
				dSent := tunStats.BytesSent - o.lastBytesSent
				dRecv := tunStats.BytesRecv - o.lastBytesRecv
				if dSent < 0 {
					dSent = 0
				}
				if dRecv < 0 {
					dRecv = 0
				}
				o.speedUpBps = int64(float64(dSent) / dt)
				o.speedDownBps = int64(float64(dRecv) / dt)
				o.lastStatsAt = now
				o.lastBytesSent = tunStats.BytesSent
				o.lastBytesRecv = tunStats.BytesRecv
			}
		} else {
			o.lastStatsAt = now
			o.lastBytesSent = tunStats.BytesSent
			o.lastBytesRecv = tunStats.BytesRecv
		}
		o.coreStatus.BytesSent = tunStats.BytesSent
		o.coreStatus.BytesRecv = tunStats.BytesRecv
		o.coreStatus.SpeedUpBps = o.speedUpBps
		o.coreStatus.SpeedDownBps = o.speedDownBps
		o.coreStatus.ActiveTunConns = tunStats.ActiveConns
	}

	st := o.coreStatus
	ids := make(map[string]string, len(o.appActiveIDs))
	for k, v := range o.appActiveIDs {
		ids[k] = v
	}
	geos := make(map[string]string, len(o.appGeoLabels))
	for k, v := range o.appGeoLabels {
		geos[k] = v
	}
	o.mu.Unlock()

	// Never acquire o.svc.mu while holding o.mu (prevents AB-BA mutex deadlock).
	o.svc.mu.RLock()
	if st.Mode == "" || !st.Active {
		st.Mode = o.svc.cfg.CoreMode
	}
	if st.ActiveConfigID != "" {
		for _, c := range o.svc.cfg.Configs {
			if c.ID == st.ActiveConfigID {
				st.ActiveConfigName = c.Name
				if c.LastHealth != nil {
					st.ActiveCountry = c.LastHealth.CountryCode
					st.ActiveLatencyMs = c.LastHealth.LatencyMs
				}
				break
			}
		}
	}
	o.svc.mu.RUnlock()

	return st, ids, geos
}

func (o *ConfigOrchestrator) isStandaloneActive() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.coreStatus.Active
}

func (o *ConfigOrchestrator) activeStandaloneID() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.coreStatus.ActiveConfigID
}

func (o *ConfigOrchestrator) getStandaloneActiveConfig(ctx context.Context) (domain.ProxyConfig, error) {
	o.svc.mu.RLock()
	selMode := o.svc.cfg.CoreSelectionMode
	selID := o.svc.cfg.CoreSelectedConfigID
	healthURL := o.svc.cfg.HealthCheckURL
	o.svc.mu.RUnlock()

	if selMode == domain.CoreSelectManual && selID != "" {
		if cfg, ok := o.findConfigByID(selID); ok && cfg.Enabled {
			return cfg, nil
		}
		return domain.ProxyConfig{}, domain.ErrConfigNotFound
	}
	return o.getOrSelectAutoConfig(ctx, "standalone", healthURL, true)
}

func (o *ConfigOrchestrator) getOrSelectAutoConfig(ctx context.Context, scopeKey, testURL string, requireUnrestricted bool) (domain.ProxyConfig, error) {
	o.mu.Lock()
	curID := o.appActiveIDs[scopeKey]
	if scopeKey == "standalone" && o.coreStatus.ActiveConfigID != "" {
		curID = o.coreStatus.ActiveConfigID
	}
	_, recentlyFailed := o.failedAt[scopeKey+":"+curID]
	o.mu.Unlock()

	if curID != "" && !recentlyFailed {
		if cfg, ok := o.findConfigByID(curID); ok && cfg.Enabled {
			if !requireUnrestricted || cfg.LastHealth == nil || !cfg.LastHealth.GeoBlocked {
				return cfg, nil
			}
		}
	}
	return o.SelectBestConfig(ctx, scopeKey, testURL, "", requireUnrestricted)
}

func (o *ConfigOrchestrator) setActiveForScope(scopeKey string, cfg domain.ProxyConfig) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.appActiveIDs[scopeKey] = cfg.ID
	if cfg.LastHealth != nil && cfg.LastHealth.CountryCode != "" {
		o.appGeoLabels[scopeKey] = cfg.LastHealth.CountryCode
	}
	if scopeKey == "standalone" {
		o.coreStatus.ActiveConfigID = cfg.ID
		o.coreStatus.ActiveConfigName = cfg.Name
		if cfg.LastHealth != nil {
			o.coreStatus.ActiveCountry = cfg.LastHealth.CountryCode
			o.coreStatus.ActiveLatencyMs = cfg.LastHealth.LatencyMs
		}
	}
}

func (o *ConfigOrchestrator) markConfigFailed(scopeKey, configID, reason string) {
	o.mu.Lock()
	o.failedAt[scopeKey+":"+configID] = time.Now()
	o.mu.Unlock()

	o.svc.mu.Lock()
	for i := range o.svc.cfg.Configs {
		if o.svc.cfg.Configs[i].ID == configID {
			// Replace pointer with a fresh copy (immutable pattern) to avoid data races with StatusWithRoutes.
			var next domain.ConfigHealthResult
			if o.svc.cfg.Configs[i].LastHealth != nil {
				next = *o.svc.cfg.Configs[i].LastHealth
			} else {
				next.ConfigID = configID
			}
			next.Reachable = false
			next.Error = reason
			next.TestedAt = time.Now().UTC()
			o.svc.cfg.Configs[i].LastHealth = &next
			break
		}
	}
	o.svc.mu.Unlock()
}

func (o *ConfigOrchestrator) recordFailover(scopeKey string, prev, next domain.ProxyConfig, reason string) {
	o.mu.Lock()
	o.coreStatus.FailoverCount++
	msg := fmt.Sprintf("[%s] %s -> %s (%s)", scopeKey, prev.Name, next.Name, reason)
	o.coreStatus.LastFailoverReason = msg
	o.appActiveIDs[scopeKey] = next.ID
	if next.LastHealth != nil && next.LastHealth.CountryCode != "" {
		o.appGeoLabels[scopeKey] = next.LastHealth.CountryCode
	}
	if scopeKey == "standalone" {
		o.coreStatus.ActiveConfigID = next.ID
		o.coreStatus.ActiveConfigName = next.Name
		if next.LastHealth != nil {
			o.coreStatus.ActiveCountry = next.LastHealth.CountryCode
			o.coreStatus.ActiveLatencyMs = next.LastHealth.LatencyMs
		}
	}
	o.mu.Unlock()

	if scopeKey == "standalone" && o.isStandaloneActive() {
		_ = o.applyStandaloneNodeSwitch(context.Background(), next, reason)
	}
}

func (o *ConfigOrchestrator) applyStandaloneNodeSwitch(ctx context.Context, next domain.ProxyConfig, reason string) error {
	directIface := o.directInterfaceName()
	o.mu.Lock()
	viaService := o.standaloneViaService
	ksActive := o.coreStatus.KillSwitchActive
	o.mu.Unlock()

	// Ensure Kill-Switch allow-list admits next.Server BEFORE switching outbound so failover/hot-swap never blackholes.
	if ksActive {
		_ = o.applyKillSwitch(ctx, true, next.Server)
	}

	var err error
	if viaService && o.svc.helperService != nil {
		err = o.svc.helperService.HotSwapStandaloneConfig(ctx, next, directIface)
	} else {
		err = o.engine.HotSwapStandaloneConfig(ctx, next, directIface)
	}
	if err != nil {
		o.setCoreError(err.Error())
		return err
	}
	o.setActiveForScope("standalone", next)
	o.setCoreError("")
	_ = reason
	return nil
}

func (o *ConfigOrchestrator) runScheduledSubscriptionUpdates(ctx context.Context) {
	o.svc.mu.RLock()
	enabled := o.svc.cfg.SubAutoUpdateEnabled
	intervalMins := o.svc.cfg.SubAutoUpdateMinutes
	subs := append([]domain.Subscription(nil), o.svc.cfg.Subscriptions...)
	o.svc.mu.RUnlock()

	if !enabled || intervalMins <= 0 || len(subs) == 0 {
		return
	}

	interval := time.Duration(intervalMins) * time.Minute
	for _, s := range subs {
		if !s.Enabled {
			continue
		}
		if s.LastUpdatedAt.IsZero() || time.Since(s.LastUpdatedAt) >= interval {
			_, _ = o.RefreshSubscription(ctx, s.ID)
		}
	}
}

func (o *ConfigOrchestrator) runFailoverWatchdog(ctx context.Context) {
	if o.engine == nil {
		return
	}

	o.svc.mu.RLock()
	cfg := o.svc.cfg
	o.svc.mu.RUnlock()

	directIface := o.directInterfaceName()
	blocked := cfg.BlockedCountries

	// 1. Check active Standalone node if running in Auto mode.
	o.mu.Lock()
	standaloneActive := o.coreStatus.Active
	standaloneID := o.coreStatus.ActiveConfigID
	o.mu.Unlock()

	if standaloneActive && cfg.CoreSelectionMode == domain.CoreSelectAuto && standaloneID != "" {
		if cur, ok := o.findConfigByID(standaloneID); ok {
			res := o.engine.ProbeConfig(ctx, cur, directIface, cfg.HealthCheckURL, blocked)
			o.storeHealthResults([]domain.ConfigHealthResult{res})
			if !res.Reachable || res.GeoBlocked {
				reason := res.Error
				if reason == "" && res.GeoBlocked {
					reason = res.GeoReason
				}
				if backup, err := o.SelectBestConfig(ctx, "standalone", cfg.HealthCheckURL, standaloneID, true); err == nil {
					o.recordFailover("standalone", cur, backup, reason)
				}
			}
		}
	}

	// 2. Check active Auto-Config AppRules.
	for _, app := range cfg.AppRules {
		mode := domain.NormalizeAppConfigMode(string(app.ConfigMode))
		if !app.Enabled || app.Action != domain.ActionConfig || mode == domain.AppConfigSpecific {
			continue
		}
		requireUnrestricted := mode == domain.AppConfigAuto
		o.mu.Lock()
		activeID := o.appActiveIDs[app.ID]
		o.mu.Unlock()
		if activeID == "" {
			continue
		}
		cur, ok := o.findConfigByID(activeID)
		if !ok || !cur.Enabled {
			if backup, err := o.SelectBestConfig(ctx, app.ID, app.ConfigTestURL, "", requireUnrestricted); err == nil {
				o.setActiveForScope(app.ID, backup)
			}
			continue
		}
		testURL := firstNonEmptyStr(app.ConfigTestURL, cfg.HealthCheckURL)
		res := o.engine.ProbeConfig(ctx, cur, directIface, testURL, blocked)
		o.storeHealthResults([]domain.ConfigHealthResult{res})
		if !res.Reachable || (requireUnrestricted && res.GeoBlocked) {
			reason := res.Error
			if requireUnrestricted && res.GeoBlocked {
				reason = res.GeoReason
			}
			if backup, err := o.SelectBestConfig(ctx, app.ID, testURL, activeID, requireUnrestricted); err == nil {
				o.recordFailover(app.ID, cur, backup, reason)
			}
		}
	}
}

func (o *ConfigOrchestrator) ensureActiveConfigsValid(ctx context.Context) {
	o.mu.Lock()
	standaloneActive := o.coreStatus.Active
	standaloneID := o.coreStatus.ActiveConfigID
	appMap := make(map[string]string, len(o.appActiveIDs))
	for k, v := range o.appActiveIDs {
		appMap[k] = v
	}
	o.mu.Unlock()

	if standaloneActive {
		if cfg, ok := o.findConfigByID(standaloneID); !ok || !cfg.Enabled {
			if best, err := o.SelectBestConfig(ctx, "standalone", o.svc.cfg.HealthCheckURL, "", true); err == nil {
				_ = o.applyStandaloneNodeSwitch(ctx, best, "جایگزینی خودکار نود غیرفعال")
			}
		}
	}
	for appID, cfgID := range appMap {
		if cfg, ok := o.findConfigByID(cfgID); !ok || !cfg.Enabled {
			if best, err := o.SelectBestConfig(ctx, appID, "", "", true); err == nil {
				o.setActiveForScope(appID, best)
			}
		}
	}
}

func (o *ConfigOrchestrator) handleConfigRemovedOrDisabled(ctx context.Context, id string) {
	o.ensureActiveConfigsValid(ctx)
}

func (o *ConfigOrchestrator) probeSliceConcurrently(
	ctx context.Context,
	configs []domain.ProxyConfig,
	directIface string,
	targetURL string,
	blockedCountries []string,
	onResult func(domain.ConfigHealthResult),
) []domain.ConfigHealthResult {
	const workers = 8
	n := len(configs)
	results := make([]domain.ConfigHealthResult, n)

	jobs := make(chan int, n)
	for i := range configs {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wCount := workers
	if n < wCount {
		wCount = n
	}
	for w := 0; w < wCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				func() {
					defer recoverPanic("probe-worker")
					res := o.engine.ProbeConfig(ctx, configs[idx], directIface, targetURL, blockedCountries)
					res.TestedAt = time.Now().UTC()
					results[idx] = res
					o.storeHealthResultsInMemory([]domain.ConfigHealthResult{res})
					if onResult != nil {
						onResult(res)
					}
				}()
			}
		}()
	}
	wg.Wait()
	return results
}

func (o *ConfigOrchestrator) storeHealthResultsInMemory(results []domain.ConfigHealthResult) {
	if len(results) == 0 {
		return
	}
	byID := make(map[string]domain.ConfigHealthResult, len(results))
	for _, r := range results {
		if r.ConfigID != "" {
			byID[r.ConfigID] = r
		}
	}
	if len(byID) == 0 {
		return
	}

	o.svc.mu.Lock()
	for i := range o.svc.cfg.Configs {
		if r, ok := byID[o.svc.cfg.Configs[i].ID]; ok {
			cp := r
			o.svc.cfg.Configs[i].LastHealth = &cp
		}
	}
	o.svc.mu.Unlock()
}

func (o *ConfigOrchestrator) storeHealthResults(results []domain.ConfigHealthResult) {
	if len(results) == 0 {
		return
	}
	byID := make(map[string]domain.ConfigHealthResult, len(results))
	for _, r := range results {
		if r.ConfigID != "" {
			byID[r.ConfigID] = r
		}
	}
	if len(byID) == 0 {
		return
	}

	o.svc.mu.Lock()
	for i := range o.svc.cfg.Configs {
		if r, ok := byID[o.svc.cfg.Configs[i].ID]; ok {
			cp := r
			o.svc.cfg.Configs[i].LastHealth = &cp
		}
	}
	_ = o.svc.repo.Save(o.svc.cfg)
	o.svc.mu.Unlock()
}

func (o *ConfigOrchestrator) findConfigByID(id string) (domain.ProxyConfig, bool) {
	o.svc.mu.RLock()
	defer o.svc.mu.RUnlock()
	for _, c := range o.svc.cfg.Configs {
		if c.ID == id {
			return c, true
		}
	}
	return domain.ProxyConfig{}, false
}

func (o *ConfigOrchestrator) directInterfaceName() string {
	adapters, err := o.svc.discoverAdapters(false)
	if err != nil {
		return ""
	}
	o.svc.mu.RLock()
	tName := o.svc.cfg.TunnelAdapterName
	dName := o.svc.cfg.DirectAdapterName
	o.svc.mu.RUnlock()

	t := pickTunnelAdapter(adapters, tName)
	d := pickDirectAdapter(adapters, dName, t)
	if d != nil {
		return d.Name
	}
	return ""
}

func (o *ConfigOrchestrator) setCoreError(msg string) {
	o.mu.Lock()
	o.coreStatus.LastError = msg
	o.mu.Unlock()
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// reconcileSubscriptionNodes matches refreshed subscription nodes against prior entries so
// existing IDs (preserving manual selections, per-app config pins, and favorites) survive
// remark/fragment or minor parameter changes from subscription providers.
func reconcileSubscriptionNodes(
	prevNodes []domain.ProxyConfig,
	newNodes []domain.ProxyConfig,
	subID string,
	now time.Time,
	applySubEnabled bool,
	subEnabled bool,
) {
	usedPrev := make([]bool, len(prevNodes))
	matchedNew := make([]bool, len(newNodes))

	assignMatch := func(newIdx, prevIdx int, keepHealth bool) {
		prev := prevNodes[prevIdx]
		usedPrev[prevIdx] = true
		matchedNew[newIdx] = true
		newNodes[newIdx].ID = prev.ID
		newNodes[newIdx].Favorite = prev.Favorite
		newNodes[newIdx].CreatedAt = prev.CreatedAt
		if applySubEnabled {
			newNodes[newIdx].Enabled = prev.Enabled && subEnabled
		} else {
			newNodes[newIdx].Enabled = prev.Enabled
		}
		if keepHealth {
			newNodes[newIdx].LastHealth = prev.LastHealth
		}
		newNodes[newIdx].SubscriptionID = subID
	}

	// O(N) hash-indexed reconciliation per pass (avoids O(N*M) nested scans under global mutex).
	matchPassByKey := func(keepHealth bool, keyFn func(c domain.ProxyConfig) string) {
		index := make(map[string][]int, len(prevNodes))
		for j := range prevNodes {
			if usedPrev[j] {
				continue
			}
			k := keyFn(prevNodes[j])
			if k == "" {
				continue
			}
			index[k] = append(index[k], j)
		}
		for i := range newNodes {
			if matchedNew[i] {
				continue
			}
			k := keyFn(newNodes[i])
			if k == "" {
				continue
			}
			bucket := index[k]
			for len(bucket) > 0 && usedPrev[bucket[0]] {
				bucket = bucket[1:]
			}
			if len(bucket) > 0 {
				assignMatch(i, bucket[0], keepHealth)
				index[k] = bucket[1:]
			}
		}
	}

	// Pass 1: exact RawURI
	matchPassByKey(true, func(c domain.ProxyConfig) string { return c.RawURI })
	// Pass 2: identical base URI ignoring #remark fragment changes
	matchPassByKey(true, func(c domain.ProxyConfig) string { return stripURIFragment(c.RawURI) })
	// Pass 3: identical endpoint + protocol + display name
	matchPassByKey(true, func(c domain.ProxyConfig) string {
		if c.Name == "" || c.Server == "" {
			return ""
		}
		return c.Name + "|" + c.Protocol + "|" + strings.ToLower(c.Server) + "|" + strconv.Itoa(c.Port)
	})
	// Pass 4: identical name + protocol (e.g. provider rotated server IP/host under same label)
	matchPassByKey(false, func(c domain.ProxyConfig) string {
		if c.Name == "" {
			return ""
		}
		return strings.ToLower(c.Name) + "|" + c.Protocol
	})
	// Pass 5: identical protocol + server + port (e.g. remark renamed)
	matchPassByKey(true, func(c domain.ProxyConfig) string {
		if c.Server == "" {
			return ""
		}
		return c.Protocol + "|" + strings.ToLower(c.Server) + "|" + strconv.Itoa(c.Port)
	})

	for i := range newNodes {
		if matchedNew[i] {
			continue
		}
		newNodes[i].ID = generateID()
		newNodes[i].CreatedAt = now
		if applySubEnabled {
			newNodes[i].Enabled = subEnabled
		}
		newNodes[i].SubscriptionID = subID
	}
}

// GetConfigByID returns a single ProxyConfig by ID without constructing a full gateway status snapshot.
func (o *ConfigOrchestrator) GetConfigByID(id string) (domain.ProxyConfig, bool) {
	o.svc.mu.RLock()
	defer o.svc.mu.RUnlock()
	for _, c := range o.svc.cfg.Configs {
		if c.ID == id {
			return c, true
		}
	}
	return domain.ProxyConfig{}, false
}

// GetSubscriptionByID returns a single Subscription by ID without constructing a full gateway status snapshot.
func (o *ConfigOrchestrator) GetSubscriptionByID(id string) (domain.Subscription, bool) {
	o.svc.mu.RLock()
	defer o.svc.mu.RUnlock()
	for _, s := range o.svc.cfg.Subscriptions {
		if s.ID == id {
			return s, true
		}
	}
	return domain.Subscription{}, false
}

func stripURIFragment(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "{") {
		return trimmed
	}
	if idx := strings.IndexByte(trimmed, '#'); idx >= 0 {
		return trimmed[:idx]
	}
	return trimmed
}

// resolveAppRulesForTUN produces a transient copy of appRules with each enabled ActionConfig
// rule's target ProxyConfig RawURI populated into ProxyURL so the Xray TUN builder can wire
// dedicated per-app outbounds without mutating persisted config state.
func resolveAppRulesForTUN(appRules []domain.AppRule, configs []domain.ProxyConfig, mainCfg domain.ProxyConfig) []domain.AppRule {
	if len(appRules) == 0 {
		return nil
	}
	byID := make(map[string]domain.ProxyConfig, len(configs))
	for _, c := range configs {
		if c.ID != "" {
			byID[c.ID] = c
		}
	}
	out := make([]domain.AppRule, len(appRules))
	copy(out, appRules)
	for i := range out {
		ar := &out[i]
		if !ar.Enabled || ar.Action != domain.ActionConfig {
			continue
		}
		if ar.ConfigID == "" || ar.ConfigID == mainCfg.ID {
			// Auto or same node as main TUN outbound: reuse the primary "proxy" outbound.
			ar.ProxyURL = ""
			continue
		}
		if target, ok := byID[ar.ConfigID]; ok && target.Enabled && strings.TrimSpace(target.RawURI) != "" {
			ar.ProxyURL = target.RawURI
		}
	}
	return out
}
