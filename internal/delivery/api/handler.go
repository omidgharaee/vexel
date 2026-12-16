package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/usecase"
)

const (
	sessionTokenHeader = "X-Session-Token"
	sessionCookieName  = "vexel_session"
)

// Handler exposes GatewayService over a local loopback JSON HTTP API and serves embedded UI assets.
type Handler struct {
	service      *usecase.GatewayService
	webFS        fs.FS
	token        string
	expectedHost string
	onElevate    func()
	onUIReady    func()
	onExit       func()
}

// NewHandler creates an http.Handler with API routes protected by a per-session token and loopback Host/Origin checks.
func NewHandler(service *usecase.GatewayService, webFS fs.FS, sessionToken string, onElevate func(), onUIReady func(), onExit func()) http.Handler {
	return NewHandlerWithHost(service, webFS, sessionToken, "", onElevate, onUIReady, onExit)
}

// NewHandlerWithHost creates an http.Handler strictly locked to expectedHost (e.g. "127.0.0.1:54321")
// to prevent DNS Rebinding attacks from browser tabs on the machine.
func NewHandlerWithHost(service *usecase.GatewayService, webFS fs.FS, sessionToken, expectedHost string, onElevate func(), onUIReady func(), onExit func()) http.Handler {
	h := &Handler{
		service:      service,
		webFS:        webFS,
		token:        sessionToken,
		expectedHost: strings.TrimSpace(expectedHost),
		onElevate:    onElevate,
		onUIReady:    onUIReady,
		onExit:       onExit,
	}

	mux := http.NewServeMux()
	fileSrv := http.FileServer(http.FS(webFS))
	mux.HandleFunc("GET /", h.handleIndex)
	mux.Handle("GET /styles.css", fileSrv)
	mux.Handle("GET /theme-init.js", fileSrv)
	mux.Handle("GET /i18n.js", fileSrv)
	mux.Handle("GET /app.js", fileSrv)
	mux.Handle("GET /configs.js", fileSrv)
	mux.Handle("GET /fonts/", fileSrv)

	mux.HandleFunc("POST /api/ui/ready", h.auth(h.handleUIReady))
	mux.HandleFunc("POST /api/app/exit", h.auth(h.handleAppExit))
	mux.HandleFunc("GET /api/status", h.auth(h.handleStatus))
	mux.HandleFunc("GET /api/events", h.authCookieAllowed(h.handleEvents))
	mux.HandleFunc("POST /api/gateway/start", h.auth(h.handleStart))
	mux.HandleFunc("POST /api/gateway/stop", h.auth(h.handleStop))
	mux.HandleFunc("PUT /api/settings", h.auth(h.handleUpdateSettings))
	mux.HandleFunc("PATCH /api/settings", h.auth(h.handlePatchSettings))
	mux.HandleFunc("POST /api/transparent", h.auth(h.handleTransparentMode))
	mux.HandleFunc("POST /api/bypass-local", h.auth(h.handleBypassLocal))
	mux.HandleFunc("POST /api/elevate", h.auth(h.handleElevate))

	mux.HandleFunc("POST /api/rules", h.auth(h.handleAddRule))
	mux.HandleFunc("POST /api/rules/bulk", h.auth(h.handleAddRulesBulk))
	mux.HandleFunc("POST /api/rules/preset", h.auth(h.handleApplyRulePreset))
	mux.HandleFunc("POST /api/rules/country", h.auth(h.handleCountryRule))
	mux.HandleFunc("PATCH /api/rules/{id}", h.auth(h.handleUpdateRule))
	mux.HandleFunc("DELETE /api/rules/{id}", h.auth(h.handleDeleteRule))

	mux.HandleFunc("POST /api/bridges", h.auth(h.handleAddBridge))
	mux.HandleFunc("PATCH /api/bridges/{id}", h.auth(h.handleUpdateBridge))
	mux.HandleFunc("DELETE /api/bridges/{id}", h.auth(h.handleDeleteBridge))
	mux.HandleFunc("POST /api/bridges/{id}/test", h.auth(h.handleTestBridge))

	mux.HandleFunc("GET /api/apps/running", h.auth(h.handleListRunningApps))
	mux.HandleFunc("POST /api/apps/browse", h.auth(h.handleBrowseExe))
	mux.HandleFunc("GET /api/apps/icon", h.authCookieAllowed(h.handleAppIcon))
	mux.HandleFunc("GET /api/proxies/active", h.auth(h.handleListActiveProxies))
	mux.HandleFunc("GET /api/system/connections", h.auth(h.handleListSystemConnections))
	mux.HandleFunc("POST /api/apps", h.auth(h.handleAddAppRule))
	mux.HandleFunc("PATCH /api/apps/{id}", h.auth(h.handleUpdateAppRule))
	mux.HandleFunc("DELETE /api/apps/{id}", h.auth(h.handleDeleteAppRule))
	mux.HandleFunc("POST /api/apps/{id}/launch", h.auth(h.handleLaunchAppWithProxy))
	mux.HandleFunc("POST /api/apps/{id}/test", h.auth(h.handleTestAppRule))

	mux.HandleFunc("POST /api/probe", h.auth(h.handleProbe))
	mux.HandleFunc("POST /api/logs/clear", h.auth(h.handleClearLogs))
	mux.HandleFunc("GET /api/diagnostics/logs", h.auth(h.handleDiagnosticLogs))
	mux.HandleFunc("GET /api/diagnostics/download", h.auth(h.handleDiagnosticDownload))
	mux.HandleFunc("POST /api/diagnostics/clear", h.auth(h.handleDiagnosticClear))
	mux.HandleFunc("GET /api/config/export", h.auth(h.handleExportConfig))
	mux.HandleFunc("POST /api/config/import", h.auth(h.handleImportConfig))
	mux.HandleFunc("POST /api/config/reset", h.auth(h.handleResetConfig))

	mux.HandleFunc("POST /api/configs", h.auth(h.handleAddConfigs))
	mux.HandleFunc("POST /api/import/smart", h.auth(h.handleSmartImport))
	mux.HandleFunc("PATCH /api/configs/{id}", h.auth(h.handleUpdateConfig))
	mux.HandleFunc("DELETE /api/configs/{id}", h.auth(h.handleDeleteConfig))
	mux.HandleFunc("GET /api/configs/{id}/qr", h.auth(h.handleConfigQR))
	mux.HandleFunc("POST /api/configs/prune", h.auth(h.handlePruneConfigs))
	mux.HandleFunc("POST /api/configs/{id}/test", h.auth(h.handleTestConfig))
	mux.HandleFunc("POST /api/configs/test-all", h.auth(h.handleTestAllConfigs))
	mux.HandleFunc("POST /api/configs/test-all/stream", h.auth(h.handleTestAllConfigsStream))

	mux.HandleFunc("POST /api/subscriptions", h.auth(h.handleAddSubscription))
	mux.HandleFunc("POST /api/subscriptions/{id}/refresh", h.auth(h.handleRefreshSubscription))
	mux.HandleFunc("POST /api/subscriptions/refresh-all", h.auth(h.handleRefreshAllSubscriptions))
	mux.HandleFunc("PATCH /api/subscriptions/{id}", h.auth(h.handleUpdateSubscription))
	mux.HandleFunc("DELETE /api/subscriptions/{id}", h.auth(h.handleDeleteSubscription))
	mux.HandleFunc("GET /api/subscriptions/{id}/qr", h.auth(h.handleSubscriptionQR))

	mux.HandleFunc("POST /api/core/start", h.auth(h.handleCoreStart))
	mux.HandleFunc("POST /api/core/stop", h.auth(h.handleCoreStop))
	mux.HandleFunc("POST /api/core/select", h.auth(h.handleCoreSelect))
	mux.HandleFunc("PUT /api/core/settings", h.auth(h.handleCoreUpdateSettings))

	mux.HandleFunc("POST /api/service/install", h.auth(h.handleServiceInstall))
	mux.HandleFunc("POST /api/service/uninstall", h.auth(h.handleServiceUninstall))
	mux.HandleFunc("POST /api/service/start", h.auth(h.handleServiceStart))
	mux.HandleFunc("POST /api/service/stop", h.auth(h.handleServiceStop))
	mux.HandleFunc("POST /api/service/restart", h.auth(h.handleServiceRestart))
	mux.HandleFunc("POST /api/external/disconnect", h.auth(h.handleDisconnectExternal))

	mux.HandleFunc("GET /api/update/check", h.auth(h.handleUpdateCheck))
	mux.HandleFunc("GET /api/update/status", h.auth(h.handleUpdateStatus))
	mux.HandleFunc("POST /api/update/snooze", h.auth(h.handleUpdateSnooze))
	mux.HandleFunc("POST /api/update/apply", h.auth(h.handleUpdateApply))

	return h.securityMiddleware(mux)
}

func (h *Handler) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.isAllowedHost(r.Host) {
			writeError(w, http.StatusForbidden, "forbidden host")
			return
		}
		if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs == "cross-site" {
			writeError(w, http.StatusForbidden, "cross-site request rejected")
			return
		}
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			wantOrigin := "http://" + r.Host
			if !strings.EqualFold(origin, wantOrigin) {
				writeError(w, http.StatusForbidden, "forbidden origin")
				return
			}
		}

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) isAllowedHost(reqHost string) bool {
	reqHost = strings.TrimSpace(reqHost)
	if reqHost == "" {
		return false
	}
	if h.expectedHost != "" {
		return strings.EqualFold(reqHost, h.expectedHost)
	}
	host := reqHost
	if hPart, _, err := net.SplitHostPort(reqHost); err == nil {
		host = hPart
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

func (h *Handler) handleServiceInstall(w http.ResponseWriter, r *http.Request) {
	if err := h.service.InstallHelperService(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.handleStatus(w, r)
}

func (h *Handler) handleServiceUninstall(w http.ResponseWriter, r *http.Request) {
	if err := h.service.UninstallHelperService(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.handleStatus(w, r)
}

func (h *Handler) handleServiceStart(w http.ResponseWriter, r *http.Request) {
	if err := h.service.StartHelperService(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.handleStatus(w, r)
}

func (h *Handler) handleServiceStop(w http.ResponseWriter, r *http.Request) {
	if err := h.service.StopHelperService(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.handleStatus(w, r)
}

func (h *Handler) handleServiceRestart(w http.ResponseWriter, r *http.Request) {
	if err := h.service.RestartHelperService(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.handleStatus(w, r)
}

func (h *Handler) handleDisconnectExternal(w http.ResponseWriter, r *http.Request) {
	if err := h.service.DisconnectExternalTunnel(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.handleStatus(w, nil)
}

func (h *Handler) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get(sessionTokenHeader)
		if subtle.ConstantTimeCompare([]byte(got), []byte(h.token)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized session")
			return
		}
		next(w, r)
	}
}

// authCookieAllowed accepts X-Session-Token header OR the HttpOnly SameSite=Strict session cookie
// for safe read-only GET endpoints (e.g. <img> app icons, EventSource SSE) so tokens never appear in URLs.
func (h *Handler) authCookieAllowed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get(sessionTokenHeader)
		if got == "" {
			if ck, err := r.Cookie(sessionCookieName); err == nil {
				got = ck.Value
			}
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(h.token)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized session")
			return
		}
		next(w, r)
	}
}

func (h *Handler) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	raw, err := fs.ReadFile(h.webFS, "index.html")
	if err != nil {
		http.Error(w, "UI assets unavailable", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    h.token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	html := strings.Replace(string(raw), "__SESSION_TOKEN__", h.token, 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(html))
}

func (h *Handler) handleUIReady(w http.ResponseWriter, _ *http.Request) {
	if h.onUIReady != nil {
		go h.onUIReady()
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handler) handleAppExit(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"exiting": true})
	if h.onExit != nil {
		go h.onExit()
	}
}

func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request) {
	snap, err := h.service.StatusWithRoutes(r == nil || r.URL.Query().Get("routes") != "0")
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

// handleEvents streams lightweight live gateway status snapshots via Server-Sent Events (SSE)
// so the desktop UI stays in sync without redundant timer polling.
func (h *Handler) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	sendSnapshot := func() bool {
		snap, err := h.service.StatusWithRoutes(false)
		if err != nil {
			return false
		}
		payload, err := json.Marshal(snap)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "event: status\ndata: %s\n\n", payload); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	if !sendSnapshot() {
		return
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if !sendSnapshot() {
				return
			}
		}
	}
}

func (h *Handler) handleStart(w http.ResponseWriter, _ *http.Request) {
	if err := h.service.StartGateway(); err != nil {
		h.writeDomainError(w, err)
		return
	}
	h.handleStatus(w, nil)
}

func (h *Handler) handleStop(w http.ResponseWriter, r *http.Request) {
	if err := h.service.StopGateway(r.Context()); err != nil {
		h.writeDomainError(w, err)
		return
	}
	h.handleStatus(w, nil)
}

func (h *Handler) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req usecase.SettingsUpdate
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.service.UpdateSettings(r.Context(), req); err != nil {
		h.writeDomainError(w, err)
		return
	}
	h.handleStatus(w, nil)
}

func (h *Handler) handlePatchSettings(w http.ResponseWriter, r *http.Request) {
	var req usecase.PreferencesPatch
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.service.PatchPreferences(r.Context(), req); err != nil {
		h.writeDomainError(w, err)
		return
	}
	h.handleStatus(w, nil)
}

func (h *Handler) handleTransparentMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.service.SetTransparentMode(r.Context(), req.Enabled); err != nil {
		h.writeDomainError(w, err)
		return
	}
	h.handleStatus(w, nil)
}

func (h *Handler) handleBypassLocal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.service.SetBypassLocal(r.Context(), req.Enabled); err != nil {
		h.writeDomainError(w, err)
		return
	}
	h.handleStatus(w, nil)
}

func (h *Handler) handleElevate(w http.ResponseWriter, _ *http.Request) {
	if err := h.service.RequestElevation(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"elevating": true})
	if h.onElevate != nil {
		go h.onElevate()
	}
}

func (h *Handler) handleAddRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target   string            `json:"target"`
		Action   domain.RuleAction `json:"action"`
		Note     string            `json:"note"`
		CustomIP string            `json:"customIp"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rule, err := h.service.AddRule(r.Context(), req.Target, req.Action, req.Note, req.CustomIP)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

func (h *Handler) handleCountryRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code   string            `json:"code"`
		Action domain.RuleAction `json:"action"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rule, err := h.service.ApplyCountryRule(r.Context(), req.Code, req.Action)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

func (h *Handler) handleAddRulesBulk(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Targets []string          `json:"targets"`
		Action  domain.RuleAction `json:"action"`
		Note    string            `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := h.service.AddRulesBulk(r.Context(), req.Targets, req.Action, req.Note)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleUpdateRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Enabled  *bool              `json:"enabled"`
		Action   *domain.RuleAction `json:"action"`
		Note     *string            `json:"note"`
		CustomIP *string            `json:"customIp"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rule, err := h.service.UpdateRule(r.Context(), id, req.Enabled, req.Action, req.Note, req.CustomIP)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

func (h *Handler) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.service.DeleteRule(r.Context(), id); err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (h *Handler) handleAddBridge(w http.ResponseWriter, r *http.Request) {
	var req domain.TCPBridge
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := h.service.AddBridge(req)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (h *Handler) handleUpdateBridge(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Enabled     *bool              `json:"enabled"`
		Action      *domain.RuleAction `json:"action"`
		ServiceType *string            `json:"serviceType"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := h.service.UpdateBridge(id, req.Enabled, req.Action, req.ServiceType)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *Handler) handleDeleteBridge(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.service.DeleteBridge(id); err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (h *Handler) handleTestBridge(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, err := h.service.TestBridge(r.Context(), id)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleListRunningApps(w http.ResponseWriter, _ *http.Request) {
	apps, err := h.service.ListRunningApps()
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, apps)
}

func (h *Handler) handleBrowseExe(w http.ResponseWriter, _ *http.Request) {
	exePath, err := h.service.PickExecutable()
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	exeName := ""
	if exePath != "" {
		exeName = filepath.Base(exePath)
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"exePath": exePath,
		"exeName": exeName,
	})
}

func (h *Handler) handleListActiveProxies(w http.ResponseWriter, _ *http.Request) {
	list, err := h.service.ListActiveProxies()
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (h *Handler) handleAppIcon(w http.ResponseWriter, r *http.Request) {
	exePath := r.URL.Query().Get("path")
	exeName := r.URL.Query().Get("name")
	pngData, err := h.service.GetAppIconPNG(exePath, exeName)
	if err != nil || len(pngData) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(pngData)
}

func (h *Handler) handleListSystemConnections(w http.ResponseWriter, r *http.Request) {
	conns, err := h.service.ListSystemConnections(r.Context())
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, conns)
}

func (h *Handler) handleAddAppRule(w http.ResponseWriter, r *http.Request) {
	var req domain.AppRule
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	created, err := h.service.AddAppRule(r.Context(), req)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (h *Handler) handleUpdateAppRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Enabled         *bool                 `json:"enabled"`
		Action          *domain.RuleAction    `json:"action"`
		IncludeChildren *bool                 `json:"includeChildren"`
		ProxyURL        *string               `json:"proxyUrl"`
		Name            *string               `json:"name"`
		Note            *string               `json:"note"`
		ConfigMode      *domain.AppConfigMode `json:"configMode"`
		ConfigID        *string               `json:"configId"`
		ConfigTestURL   *string               `json:"configTestUrl"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := h.service.UpdateAppRule(r.Context(), id, req.Enabled, req.Action, req.IncludeChildren, req.ProxyURL, req.Name, req.Note, req.ConfigMode, req.ConfigID, req.ConfigTestURL)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *Handler) handleDeleteAppRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.service.DeleteAppRule(r.Context(), id); err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (h *Handler) handleLaunchAppWithProxy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	proxyAddr, restarted, err := h.service.LaunchAppWithProxy(id)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"proxyAddr": proxyAddr,
		"restarted": restarted,
	})
}

func (h *Handler) handleTestAppRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		TargetURL string `json:"targetUrl"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &req)
	}
	res, err := h.service.TestAppRule(r.Context(), id, req.TargetURL)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleProbe(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Query string `json:"query"`
		Port  string `json:"port"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := h.service.ProbeTarget(r.Context(), req.Query, req.Port)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleClearLogs(w http.ResponseWriter, _ *http.Request) {
	h.service.ClearLogs()
	writeJSON(w, http.StatusOK, map[string]bool{"cleared": true})
}

func (h *Handler) handleExportConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, h.service.ExportConfig())
}

func (h *Handler) handleImportConfig(w http.ResponseWriter, r *http.Request) {
	var cfg domain.AppConfig
	if err := decodeJSON(r, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.service.ImportConfig(r.Context(), cfg); err != nil {
		h.writeDomainError(w, err)
		return
	}
	h.handleStatus(w, nil)
}

func (h *Handler) handleResetConfig(w http.ResponseWriter, r *http.Request) {
	if err := h.service.ResetConfig(r.Context()); err != nil {
		h.writeDomainError(w, err)
		return
	}
	h.handleStatus(w, nil)
}

func (h *Handler) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("force") == "1" || r.URL.Query().Get("force") == "true"
	info, err := h.service.CheckForUpdates(r.Context(), force)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (h *Handler) handleUpdateStatus(w http.ResponseWriter, _ *http.Request) {
	info, apply := h.service.GetUpdateState()
	writeJSON(w, http.StatusOK, map[string]any{
		"info":  info,
		"apply": apply,
	})
}

func (h *Handler) handleUpdateSnooze(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Days int `json:"days"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &req)
	}
	if req.Days <= 0 {
		req.Days = 3
	}
	until, err := h.service.SnoozeUpdateReminder(req.Days)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"snoozedUntil": until,
		"days":         req.Days,
	})
}

func (h *Handler) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	err := h.service.StartAppUpdate(r.Context(), h.onExit)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, apply := h.service.GetUpdateState()
	writeJSON(w, http.StatusAccepted, apply)
}

func (h *Handler) handleApplyRulePreset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Preset string `json:"preset"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	added, err := h.service.ApplyRulePreset(r.Context(), req.Preset)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"added": added, "preset": req.Preset})
}

func (h *Handler) handleDiagnosticLogs(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, h.service.ReadDiagnosticLogs())
}

func (h *Handler) handleDiagnosticDownload(w http.ResponseWriter, _ *http.Request) {
	report := h.service.BuildDiagnosticsBundle()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="vexel-diagnostics.txt"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(report))
}

func (h *Handler) handleDiagnosticClear(w http.ResponseWriter, _ *http.Request) {
	if err := h.service.ClearAppLog(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"cleared": true})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2<<20))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

type domainErrSpec struct {
	target error
	status int
	en     string
	fa     string
}

var domainErrSpecs = []domainErrSpec{
	{domain.ErrNotAdmin, http.StatusForbidden, "Administrator privileges are required for Windows-level routing (without proxy).", "برای فعال‌سازی مسیریابی سراسری ویندوز (بدون پروکسی)، دسترسی Administrator لازم است"},
	{domain.ErrInvalidTarget, http.StatusBadRequest, "Invalid target; enter a valid IPv4, CIDR subnet, or domain name.", "مقدار وارد شده معتبر نیست؛ IPv4، رنج CIDR یا دامنه وارد کنید"},
	{domain.ErrInvalidAction, http.StatusBadRequest, "Invalid route action.", "نوع مسیر نامعتبر است"},
	{domain.ErrInvalidListenAddr, http.StatusBadRequest, "Invalid listen address (example: 127.0.0.1:10908 or 50701).", "آدرس شنود نامعتبر است (مثال صحیح: 127.0.0.1:10908 یا 50701)"},
	{domain.ErrDuplicateRule, http.StatusConflict, "A rule for this target already exists.", "قانونی برای این آدرس از قبل وجود دارد"},
	{domain.ErrRuleNotFound, http.StatusNotFound, "Rule not found.", "قانون مورد نظر پیدا نشد"},
	{domain.ErrDuplicateBridge, http.StatusConflict, "Another TCP bridge is already using this local port.", "پل TCP دیگری روی این پورت محلی ثبت شده است"},
	{domain.ErrBridgeNotFound, http.StatusNotFound, "TCP bridge not found.", "پل TCP مورد نظر پیدا نشد"},
	{domain.ErrDuplicateAppRule, http.StatusConflict, "An app rule for this executable already exists.", "قانونی برای این برنامه از قبل ثبت شده است"},
	{domain.ErrAppRuleNotFound, http.StatusNotFound, "App rule not found.", "قانون برنامه مورد نظر پیدا نشد"},
	{domain.ErrAdapterUnavailable, http.StatusServiceUnavailable, "Selected network adapter is disconnected or has no IPv4 address.", "کارت شبکه انتخاب‌شده متصل نیست یا IPv4 ندارد"},
	{domain.ErrConfigNotFound, http.StatusNotFound, "Config not found.", "کانفیگ مورد نظر پیدا نشد"},
	{domain.ErrSubscriptionNotFound, http.StatusNotFound, "Subscription not found.", "لینک اشتراک مورد نظر پیدا نشد"},
	{domain.ErrInvalidConfigURI, http.StatusBadRequest, "Invalid config link or JSON format.", "فرمت کانفیگ یا لینک اشتراک نامعتبر است"},
	{domain.ErrInvalidSubscriptionURL, http.StatusBadRequest, "Subscription URL must start with http:// or https://.", "آدرس سابسکرایب باید با http:// یا https:// شروع شود"},
	{domain.ErrNoHealthyConfig, http.StatusServiceUnavailable, "No healthy non-geoblocked config found; please test or enable configs.", "هیچ کانفیگ سالمی بدون محدودیت لوکیشن یافت نشد؛ لطفاً کانفیگ‌ها را بررسی یا تست کنید"},
}

func (h *Handler) writeDomainError(w http.ResponseWriter, err error) {
	isFA := h != nil && h.service != nil && h.service.Language() == "fa"
	var syncErr *usecase.RuleSyncError
	saved := errors.As(err, &syncErr)
	if saved {
		err = syncErr.Cause
	}
	status, msg := http.StatusInternalServerError, err.Error()
	for _, spec := range domainErrSpecs {
		if errors.Is(err, spec.target) {
			status, msg = spec.status, spec.en
			if isFA {
				msg = spec.fa
			}
			break
		}
	}
	if saved {
		prefix := "Changes saved, but routing was not fully updated. "
		if isFA {
			prefix = "تغییرات ذخیره شد، اما مسیریابی به‌طور کامل به‌روز نشد. "
		}
		writeJSON(w, status, map[string]any{"error": prefix + msg, "rulesSaved": true})
		return
	}
	writeError(w, status, msg)
}
