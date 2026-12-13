package api

import (
	"encoding/json"
	"net/http"
	"sync"

	"tunnelrouter/internal/domain"
	"tunnelrouter/internal/infra/qrcode"
	"tunnelrouter/internal/usecase"
)

func (h *Handler) handleAddConfigs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Raw string `json:"raw"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	added, err := h.service.Configs().AddConfigsRaw(r.Context(), req.Raw)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"addedCount": len(added),
		"configs":    added,
	})
}

func (h *Handler) handleSmartImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Raw     string `json:"raw"`
		SubName string `json:"subName"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := h.service.Configs().SmartImport(r.Context(), req.Raw, req.SubName)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

func (h *Handler) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Enabled  *bool   `json:"enabled"`
		Favorite *bool   `json:"favorite"`
		Name     *string `json:"name"`
		RawURI   *string `json:"rawUri"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Enabled == nil && req.Favorite == nil && req.Name == nil && req.RawURI == nil {
		writeError(w, http.StatusBadRequest, "enabled, favorite, name, or rawUri field is required")
		return
	}
	updated, err := h.service.Configs().UpdateConfig(r.Context(), id, req.Enabled, req.Favorite, req.Name, req.RawURI)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *Handler) handlePruneConfigs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode              string `json:"mode"` // "disable" or "delete"
		IncludeGeoBlocked bool   `json:"includeGeoBlocked"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &req)
	}
	if req.Mode == "" {
		req.Mode = "disable"
	}
	affected, err := h.service.Configs().PruneConfigs(r.Context(), req.Mode, req.IncludeGeoBlocked)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"affected": affected, "mode": req.Mode})
}

func (h *Handler) handleConfigQR(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	snap, err := h.service.Status()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, c := range snap.Configs {
		if c.ID == id {
			svg, qrErr := qrcode.RenderSVG(c.RawURI)
			if qrErr != nil {
				writeError(w, http.StatusBadRequest, qrErr.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{
				"id":     c.ID,
				"name":   c.Name,
				"rawUri": c.RawURI,
				"svg":    svg,
			})
			return
		}
	}
	writeError(w, http.StatusNotFound, "config not found")
}

func (h *Handler) handleDeleteConfig(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.service.Configs().DeleteConfig(r.Context(), id); err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (h *Handler) handleTestConfig(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		TargetURL string `json:"targetUrl"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &req)
	}
	res, err := h.service.Configs().TestConfig(r.Context(), id, req.TargetURL)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleTestAllConfigs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetURL string   `json:"targetUrl"`
		ConfigIDs []string `json:"configIds"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &req)
	}
	var (
		results []domain.ConfigHealthResult
		err     error
	)
	if len(req.ConfigIDs) > 0 {
		results, err = h.service.Configs().TestConfigsByIDs(r.Context(), req.ConfigIDs, req.TargetURL)
	} else {
		results, err = h.service.Configs().TestAllConfigs(r.Context(), req.TargetURL)
	}
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, results)
}

func (h *Handler) handleTestAllConfigsStream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetURL string   `json:"targetUrl"`
		ConfigIDs []string `json:"configIds"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &req)
	}

	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}

	var writeMu sync.Mutex
	_, err := h.service.Configs().TestConfigsStream(r.Context(), req.ConfigIDs, req.TargetURL, func(res domain.ConfigHealthResult) {
		line, mErr := json.Marshal(res)
		if mErr != nil {
			return
		}
		line = append(line, '\n')
		writeMu.Lock()
		_, _ = w.Write(line)
		if flusher != nil {
			flusher.Flush()
		}
		writeMu.Unlock()
	})
	if err != nil {
		line, _ := json.Marshal(map[string]string{"error": err.Error()})
		line = append(line, '\n')
		writeMu.Lock()
		_, _ = w.Write(line)
		if flusher != nil {
			flusher.Flush()
		}
		writeMu.Unlock()
	}
}

func (h *Handler) handleAddSubscription(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sub, nodes, err := h.service.Configs().AddSubscription(r.Context(), req.Name, req.URL)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	nodeIDs := make([]string, 0, len(nodes))
	for _, n := range nodes {
		nodeIDs = append(nodeIDs, n.ID)
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"subscription": sub,
		"nodeCount":    len(nodes),
		"configIds":    nodeIDs,
	})
}

func (h *Handler) handleRefreshSubscription(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sub, err := h.service.Configs().RefreshSubscription(r.Context(), id)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sub)
}

func (h *Handler) handleRefreshAllSubscriptions(w http.ResponseWriter, r *http.Request) {
	count, err := h.service.Configs().RefreshAllSubscriptions(r.Context())
	if err != nil && count == 0 {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": count})
}

func (h *Handler) handleUpdateSubscription(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Enabled *bool   `json:"enabled"`
		Name    *string `json:"name"`
		URL     *string `json:"url"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Enabled == nil && req.Name == nil && req.URL == nil {
		writeError(w, http.StatusBadRequest, "enabled, name, or url field is required")
		return
	}
	sub, err := h.service.Configs().UpdateSubscription(r.Context(), id, req.Enabled, req.Name, req.URL)
	if err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sub)
}

func (h *Handler) handleDeleteSubscription(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.service.Configs().DeleteSubscription(r.Context(), id); err != nil {
		h.writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (h *Handler) handleSubscriptionQR(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	snap, err := h.service.Status()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, s := range snap.Subscriptions {
		if s.ID == id {
			svg, qrErr := qrcode.RenderSVG(s.URL)
			if qrErr != nil {
				writeError(w, http.StatusBadRequest, qrErr.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{
				"id":   s.ID,
				"name": s.Name,
				"url":  s.URL,
				"svg":  svg,
			})
			return
		}
	}
	writeError(w, http.StatusNotFound, "subscription not found")
}

func (h *Handler) handleCoreStart(w http.ResponseWriter, r *http.Request) {
	if err := h.service.Configs().StartStandalone(r.Context()); err != nil {
		h.writeDomainError(w, err)
		return
	}
	h.handleStatus(w, nil)
}

func (h *Handler) handleCoreStop(w http.ResponseWriter, r *http.Request) {
	if err := h.service.Configs().StopStandalone(r.Context(), true); err != nil {
		h.writeDomainError(w, err)
		return
	}
	h.handleStatus(w, nil)
}

func (h *Handler) handleCoreSelect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode     domain.CoreSelectionMode `json:"mode"`
		ConfigID string                   `json:"configId"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.service.Configs().SelectStandaloneConfig(r.Context(), req.Mode, req.ConfigID); err != nil {
		h.writeDomainError(w, err)
		return
	}
	h.handleStatus(w, nil)
}

func (h *Handler) handleCoreUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req usecase.CoreSettingsUpdate
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.service.Configs().UpdateSettings(r.Context(), req); err != nil {
		h.writeDomainError(w, err)
		return
	}
	h.handleStatus(w, nil)
}
