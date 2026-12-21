package api

import (
	"net/http"
	"strings"
)

func (h *Handler) handleDeviceAddIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.error(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	macOrIP := r.PathValue("ip")
	if strings.TrimSpace(macOrIP) == "" {
		h.error(w, http.StatusBadRequest, "device identifier required")
		return
	}

	var req struct {
		IP string `json:"ip"`
	}
	if !h.decodeJSONBody(w, r, &req) {
		return
	}

	cleanIP := strings.TrimSpace(req.IP)
	if cleanIP == "" {
		h.error(w, http.StatusBadRequest, "ip address required")
		return
	}

	dev, err := h.store.AddDeviceIPAttachment(macOrIP, cleanIP)
	if err != nil {
		h.error(w, http.StatusBadRequest, err.Error())
		return
	}

	h.success(w, dev)
}

func (h *Handler) handleDeviceDeleteIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete && r.Method != http.MethodPost {
		h.error(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	macOrIP := r.PathValue("ip")
	targetIP := r.PathValue("target_ip")
	if strings.TrimSpace(macOrIP) == "" || strings.TrimSpace(targetIP) == "" {
		h.error(w, http.StatusBadRequest, "device identifier and target IP required")
		return
	}

	purge := true
	if purgeParam := r.URL.Query().Get("purge"); purgeParam != "" {
		purge = (purgeParam == "true" || purgeParam == "1")
	}

	dev, err := h.store.RemoveDeviceIPAttachment(macOrIP, targetIP, purge)
	if err != nil {
		h.error(w, http.StatusBadRequest, err.Error())
		return
	}

	h.success(w, dev)
}

func (h *Handler) handleDeviceSetPrimaryIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		h.error(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	macOrIP := r.PathValue("ip")
	targetIP := r.PathValue("target_ip")
	if strings.TrimSpace(macOrIP) == "" || strings.TrimSpace(targetIP) == "" {
		h.error(w, http.StatusBadRequest, "device identifier and target IP required")
		return
	}

	dev, err := h.store.SetPrimaryDeviceIP(macOrIP, targetIP)
	if err != nil {
		h.error(w, http.StatusBadRequest, err.Error())
		return
	}

	h.success(w, dev)
}
