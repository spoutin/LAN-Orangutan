package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/spoutin/LAN-Orangutan/internal/storage"
	"github.com/spoutin/LAN-Orangutan/internal/types"
)

// handleScanExclusions handles GET /api/scan/exclusions and POST /api/scan/exclusions
func (h *Handler) handleScanExclusions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		exclusions, err := h.store.GetScanExclusions()
		if err != nil {
			h.error(w, http.StatusInternalServerError, err.Error())
			return
		}
		if exclusions == nil {
			exclusions = []types.ScanExclusion{}
		}
		h.success(w, exclusions)

	case http.MethodPost:
		var req struct {
			Target   string `json:"target"`
			ScanMode string `json:"scan_mode"`
			Notes    string `json:"notes"`
		}
		if !h.decodeJSONBody(w, r, &req) {
			return
		}

		target := strings.TrimSpace(req.Target)
		if target == "" {
			h.error(w, http.StatusBadRequest, "target is required")
			return
		}

		if _, _, err := storage.ParseAndValidateTarget(target); err != nil {
			h.error(w, http.StatusBadRequest, err.Error())
			return
		}

		mode, err := storage.ValidateScanMode(req.ScanMode)
		if err != nil {
			h.error(w, http.StatusBadRequest, err.Error())
			return
		}

		ex, err := h.store.AddScanExclusion(target, mode, req.Notes)
		if err != nil {
			h.error(w, http.StatusInternalServerError, err.Error())
			return
		}
		h.success(w, ex)

	default:
		h.error(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// handleScanExclusionDelete handles DELETE /api/scan/exclusions/{id} and POST /api/scan/exclusions/{id}
func (h *Handler) handleScanExclusionDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete && r.Method != http.MethodPost {
		h.error(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	idStr := r.PathValue("id")
	id, err := strconv.Atoi(idStr)
	if err != nil || id <= 0 {
		h.error(w, http.StatusBadRequest, "invalid exclusion ID")
		return
	}

	if err := h.store.DeleteScanExclusion(id); err != nil {
		if strings.Contains(err.Error(), "not found") {
			h.error(w, http.StatusNotFound, err.Error())
			return
		}
		h.error(w, http.StatusInternalServerError, err.Error())
		return
	}

	h.success(w, map[string]string{"message": "scan exclusion deleted"})
}
