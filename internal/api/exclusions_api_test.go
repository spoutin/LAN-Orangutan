package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/spoutin/LAN-Orangutan/internal/config"
	"github.com/spoutin/LAN-Orangutan/internal/types"
)

func setupTestHandler(t *testing.T) (*Handler, func()) {
	t.Helper()
	store := newScanJobTestStore(t)
	cfg := config.Default()
	cfg.Scanning.Networks = []string{"192.168.1.0/24"}
	h := newTestHandler(t, store, cfg)
	return h, func() {
		_ = h.Close()
	}
}

func TestExclusionsAPI(t *testing.T) {
	h, cleanup := setupTestHandler(t)
	defer cleanup()

	// 1. POST /api/scan/exclusions (create IP rule)
	body := map[string]string{
		"target":    "192.168.1.99",
		"scan_mode": "skip_deep",
		"notes":     "Test printer",
	}
	bodyBytes, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/scan/exclusions", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/scan/exclusions returned %d: %s", rec.Code, rec.Body.String())
	}

	var postResp struct {
		Success bool                `json:"success"`
		Data    types.ScanExclusion `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &postResp); err != nil {
		t.Fatalf("failed to decode POST response: %v", err)
	}
	if !postResp.Success || postResp.Data.Target != "192.168.1.99" || postResp.Data.ScanMode != "skip_deep" || postResp.Data.ID == 0 {
		t.Fatalf("unexpected POST response: %+v", postResp)
	}
	exclusionID := postResp.Data.ID

	// 2. GET /api/scan/exclusions
	req = httptest.NewRequest(http.MethodGet, "/api/scan/exclusions", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/scan/exclusions returned %d", rec.Code)
	}

	var getResp struct {
		Success bool                  `json:"success"`
		Data    []types.ScanExclusion `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("failed to decode GET response: %v", err)
	}
	if len(getResp.Data) != 1 || getResp.Data[0].ID != exclusionID {
		t.Fatalf("unexpected GET exclusions response: %+v", getResp.Data)
	}

	// 3. POST /api/scan/exclusions with MAC target
	macBody := map[string]string{
		"target":    "aa:bb:cc:dd:ee:99",
		"scan_mode": "skip_all",
		"notes":     "PLC exclusion",
	}
	macBytes, _ := json.Marshal(macBody)
	req = httptest.NewRequest(http.MethodPost, "/api/scan/exclusions", bytes.NewReader(macBytes))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST MAC exclusion returned %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Verify 2 exclusions exist
	req = httptest.NewRequest(http.MethodGet, "/api/scan/exclusions", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if err := json.Unmarshal(rec.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("failed to decode GET response: %v", err)
	}
	if len(getResp.Data) != 2 {
		t.Fatalf("expected 2 exclusions, got %d", len(getResp.Data))
	}

	// 5. DELETE /api/scan/exclusions/{id}
	req = httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/scan/exclusions/%d", exclusionID), nil)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/scan/exclusions/%d returned %d: %s", exclusionID, rec.Code, rec.Body.String())
	}

	// 6. Verify 1 exclusion remains
	req = httptest.NewRequest(http.MethodGet, "/api/scan/exclusions", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if err := json.Unmarshal(rec.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("failed to decode GET response: %v", err)
	}
	if len(getResp.Data) != 1 || getResp.Data[0].Target != "aa:bb:cc:dd:ee:99" {
		t.Fatalf("expected remaining exclusion aa:bb:cc:dd:ee:99, got: %+v", getResp.Data)
	}

	// 7. DELETE non-existent ID -> 404
	req = httptest.NewRequest(http.MethodDelete, "/api/scan/exclusions/99999", nil)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE non-existent returned %d, want 404", rec.Code)
	}

	// 8. DELETE invalid ID format -> 400
	req = httptest.NewRequest(http.MethodDelete, "/api/scan/exclusions/notanid", nil)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("DELETE invalid ID format returned %d, want 400", rec.Code)
	}

	// 9. POST tunneling DELETE /api/scan/exclusions/{id}
	// Add another exclusion
	b, _ := json.Marshal(map[string]string{
		"target":    "192.168.1.88",
		"scan_mode": "skip_quick",
	})
	req = httptest.NewRequest(http.MethodPost, "/api/scan/exclusions", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST exclusion failed: %s", rec.Body.String())
	}
	var tunnelResp struct {
		Success bool                `json:"success"`
		Data    types.ScanExclusion `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tunnelResp)
	tunnelID := tunnelResp.Data.ID

	// Use POST on /api/scan/exclusions/{id} to delete
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/scan/exclusions/%d", tunnelID), nil)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST tunneling DELETE returned %d: %s", rec.Code, rec.Body.String())
	}
}

func TestExclusionsAPI_Validation(t *testing.T) {
	h, cleanup := setupTestHandler(t)
	defer cleanup()

	tests := []struct {
		name       string
		body       map[string]string
		wantStatus int
	}{
		{
			name: "invalid IP or MAC target",
			body: map[string]string{
				"target":    "invalid-host-string",
				"scan_mode": "skip_deep",
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "invalid IP format (out of range)",
			body: map[string]string{
				"target":    "999.999.999.999",
				"scan_mode": "skip_deep",
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "IPv6 target not supported",
			body: map[string]string{
				"target":    "2001:db8::1",
				"scan_mode": "skip_deep",
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "malformed MAC",
			body: map[string]string{
				"target":    "aa:bb:cc:dd",
				"scan_mode": "skip_deep",
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "empty target",
			body: map[string]string{
				"target":    "",
				"scan_mode": "skip_deep",
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "invalid scan mode",
			body: map[string]string{
				"target":    "192.168.1.10",
				"scan_mode": "super_scan",
			},
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := json.Marshal(tc.body)
			req := httptest.NewRequest(http.MethodPost, "/api/scan/exclusions", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}

	// CSRF check: POST without Content-Type or X-Requested-With should fail
	b, _ := json.Marshal(map[string]string{"target": "192.168.1.10", "scan_mode": "skip_deep"})
	req := httptest.NewRequest(http.MethodPost, "/api/scan/exclusions", bytes.NewReader(b))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden without CSRF headers, got %d", rec.Code)
	}
}

func TestDeviceAPI_ScanMode(t *testing.T) {
	h, cleanup := setupTestHandler(t)
	defer cleanup()

	// Seed device in store
	dev := types.Device{
		IP:        "192.168.1.50",
		MAC:       "aa:bb:cc:dd:ee:50",
		Hostname:  "workstation-50",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	if err := h.store.UpdateDevice(&dev); err != nil {
		t.Fatalf("UpdateDevice failed: %v", err)
	}

	// 1. PUT /api/devices/192.168.1.50 setting scan_mode = "skip_deep"
	updateBody := map[string]interface{}{
		"scan_mode": "skip_deep",
	}
	b, _ := json.Marshal(updateBody)
	req := httptest.NewRequest(http.MethodPut, "/api/devices/192.168.1.50", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/devices/192.168.1.50 returned %d: %s", rec.Code, rec.Body.String())
	}

	// Verify device in store has ScanMode updated
	storedDev := h.store.GetDevice("192.168.1.50")
	if storedDev == nil || storedDev.ScanMode != "skip_deep" {
		t.Fatalf("expected device ScanMode to be 'skip_deep', got %+v", storedDev)
	}

	// Verify scan_exclusions has record
	exclusions, err := h.store.GetScanExclusions()
	if err != nil {
		t.Fatalf("GetScanExclusions: %v", err)
	}
	if len(exclusions) != 1 || exclusions[0].ScanMode != "skip_deep" {
		t.Fatalf("expected 1 exclusion with skip_deep, got: %+v", exclusions)
	}

	// 2. POST /api/devices/192.168.1.50 resetting scan_mode to "normal"
	resetBody := map[string]interface{}{
		"scan_mode": "normal",
	}
	b, _ = json.Marshal(resetBody)
	req = httptest.NewRequest(http.MethodPost, "/api/devices/192.168.1.50", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/devices/192.168.1.50 returned %d: %s", rec.Code, rec.Body.String())
	}

	storedDev = h.store.GetDevice("192.168.1.50")
	if storedDev == nil || storedDev.ScanMode != "" {
		t.Fatalf("expected device ScanMode to be empty, got %+v", storedDev)
	}

	exclusions, err = h.store.GetScanExclusions()
	if err != nil {
		t.Fatalf("GetScanExclusions: %v", err)
	}
	if len(exclusions) != 0 {
		t.Fatalf("expected 0 exclusions after reset to normal, got: %+v", exclusions)
	}

	// 3. IP-only device without MAC
	ipOnlyDev := types.Device{
		IP:        "192.168.1.75",
		Hostname:  "ip-only-printer",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	if err := h.store.UpdateDevice(&ipOnlyDev); err != nil {
		t.Fatalf("UpdateDevice ip-only: %v", err)
	}

	b, _ = json.Marshal(map[string]interface{}{
		"scan_mode": "skip_all",
		"label":     "Isolated Printer",
	})
	req = httptest.NewRequest(http.MethodPut, "/api/devices/192.168.1.75", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT ip-only device failed: %s", rec.Body.String())
	}

	storedDev = h.store.GetDevice("192.168.1.75")
	if storedDev == nil || storedDev.ScanMode != "skip_all" || storedDev.Label != "Isolated Printer" {
		t.Fatalf("expected updated ip-only device, got: %+v", storedDev)
	}

	// Reset via empty string scan_mode: ""
	b, _ = json.Marshal(map[string]interface{}{
		"scan_mode": "",
	})
	req = httptest.NewRequest(http.MethodPut, "/api/devices/192.168.1.75", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT empty scan_mode failed: %s", rec.Body.String())
	}

	storedDev = h.store.GetDevice("192.168.1.75")
	if storedDev == nil || storedDev.ScanMode != "" {
		t.Fatalf("expected ScanMode to be cleared for ip-only device, got: %+v", storedDev)
	}

	// 4. PUT with invalid scan mode -> 400 Bad Request
	badBody := map[string]interface{}{
		"scan_mode": "invalid_mode_name",
	}
	b, _ = json.Marshal(badBody)
	req = httptest.NewRequest(http.MethodPut, "/api/devices/192.168.1.50", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid scan_mode returned %d, want 400", rec.Code)
	}
}

func TestDeviceScanModeResetToNormalClearsBothIPAndMACRules(t *testing.T) {
	h, cleanup := setupTestHandler(t)
	defer cleanup()

	dev := types.Device{
		IP:        "192.168.1.60",
		MAC:       "aa:bb:cc:60:60:60",
		Hostname:  "dual-rule-host",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	if err := h.store.UpdateDevice(&dev); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}

	// 1. Create explicit MAC rule
	if _, err := h.store.AddScanExclusion("aa:bb:cc:60:60:60", "skip_all", "MAC exclusion"); err != nil {
		t.Fatalf("AddScanExclusion MAC: %v", err)
	}

	// 2. Create IP rule
	if _, err := h.store.AddScanExclusion("192.168.1.60", "skip_deep", "IP exclusion"); err != nil {
		t.Fatalf("AddScanExclusion IP: %v", err)
	}

	// Verify both rules exist
	exclusions, err := h.store.GetScanExclusions()
	if err != nil {
		t.Fatalf("GetScanExclusions: %v", err)
	}
	if len(exclusions) != 2 {
		t.Fatalf("expected 2 exclusions, got %d", len(exclusions))
	}

	// 3. Reset device scan policy to normal via PUT /api/devices/192.168.1.60
	resetBody, _ := json.Marshal(map[string]interface{}{
		"scan_mode": "normal",
	})
	req := httptest.NewRequest(http.MethodPut, "/api/devices/192.168.1.60", bytes.NewReader(resetBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/devices/192.168.1.60 returned %d: %s", rec.Code, rec.Body.String())
	}

	// Both IP and MAC exclusions should be deleted
	exclusions, err = h.store.GetScanExclusions()
	if err != nil {
		t.Fatalf("GetScanExclusions: %v", err)
	}
	if len(exclusions) != 0 {
		t.Fatalf("expected 0 exclusions after reset to normal, got %d (%+v)", len(exclusions), exclusions)
	}

	// Device scan_mode in inventory should be cleared
	storedDev := h.store.GetDevice("192.168.1.60")
	if storedDev == nil {
		t.Fatalf("device not found in store")
	}
	if storedDev.ScanMode != "" {
		t.Fatalf("expected device ScanMode '', got %q", storedDev.ScanMode)
	}
}

func TestDeviceDeepScan_ManualOverride(t *testing.T) {
	h, cleanup := setupTestHandler(t)
	defer cleanup()

	dev := types.Device{
		IP:        "192.168.1.25",
		MAC:       "aa:bb:cc:dd:ee:25",
		Hostname:  "excluded-nas",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	if err := h.store.UpdateDevice(&dev); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}

	// Set exclusion to skip_deep
	if _, err := h.store.AddScanExclusion("192.168.1.25", "skip_deep", "Sensitive NAS"); err != nil {
		t.Fatalf("AddScanExclusion: %v", err)
	}

	// Request deep scan for the device
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/devices/192.168.1.25/deep-scan", nil)
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("deep scan status = %d: %s", rec.Code, rec.Body.String())
	}

	h.jobMu.Lock()
	job := h.job
	h.jobMu.Unlock()

	if job == nil {
		t.Fatal("expected scan job to be created")
	}
	if !job.overrideExclusion {
		t.Fatalf("expected job.overrideExclusion to be true for manual device deep scan")
	}
	if len(job.deepDevices) != 1 || job.deepDevices[0].IP != "192.168.1.25" {
		t.Fatalf("expected deepDevices to contain 192.168.1.25, got %+v", job.deepDevices)
	}

	job.cancel()
	<-job.done
}
