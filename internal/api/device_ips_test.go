package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/spoutin/LAN-Orangutan/internal/config"
	"github.com/spoutin/LAN-Orangutan/internal/types"
)

func TestDeviceIPManagementEndpoints(t *testing.T) {
	store := newScanJobTestStore(t)
	dev := &types.Device{
		IP:       "192.168.1.50",
		MAC:      "aa:bb:cc:dd:ee:99",
		Hostname: "nas-storage",
		Label:    "Storage Server",
	}
	if err := store.UpdateDevice(dev); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}

	cfg := config.Default()
	cfg.Scanning.Networks = []string{"192.168.1.0/24", "10.0.0.0/24"}
	h := newTestHandler(t, store, cfg)

	// 1. POST /api/devices/192.168.1.50/ips -> add 10.0.0.50
	addBody, _ := json.Marshal(map[string]string{"ip": "10.0.0.50"})
	req := httptest.NewRequest(http.MethodPost, "/api/devices/192.168.1.50/ips", bytes.NewReader(addBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/devices/192.168.1.50/ips failed (%d): %s", rec.Code, rec.Body.String())
	}

	// 2. PUT /api/devices/192.168.1.50/ips/10.0.0.50/primary -> set 10.0.0.50 as primary
	req = httptest.NewRequest(http.MethodPut, "/api/devices/192.168.1.50/ips/10.0.0.50/primary", nil)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT primary failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Verify primary changed
	updated := store.GetDevice("10.0.0.50")
	if updated == nil || updated.IP != "10.0.0.50" {
		t.Fatalf("expected device primary IP to be 10.0.0.50, got %+v", updated)
	}

	// 3. DELETE /api/devices/10.0.0.50/ips/192.168.1.50 -> remove old IP and purge history
	req = httptest.NewRequest(http.MethodDelete, "/api/devices/10.0.0.50/ips/192.168.1.50?purge=true", nil)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE ip failed (%d): %s", rec.Code, rec.Body.String())
	}

	afterDelete := store.GetDevice("10.0.0.50")
	for _, att := range afterDelete.IPs {
		if att.IP == "192.168.1.50" {
			t.Fatalf("expected 192.168.1.50 to be deleted, but still in IPs: %+v", afterDelete.IPs)
		}
	}
}
