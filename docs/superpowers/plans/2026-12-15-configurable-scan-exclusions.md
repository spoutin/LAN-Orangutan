# Configurable Scan Exclusions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Allow operators to configure scan exclusions (Skip Deep Scan, Skip Quick Scan, Skip Both) by IPv4 or MAC address via the web UI (in Settings and per-device), tracking physical devices across DHCP changes and supporting an explicit on-demand deep scan override.

**Architecture:** A new SQLite table `scan_exclusions` and `devices.scan_mode` column store active exclusions. The scan engine filters excluded hosts from Nmap/ARP sweeps and Stage 1/2 service probes. The REST API exposes exclusion management endpoints, and the web UI surfaces controls in the Settings view and device sidebar/modal.

**Tech Stack:** Go (1.23+), SQLite / Goose migrations, HTML5/CSS/Vanilla JS (ES6).

**Spec:** `docs/superpowers/specs/2026-12-15-configurable-scan-exclusions-design.md`

## Global Constraints

- Storage migrations must follow sequential numbering (`internal/storage/migrations/00023_add_scan_exclusions.sql`).
- All code must adhere to existing project standards and pass `go test ./...`.
- Exclusion modes are strictly: `""` (normal), `"skip_deep"`, `"skip_quick"`, `"skip_all"`.
- No third-party frontend dependencies or build steps; vanilla JavaScript in `internal/web/static/app.js`.

## Review Focus

1. **MAC address case and format inconsistency:** User inputs uppercase or hyphenated MAC (e.g. `AA-BB-CC-DD-EE-FF`) vs lowercase colon (`aa:bb:cc:dd:ee:ff`); normalizer must canonicalize to lowercase colon-separated format.
2. **Invalid IP or CIDR entry:** Operator enters malformed IP or broadcast/subnet addresses; validator must reject invalid inputs with a clear error without crashing.
3. **Pending IP exclusion upgrades to MAC on discovery:** An IP entered before discovery must automatically link to the device's MAC upon first appearance without creating duplicate entries.
4. **Quick-scan excluded devices marked offline:** Discovery sweep must not increment missed sweep count for devices with `skip_quick` or `skip_all`, preventing false "device left" alerts.
5. **On-demand deep scan override for `skip_all` host:** Triggering single-device deep scan on a `skip_all` device must successfully execute port scanning while keeping routine discovery sweeps skipped.

---

### Task 1: Storage Model, Migration, and Exclusion Repository

**Files:**
- Create: `internal/storage/migrations/00023_add_scan_exclusions.sql`
- Create: `internal/storage/exclusions_repo.go`
- Create: `internal/storage/exclusions_repo_test.go`
- Modify: `internal/types/types.go:120-135`
- Modify: `internal/storage/device_repo.go`

**Interfaces:**
- Produces:
  - `types.ScanExclusion`: `{ ID int, Target string, TargetType string, MAC string, ScanMode string, Notes string, CreatedAt time.Time, UpdatedAt time.Time }`
  - `Storage.GetScanExclusions() ([]types.ScanExclusion, error)`
  - `Storage.AddScanExclusion(target, scanMode, notes string) (*types.ScanExclusion, error)`
  - `Storage.DeleteScanExclusion(id int) error`
  - `Storage.GetScanExclusionByTarget(target string) (*types.ScanExclusion, error)`
  - `Storage.LinkPendingExclusionsOnDeviceDiscovery(device types.Device) error`

- [ ] **Step 1: Write the failing test for migrations and exclusions repository**

```go
// internal/storage/exclusions_repo_test.go
package storage

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/spoutin/LAN-Orangutan/internal/types"
)

func TestScanExclusionsRepo(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := New(dbPath)
	if err != nil {
		t.Fatalf("failed to create store: %v", err)
	}
	defer store.Close()

	// Test adding MAC exclusion
	ex, err := store.AddScanExclusion("AA:BB:CC:DD:EE:01", "skip_deep", "Fragile PLC")
	if err != nil {
		t.Fatalf("AddScanExclusion failed: %v", err)
	}
	if ex.Target != "aa:bb:cc:dd:ee:01" || ex.TargetType != "mac" || ex.ScanMode != "skip_deep" {
		t.Fatalf("unexpected exclusion: %+v", ex)
	}

	// Test adding pending IP exclusion
	exIP, err := store.AddScanExclusion("192.168.1.50", "skip_all", "Pending host")
	if err != nil {
		t.Fatalf("AddScanExclusion IP failed: %v", err)
	}
	if exIP.Target != "192.168.1.50" || exIP.TargetType != "ip" || exIP.MAC != "" {
		t.Fatalf("unexpected IP exclusion: %+v", exIP)
	}

	// Test linking on discovery
	dev := types.Device{
		IP:        "192.168.1.50",
		MAC:       "aa:bb:cc:dd:ee:50",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	if err := store.LinkPendingExclusionsOnDeviceDiscovery(dev); err != nil {
		t.Fatalf("LinkPendingExclusionsOnDeviceDiscovery failed: %v", err)
	}

	updated, err := store.GetScanExclusionByTarget("192.168.1.50")
	if err != nil || updated == nil {
		t.Fatalf("GetScanExclusionByTarget failed: %v", err)
	}
	if updated.MAC != "aa:bb:cc:dd:ee:50" {
		t.Fatalf("expected linked MAC aa:bb:cc:dd:ee:50, got %s", updated.MAC)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test -v ./internal/storage -run TestScanExclusionsRepo`
Expected: FAIL (unrecognized table or undefined methods)

- [ ] **Step 3: Create migration `00023_add_scan_exclusions.sql`**

Write migration with Up and Down SQL adding `scan_mode` to `devices` and creating `scan_exclusions` table with indices.

- [ ] **Step 4: Update `types.Device` and implement `exclusions_repo.go`**

Add `ScanMode string` to `types.Device` and define `types.ScanExclusion`. Implement repository methods in `internal/storage/exclusions_repo.go` and hook into `device_repo.go` save/merge operations.

- [ ] **Step 5: Run tests to verify they pass**

Run: `go test -v ./internal/storage -run TestScanExclusionsRepo`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add internal/storage internal/types
git commit -m "feat(storage): add scan exclusions schema and repository methods"
```

---

### Task 2: Scanner & Sweep Engine Integration

**Files:**
- Modify: `internal/scanner/scanner.go:100-220,295-340`
- Modify: `internal/api/api.go:980-1040`
- Modify: `internal/api/scanjob.go:1420-1490`
- Test: `internal/scanner/scanner_test.go`
- Test: `internal/api/api_test.go`

**Interfaces:**
- Consumes:
  - `Storage.GetScanExclusions() ([]types.ScanExclusion, error)`
- Modifies:
  - `Scanner.ScanWithExclusions(ctx context.Context, cidr string, excludeIPs []string) (*types.ScanResult, error)` (or pass exclusions into `Scan`)
  - `enrichWithServices`: skips IPs in active deep-exclusion list.
  - `scanjob.go`: Stage 2 queue filters out devices with `ScanMode == "skip_deep" || ScanMode == "skip_all"` unless `overrideExclusion` is true.

- [ ] **Step 1: Write failing tests for scanner and engine exclusions**

```go
// Add to internal/scanner/scanner_test.go
func TestScannerExclusionArguments(t *testing.T) {
	// Verify Nmap args include --exclude when excludeIPs is provided
	args := buildNmapSweepArgs("192.168.1.0/24", []string{"192.168.1.10", "192.168.1.20"})
	expectedExclude := "--exclude 192.168.1.10,192.168.1.20"
	found := false
	for i, arg := range args {
		if arg == "--exclude" && i+1 < len(args) && args[i+1] == "192.168.1.10,192.168.1.20" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected --exclude argument in %v", args)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test -v ./internal/scanner -run TestScannerExclusionArguments`
Expected: FAIL

- [ ] **Step 3: Implement scanner exclusion arguments and Stage 1/2 filtering**

1. In `internal/scanner/scanner.go`: Update Nmap sweep invocation to pass `--exclude` when excluded IPs are provided.
2. In `enrichWithServices`: Exclude devices marked with `skip_deep` or `skip_all` from active TCP socket probing.
3. In `internal/api/api.go` (`executeNetworkSweep`): Query active quick exclusions and pass to `scanner.Scan`. In `ProcessMissingDevices`, skip missed-sweep counter increments for excluded hosts.
4. In `internal/api/scanjob.go`: Skip Stage 2 port scans for excluded devices unless on-demand override is active.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test -v ./internal/scanner ./internal/api`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/scanner internal/api
git commit -m "feat(scanner): enforce scan exclusions during sweeps and deep probes"
```

---

### Task 3: REST API Endpoints for Exclusion Management & Device Override

**Files:**
- Modify: `internal/api/api.go:210-240,315-345`
- Create: `internal/api/exclusions_api.go`
- Create: `internal/api/exclusions_api_test.go`

**Interfaces:**
- Produces:
  - `GET /api/scan/exclusions` -> `200 OK []types.ScanExclusion`
  - `POST /api/scan/exclusions` -> `200/201 OK types.ScanExclusion` (Body: `{ "target": "...", "scan_mode": "...", "notes": "..." }`)
  - `DELETE /api/scan/exclusions/{id}` -> `200 OK`
  - `POST /api/devices/{ip}/deep-scan` -> executes single-device deep scan with `overrideExclusion = true`

- [ ] **Step 1: Write failing tests for exclusion REST API endpoints**

```go
// internal/api/exclusions_api_test.go
package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExclusionsAPI(t *testing.T) {
	h, cleanup := setupTestHandler(t)
	defer cleanup()

	// 1. POST /api/scan/exclusions
	body := map[string]string{
		"target":    "192.168.1.99",
		"scan_mode": "skip_deep",
		"notes":     "Test printer",
	}
	bodyBytes, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/scan/exclusions", bytes.NewReader(bodyBytes))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/scan/exclusions returned %d: %s", rec.Code, rec.Body.String())
	}

	// 2. GET /api/scan/exclusions
	req = httptest.NewRequest(http.MethodGet, "/api/scan/exclusions", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/scan/exclusions returned %d", rec.Code)
	}

	// 3. DELETE /api/scan/exclusions/{id}
	// ... test delete endpoint ...
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test -v ./internal/api -run TestExclusionsAPI`
Expected: FAIL (404 Not Found)

- [ ] **Step 3: Implement `handleScanExclusions` and device override logic**

Register endpoints in `internal/api/api.go` and implement handler in `internal/api/exclusions_api.go`. Ensure `handleDeviceDeepScan` sets `overrideExclusion = true` when calling `startScanJobWithDeadline`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test -v ./internal/api -run TestExclusionsAPI`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/api
git commit -m "feat(api): add scan exclusions REST API and deep scan override"
```

---

### Task 4: Web UI: Device Modal & Sidebar Controls

**Files:**
- Modify: `internal/web/templates/index.html`
- Modify: `internal/web/static/app.js`
- Modify: `internal/web/static/style.css`
- Test: `internal/web/handler_test.go`

**Interfaces:**
- Consumes:
  - `POST /api/devices/{ip}` (persists `scan_mode`)
  - `POST /api/devices/{ip}/deep-scan` (on-demand override)
- Produces:
  - UI dropdown for Scan Policy in Device Customizations and Sidebar.
  - Device list badges: `No Deep Scan` (amber) and `Excluded` (gray).
  - Explicit tooltip on `#sb-deep-rescan-btn` indicating override capability.

- [ ] **Step 1: Write template test checking Scan Policy select and badges**

Verify that `index.html` renders the scan mode select field and device rows format scan exclusion badges.

- [ ] **Step 2: Run test to verify it fails**

Run: `go test -v ./internal/web -run TestIndexTemplate`
Expected: FAIL

- [ ] **Step 3: Add Scan Policy dropdown and badges in HTML/JS/CSS**

1. In `internal/web/templates/index.html`:
   - Add `<select id="edit-scan-mode" name="scan_mode">` in `edit-modal` and sidebar.
2. In `internal/web/static/app.js`:
   - Bind `device.scan_mode` to select fields in `populateSidebar` and `openEditModal`.
   - Update `renderDeviceRow` to display badges for `skip_deep` and `skip_all`.
3. In `internal/web/static/style.css`:
   - Add styling for `.badge-scan-skip-deep` and `.badge-scan-excluded`.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -v ./internal/web`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/web
git commit -m "feat(ui): add scan policy dropdown and badges to device modal and sidebar"
```

---

### Task 5: Web UI: Settings Page "Scan Exclusions" Section

**Files:**
- Modify: `internal/web/templates/settings.html`
- Modify: `internal/web/static/app.js`
- Test: `internal/web/handler_test.go`

**Interfaces:**
- Consumes:
  - `GET /api/scan/exclusions`
  - `POST /api/scan/exclusions`
  - `DELETE /api/scan/exclusions/{id}`
- Produces:
  - Card in `settings.html`: "Scan Exclusions" with add form (Target IP/MAC, Mode, Notes) and table of active exclusions.

- [ ] **Step 1: Write test verifying Settings template contains Scan Exclusions card**

Check that `settings.html` includes `#scan-exclusions-table` and add form.

- [ ] **Step 2: Run test to verify it fails**

Run: `go test -v ./internal/web -run TestSettingsTemplate`
Expected: FAIL

- [ ] **Step 3: Implement Scan Exclusions card and JS table management**

1. In `internal/web/templates/settings.html`: Add "Scan Exclusions" section with add form and table.
2. In `internal/web/static/app.js`: Add `loadScanExclusions()`, `addScanExclusion()`, and `deleteScanExclusion(id)` functions communicating with `/api/scan/exclusions`.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -v ./internal/web`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/web
git commit -m "feat(ui): add scan exclusions management section in settings"
```

---

### Task 6: End-to-End Verification and Regression Suite

**Files:**
- Create: `internal/api/exclusions_e2e_test.go`

**Interfaces:**
- Verifies complete workflow:
  1. Add IP exclusion with `skip_all`.
  2. Verify subnet quick sweep omits IP from Nmap arguments and does not mark missing devices offline.
  3. Discover device passively; verify MAC is linked to exclusion.
  4. Trigger on-demand deep scan; verify override succeeds.
  5. Delete exclusion; verify device returns to normal scan policy.

- [ ] **Step 1: Write E2E test covering full exclusion lifecycle**

Implement `TestScanExclusionsLifecycle` in `internal/api/exclusions_e2e_test.go`.

- [ ] **Step 2: Run all tests across repository**

Run: `go test -v ./...`
Expected: PASS

- [ ] **Step 3: Commit**

```bash
git add internal/api
git commit -m "test(e2e): add end-to-end exclusion lifecycle test suite"
```
