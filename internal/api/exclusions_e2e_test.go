package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spoutin/LAN-Orangutan/internal/config"
	"github.com/spoutin/LAN-Orangutan/internal/types"
)

// TestScanExclusionsLifecycle performs an end-to-end integration test verifying:
// 1. Creating an exclusion for an IPv4 address (skip_all).
// 2. Subnet discovery sweep excludes that IP and exempts it from offline turnover in ProcessMissingDevices.
// 3. Passive device discovery links its MAC address automatically to the exclusion rule.
// 4. Triggering on-demand deep scan executes with overrideExclusion = true.
// 5. Modifying and deleting the exclusion rule returns the device to normal scan policy.
func TestScanExclusionsLifecycle(t *testing.T) {
	store := newScanJobTestStore(t)
	cfg := config.Default()
	cfg.Scanning.Networks = []string{"192.168.1.0/24"}
	cfg.Scanning.OnlyConfiguredNetworks = true
	cfg.Scanning.MinScanInterval = 0

	h := newTestHandler(t, store, cfg)
	defer h.Close()

	var runnerMu sync.Mutex
	var recordedSweepArgs []string
	var deepScannedTargets []string

	runner := &testControlledRemoteRunner{
		fn: func(ctx context.Context, target string, args []string) ([]byte, error) {
			runnerMu.Lock()
			defer runnerMu.Unlock()
			if strings.Contains(target, "/") {
				recordedSweepArgs = append([]string(nil), args...)
			} else {
				deepScannedTargets = append(deepScannedTargets, target)
			}
			return []byte(`<nmaprun></nmaprun>`), nil
		},
	}
	h.scanner.SetRemoteRunner(runner)

	targetIP := "192.168.1.50"
	targetMAC := "00:11:22:33:44:55"

	// Seed two online devices:
	// devExcluded initially has no MAC address.
	devExcluded := types.Device{
		IP:        targetIP,
		Hostname:  "critical-plc",
		FirstSeen: time.Now().Add(-10 * time.Minute),
		LastSeen:  time.Now().Add(-5 * time.Minute),
	}
	devNormal := types.Device{
		IP:        "192.168.1.20",
		MAC:       "aa:bb:cc:dd:ee:20",
		Hostname:  "office-printer",
		FirstSeen: time.Now().Add(-10 * time.Minute),
		LastSeen:  time.Now().Add(-5 * time.Minute),
	}
	if _, _, err := store.MergeDevices([]types.Device{devExcluded, devNormal}); err != nil {
		t.Fatalf("initial MergeDevices failed: %v", err)
	}

	// -------------------------------------------------------------------------
	// Step 1: Create an exclusion for an IPv4 address (skip_all)
	// -------------------------------------------------------------------------
	t.Log("Step 1: Creating IPv4 exclusion with skip_all via POST /api/scan/exclusions")
	createBody, _ := json.Marshal(map[string]string{
		"target":    targetIP,
		"scan_mode": types.ScanModeSkipAll,
		"notes":     "Sensitive PLC - skip all scans",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/scan/exclusions", bytes.NewReader(createBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/scan/exclusions failed with status %d: %s", rec.Code, rec.Body.String())
	}

	var postResp struct {
		Success bool                `json:"success"`
		Data    types.ScanExclusion `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &postResp); err != nil {
		t.Fatalf("failed to decode POST response: %v", err)
	}
	if !postResp.Success || postResp.Data.Target != targetIP || postResp.Data.ScanMode != types.ScanModeSkipAll || postResp.Data.ID == 0 {
		t.Fatalf("unexpected POST response: %+v", postResp)
	}
	exclusionID := postResp.Data.ID

	// Verify rule in storage is unlinked initially
	storedEx, err := store.GetScanExclusionByTarget(targetIP)
	if err != nil || storedEx == nil {
		t.Fatalf("GetScanExclusionByTarget(%s) failed: %v", targetIP, err)
	}
	if storedEx.ScanMode != types.ScanModeSkipAll || storedEx.TargetType != "ip" || storedEx.MAC != "" {
		t.Fatalf("expected unlinked IP exclusion with skip_all, got: %+v", storedEx)
	}

	// Verify device scan_mode was updated in devices table
	storedDev := store.GetDevice(targetIP)
	if storedDev == nil || storedDev.ScanMode != types.ScanModeSkipAll {
		t.Fatalf("expected device %s to have scan_mode skip_all, got: %+v", targetIP, storedDev)
	}

	// -------------------------------------------------------------------------
	// Step 2: Verification of subnet quick sweep exclusion & offline turnover exemption
	// -------------------------------------------------------------------------
	t.Log("Step 2: Verifying subnet quick sweep excludes IP and exempts device from turnover")
	quickExcludedIPs, err := store.GetQuickScanExcludedIPs("192.168.1.0/24")
	if err != nil {
		t.Fatalf("GetQuickScanExcludedIPs failed: %v", err)
	}
	if len(quickExcludedIPs) != 1 || quickExcludedIPs[0] != targetIP {
		t.Fatalf("expected quick scan excluded IPs to contain [%s], got: %v", targetIP, quickExcludedIPs)
	}

	// Trigger discovery sweep via POST /api/scan?network=192.168.1.0/24
	runnerMu.Lock()
	recordedSweepArgs = nil
	runnerMu.Unlock()

	req = httptest.NewRequest(http.MethodPost, "/api/scan?network=192.168.1.0/24", nil)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/scan returned status %d: %s", rec.Code, rec.Body.String())
	}

	runnerMu.Lock()
	sweepArgs := append([]string(nil), recordedSweepArgs...)
	runnerMu.Unlock()

	excludeIndex := -1
	for i, arg := range sweepArgs {
		if arg == "--exclude" {
			excludeIndex = i
			break
		}
	}
	if excludeIndex == -1 || excludeIndex+1 >= len(sweepArgs) {
		t.Fatalf("expected --exclude in sweep args, got: %v", sweepArgs)
	}
	if !strings.Contains(sweepArgs[excludeIndex+1], targetIP) {
		t.Fatalf("expected --exclude arg to contain %s, got: %s (args: %v)", targetIP, sweepArgs[excludeIndex+1], sweepArgs)
	}

	// Simulate 3 sweeps where neither device responded
	for sweep := 1; sweep <= 3; sweep++ {
		if _, err := store.ProcessMissingDevices([]string{"192.168.1.0/24"}, nil); err != nil {
			t.Fatalf("ProcessMissingDevices sweep %d failed: %v", sweep, err)
		}
	}

	// Normal device must be marked offline in DB (is_online = 0, missed_sweeps = 0 after turnover, and leave event recorded)
	var normOnline, normMissed int
	if err := store.GetDB().QueryRow("SELECT is_online, missed_sweeps FROM devices WHERE ip = '192.168.1.20'").Scan(&normOnline, &normMissed); err != nil {
		t.Fatalf("query normal device failed: %v", err)
	}
	if normOnline != 0 {
		t.Fatalf("expected normal device 192.168.1.20 to have is_online = 0, got: %d", normOnline)
	}
	leaveEvents, err := store.GetPresenceEventsFiltered("", "192.168.1.20", "")
	if err != nil {
		t.Fatalf("GetPresenceEventsFiltered failed: %v", err)
	}
	foundLeave := false
	for _, ev := range leaveEvents {
		if ev.Event == "leave" {
			foundLeave = true
			break
		}
	}
	if !foundLeave {
		t.Fatalf("expected leave presence event for normal device 192.168.1.20, got: %+v", leaveEvents)
	}

	// Excluded device must remain online and exempt from turnover (is_online = 1, missed_sweeps = 0, no leave events)
	var exOnline, exMissed int
	if err := store.GetDB().QueryRow("SELECT is_online, missed_sweeps FROM devices WHERE ip = ?", targetIP).Scan(&exOnline, &exMissed); err != nil {
		t.Fatalf("query excluded device failed: %v", err)
	}
	if exOnline != 1 || exMissed != 0 {
		t.Fatalf("expected excluded device %s to have is_online = 1 and missed_sweeps = 0, got is_online=%d, missed_sweeps=%d", targetIP, exOnline, exMissed)
	}
	exEvents, err := store.GetPresenceEventsFiltered("", targetIP, "")
	if err != nil {
		t.Fatalf("GetPresenceEventsFiltered for excluded device failed: %v", err)
	}
	for _, ev := range exEvents {
		if ev.Event == "leave" {
			t.Fatalf("expected no leave presence event for excluded device %s, got: %+v", targetIP, exEvents)
		}
	}

	// -------------------------------------------------------------------------
	// Step 3: Discovery of device linking its MAC address automatically
	// -------------------------------------------------------------------------
	t.Log("Step 3: Discovering device with MAC and verifying automatic linking to exclusion")
	discoveredDev := types.Device{
		IP:        targetIP,
		MAC:       targetMAC,
		Hostname:  "critical-plc-v2",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	if _, _, err := store.MergeDevices([]types.Device{discoveredDev}); err != nil {
		t.Fatalf("MergeDevices on discovery failed: %v", err)
	}

	// Verify the existing IP exclusion rule has its MAC column updated
	linkedEx, err := store.GetScanExclusionByTarget(targetIP)
	if err != nil || linkedEx == nil {
		t.Fatalf("GetScanExclusionByTarget(%s) failed: %v", targetIP, err)
	}
	if linkedEx.MAC != targetMAC {
		t.Fatalf("expected exclusion MAC to be automatically linked to %s, got: %q", targetMAC, linkedEx.MAC)
	}

	// Verify GET /api/scan/exclusions returns the updated record with linked MAC
	req = httptest.NewRequest(http.MethodGet, "/api/scan/exclusions", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/scan/exclusions status = %d: %s", rec.Code, rec.Body.String())
	}
	var getResp struct {
		Success bool                  `json:"success"`
		Data    []types.ScanExclusion `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("failed to decode GET /api/scan/exclusions response: %v", err)
	}
	foundLinked := false
	for _, rule := range getResp.Data {
		if rule.Target == targetIP && rule.MAC == targetMAC {
			foundLinked = true
			break
		}
	}
	if !foundLinked {
		t.Fatalf("expected GET exclusions to include target %s with linked MAC %s, got: %+v", targetIP, targetMAC, getResp.Data)
	}

	// -------------------------------------------------------------------------
	// Step 4: Calling POST /api/devices/{ip}/deep-scan manual override
	// -------------------------------------------------------------------------
	t.Log("Step 4: Requesting on-demand deep scan and verifying overrideExclusion = true")
	runnerMu.Lock()
	deepScannedTargets = nil
	runnerMu.Unlock()

	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/devices/%s/deep-scan", targetIP), nil)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/devices/%s/deep-scan status = %d: %s", targetIP, rec.Code, rec.Body.String())
	}

	h.jobMu.Lock()
	job := h.job
	h.jobMu.Unlock()

	if job == nil {
		t.Fatal("expected scan job to be created")
	}
	if !job.overrideExclusion {
		t.Fatal("expected job.overrideExclusion to be true for manual device deep scan")
	}
	if len(job.deepDevices) != 1 || job.deepDevices[0].IP != targetIP {
		t.Fatalf("expected deepDevices to contain %s, got: %+v", targetIP, job.deepDevices)
	}

	select {
	case <-job.done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for on-demand deep scan to complete")
	}

	runnerMu.Lock()
	scannedTargets := append([]string(nil), deepScannedTargets...)
	runnerMu.Unlock()

	foundScanned := false
	for _, target := range scannedTargets {
		if target == targetIP {
			foundScanned = true
			break
		}
	}
	if !foundScanned {
		t.Fatalf("expected target %s to be deep scanned with exclusion override, got scanned targets: %v", targetIP, scannedTargets)
	}

	// -------------------------------------------------------------------------
	// Step 5: Modifying and deleting exclusion rule and confirming return to normal
	// -------------------------------------------------------------------------
	t.Log("Step 5: Modifying and deleting exclusion rule and verifying device returns to normal")
	// 5a. Modify scan_mode to skip_deep via PUT /api/devices/{ip}
	modBody, _ := json.Marshal(map[string]interface{}{
		"scan_mode": types.ScanModeSkipDeep,
	})
	req = httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/devices/%s", targetIP), bytes.NewReader(modBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/devices/%s status = %d: %s", targetIP, rec.Code, rec.Body.String())
	}

	modDev := store.GetDevice(targetIP)
	if modDev == nil || modDev.ScanMode != types.ScanModeSkipDeep {
		t.Fatalf("expected device scan_mode to be skip_deep, got: %+v", modDev)
	}
	modEx, err := store.GetScanExclusionByTarget(targetIP)
	if err != nil || modEx == nil || modEx.ScanMode != types.ScanModeSkipDeep {
		t.Fatalf("expected exclusion rule scan_mode to be skip_deep, got: %+v", modEx)
	}

	// skip_deep allows quick sweeps: quickExcludedIPs must now be empty
	quickExcludesAfterMod, err := store.GetQuickScanExcludedIPs("192.168.1.0/24")
	if err != nil {
		t.Fatalf("GetQuickScanExcludedIPs failed: %v", err)
	}
	if len(quickExcludesAfterMod) != 0 {
		t.Fatalf("expected 0 quick scan excluded IPs after changing to skip_deep, got: %v", quickExcludesAfterMod)
	}

	// 5b. Delete exclusion rule via DELETE /api/scan/exclusions/{id}
	req = httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/scan/exclusions/%d", exclusionID), nil)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/scan/exclusions/%d status = %d: %s", exclusionID, rec.Code, rec.Body.String())
	}

	// Verify exclusions table is empty
	remainingExclusions, err := store.GetScanExclusions()
	if err != nil {
		t.Fatalf("GetScanExclusions failed: %v", err)
	}
	if len(remainingExclusions) != 0 {
		t.Fatalf("expected 0 remaining exclusions, got: %+v", remainingExclusions)
	}

	// Verify device returned to normal policy
	restoredDev := store.GetDevice(targetIP)
	if restoredDev == nil || restoredDev.ScanMode != "" {
		t.Fatalf("expected device scan_mode to be empty (normal), got: %+v", restoredDev)
	}
	if mode, active := store.ResolveActiveExclusion(targetIP, targetMAC); active {
		t.Fatalf("expected ResolveActiveExclusion to return false, got mode %s", mode)
	}

	// 5c. Run quick sweep again; verify --exclude is omitted from nmap args
	runnerMu.Lock()
	recordedSweepArgs = nil
	runnerMu.Unlock()

	req = httptest.NewRequest(http.MethodPost, "/api/scan?network=192.168.1.0/24", nil)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/scan after exclusion delete returned %d: %s", rec.Code, rec.Body.String())
	}

	runnerMu.Lock()
	finalSweepArgs := append([]string(nil), recordedSweepArgs...)
	runnerMu.Unlock()

	for _, arg := range finalSweepArgs {
		if arg == "--exclude" {
			t.Fatalf("expected --exclude to be omitted from nmap args after exclusion delete, got: %v", finalSweepArgs)
		}
	}
}

// TestScanExclusionsLifecycle_MACRule verifies the complete lifecycle for a MAC-targeted exclusion:
// 1. Creating a MAC exclusion rule (skip_all).
// 2. Discovering the device with that MAC; confirming it inherits the exclusion.
// 3. Subnet discovery sweep excludes the device IP derived from the MAC exclusion.
// 4. Manual on-demand deep scan overrides the exclusion.
// 5. Deleting the MAC exclusion returns the device to normal scan policy.
func TestScanExclusionsLifecycle_MACRule(t *testing.T) {
	store := newScanJobTestStore(t)
	cfg := config.Default()
	cfg.Scanning.Networks = []string{"192.168.1.0/24"}
	cfg.Scanning.OnlyConfiguredNetworks = true
	cfg.Scanning.MinScanInterval = 0

	h := newTestHandler(t, store, cfg)
	defer h.Close()

	var runnerMu sync.Mutex
	var recordedSweepArgs []string
	var deepScannedTargets []string

	runner := &testControlledRemoteRunner{
		fn: func(ctx context.Context, target string, args []string) ([]byte, error) {
			runnerMu.Lock()
			defer runnerMu.Unlock()
			if strings.Contains(target, "/") {
				recordedSweepArgs = append([]string(nil), args...)
			} else {
				deepScannedTargets = append(deepScannedTargets, target)
			}
			return []byte(`<nmaprun></nmaprun>`), nil
		},
	}
	h.scanner.SetRemoteRunner(runner)

	targetMAC := "aa:bb:cc:dd:ee:77"
	targetIP := "192.168.1.77"

	// 1. Create MAC exclusion via API
	createBody, _ := json.Marshal(map[string]string{
		"target":    targetMAC,
		"scan_mode": types.ScanModeSkipAll,
		"notes":     "PLC exclusion by MAC",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/scan/exclusions", bytes.NewReader(createBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/scan/exclusions MAC returned status %d: %s", rec.Code, rec.Body.String())
	}

	var postResp struct {
		Success bool                `json:"success"`
		Data    types.ScanExclusion `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &postResp); err != nil {
		t.Fatalf("unmarshal post response: %v", err)
	}
	exclusionID := postResp.Data.ID

	// 2. Discover device with that MAC
	dev := types.Device{
		IP:        targetIP,
		MAC:       targetMAC,
		Hostname:  "mac-plc",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	if _, _, err := store.MergeDevices([]types.Device{dev}); err != nil {
		t.Fatalf("MergeDevices: %v", err)
	}

	// Device should automatically inherit skip_all
	storedDev := store.GetDevice(targetIP)
	if storedDev == nil || storedDev.ScanMode != types.ScanModeSkipAll {
		t.Fatalf("expected device %s to have scan_mode skip_all from MAC rule, got: %+v", targetIP, storedDev)
	}

	// 3. Subnet discovery sweep excludes targetIP
	quickExcludedIPs, err := store.GetQuickScanExcludedIPs("192.168.1.0/24")
	if err != nil {
		t.Fatalf("GetQuickScanExcludedIPs: %v", err)
	}
	if len(quickExcludedIPs) != 1 || quickExcludedIPs[0] != targetIP {
		t.Fatalf("expected quickExcludedIPs to contain [%s], got: %v", targetIP, quickExcludedIPs)
	}

	runnerMu.Lock()
	recordedSweepArgs = nil
	runnerMu.Unlock()

	req = httptest.NewRequest(http.MethodPost, "/api/scan?network=192.168.1.0/24", nil)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/scan failed: %s", rec.Body.String())
	}

	runnerMu.Lock()
	sweepArgs := append([]string(nil), recordedSweepArgs...)
	runnerMu.Unlock()

	foundExclude := false
	for i, arg := range sweepArgs {
		if arg == "--exclude" && i+1 < len(sweepArgs) && strings.Contains(sweepArgs[i+1], targetIP) {
			foundExclude = true
			break
		}
	}
	if !foundExclude {
		t.Fatalf("expected --exclude %s in sweep args, got: %v", targetIP, sweepArgs)
	}

	// 4. Trigger manual on-demand deep scan
	runnerMu.Lock()
	deepScannedTargets = nil
	runnerMu.Unlock()

	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/devices/%s/deep-scan", targetIP), nil)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST deep-scan failed: %s", rec.Body.String())
	}

	h.jobMu.Lock()
	job := h.job
	h.jobMu.Unlock()

	if job == nil || !job.overrideExclusion {
		t.Fatal("expected deep scan job with overrideExclusion = true")
	}

	select {
	case <-job.done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for deep scan job")
	}

	runnerMu.Lock()
	scanned := append([]string(nil), deepScannedTargets...)
	runnerMu.Unlock()

	if len(scanned) != 1 || scanned[0] != targetIP {
		t.Fatalf("expected scanned targets to be [%s], got: %v", targetIP, scanned)
	}

	// 5. Delete MAC exclusion and confirm return to normal
	req = httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/scan/exclusions/%d", exclusionID), nil)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE exclusion failed: %s", rec.Body.String())
	}

	restoredDev := store.GetDevice(targetIP)
	if restoredDev == nil || restoredDev.ScanMode != "" {
		t.Fatalf("expected device scan_mode to be empty, got: %+v", restoredDev)
	}
}
