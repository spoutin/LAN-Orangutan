package storage

import (
	"testing"
	"time"

	"github.com/spoutin/LAN-Orangutan/internal/types"
)

func TestScanExclusionsRepo(t *testing.T) {
	store := newTestStorage(t)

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

func TestScanExclusionsValidation(t *testing.T) {
	store := newTestStorage(t)

	// Invalid target formats
	invalidTargets := []string{
		"",
		"   ",
		"invalid-target",
		"256.1.1.1",
		"192.168.1",
		"00:11:22:33:44:GG",
		"::1", // IPv6 unsupported
	}
	for _, target := range invalidTargets {
		if _, err := store.AddScanExclusion(target, "skip_deep", "test"); err == nil {
			t.Errorf("expected error for invalid target %q, got nil", target)
		}
	}

	// Valid target formats canonicalization
	validMACs := []struct {
		input    string
		expected string
	}{
		{"AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"},
		{"aa-bb-cc-dd-ee-ff", "aa:bb:cc:dd:ee:ff"},
		{"001122334455", "00:11:22:33:44:55"},
		{"  aa:bb:cc:dd:ee:11  ", "aa:bb:cc:dd:ee:11"},
	}
	for _, tc := range validMACs {
		ex, err := store.AddScanExclusion(tc.input, "skip_deep", "mac test")
		if err != nil {
			t.Fatalf("AddScanExclusion failed for %q: %v", tc.input, err)
		}
		if ex.Target != tc.expected || ex.TargetType != "mac" {
			t.Errorf("expected target %q (mac), got %q (%q)", tc.expected, ex.Target, ex.TargetType)
		}
	}

	// Invalid scan modes
	invalidModes := []string{"invalid", "skip_everything", "none", "deep"}
	for _, mode := range invalidModes {
		if _, err := store.AddScanExclusion("192.168.1.100", mode, "test"); err == nil {
			t.Errorf("expected error for invalid scan mode %q, got nil", mode)
		}
	}

	// Valid scan modes
	validModes := []string{"skip_deep", "skip_quick", "skip_all"}
	for _, mode := range validModes {
		ex, err := store.AddScanExclusion("192.168.1.100", mode, "test")
		if err != nil {
			t.Fatalf("AddScanExclusion failed for mode %q: %v", mode, err)
		}
		if ex.ScanMode != mode {
			t.Errorf("expected scan mode %q, got %q", mode, ex.ScanMode)
		}
	}
}

func TestScanExclusionsDeviceSync(t *testing.T) {
	store := newTestStorage(t)

	// Create a device in inventory
	dev := &types.Device{
		IP:        "192.168.1.20",
		MAC:       "10:20:30:40:50:60",
		Hostname:  "workstation",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	if err := store.UpdateDevice(dev); err != nil {
		t.Fatalf("UpdateDevice failed: %v", err)
	}

	// Adding exclusion by IP for an already known device should resolve MAC immediately
	ex, err := store.AddScanExclusion("192.168.1.20", "skip_quick", "Known host exclusion")
	if err != nil {
		t.Fatalf("AddScanExclusion failed: %v", err)
	}
	if ex.MAC != "10:20:30:40:50:60" {
		t.Fatalf("expected resolved MAC 10:20:30:40:50:60, got %q", ex.MAC)
	}

	// Device should have ScanMode populated
	storedDev := store.GetDevice("192.168.1.20")
	if storedDev == nil {
		t.Fatalf("GetDevice returned nil")
	}
	if storedDev.ScanMode != "skip_quick" {
		t.Fatalf("expected device ScanMode 'skip_quick', got %q", storedDev.ScanMode)
	}

	// Add exclusion by MAC
	exMAC, err := store.AddScanExclusion("10:20:30:40:50:60", "skip_all", "Exclude by MAC")
	if err != nil {
		t.Fatalf("AddScanExclusion by MAC failed: %v", err)
	}
	if exMAC.ScanMode != "skip_all" {
		t.Fatalf("expected ScanMode 'skip_all', got %q", exMAC.ScanMode)
	}

	storedDevByMAC := store.GetDeviceByMAC("10:20:30:40:50:60")
	if storedDevByMAC == nil || storedDevByMAC.ScanMode != "skip_all" {
		t.Fatalf("expected storedDevByMAC.ScanMode 'skip_all', got %+v", storedDevByMAC)
	}

	// Updating exclusion for the same target updates rather than duplicates
	exUpdated, err := store.AddScanExclusion("10:20:30:40:50:60", "skip_deep", "Updated notes")
	if err != nil {
		t.Fatalf("updating exclusion failed: %v", err)
	}
	if exUpdated.ScanMode != "skip_deep" || exUpdated.Notes != "Updated notes" {
		t.Fatalf("unexpected updated exclusion: %+v", exUpdated)
	}

	// Verify GetScanExclusions count
	exclusions, err := store.GetScanExclusions()
	if err != nil {
		t.Fatalf("GetScanExclusions failed: %v", err)
	}
	// 1 for 192.168.1.20, 1 for 10:20:30:40:50:60
	if len(exclusions) != 2 {
		t.Fatalf("expected 2 exclusions, got %d", len(exclusions))
	}

	// Delete by target
	if err := store.DeleteScanExclusionByTarget("192.168.1.20"); err != nil {
		t.Fatalf("DeleteScanExclusionByTarget failed: %v", err)
	}
	dAfterDel := store.GetDevice("192.168.1.20")
	if dAfterDel == nil {
		t.Fatalf("expected device, got nil")
	}
	if dAfterDel.ScanMode != "skip_deep" {
		t.Fatalf("expected device ScanMode 'skip_deep', got %q", dAfterDel.ScanMode)
	}

	// Delete the MAC exclusion by ID
	if err := store.DeleteScanExclusion(exUpdated.ID); err != nil {
		t.Fatalf("DeleteScanExclusion failed: %v", err)
	}
	dClean := store.GetDevice("192.168.1.20")
	if dClean.ScanMode != "" {
		t.Fatalf("expected device ScanMode '', got %q", dClean.ScanMode)
	}

	// Deleting non-existent ID returns error
	if err := store.DeleteScanExclusion(9999); err == nil {
		t.Fatalf("expected error deleting non-existent ID, got nil")
	}
}

func TestScanExclusionsNormalModeClears(t *testing.T) {
	store := newTestStorage(t)

	// Add exclusion
	_, err := store.AddScanExclusion("192.168.1.30", "skip_deep", "PLC")
	if err != nil {
		t.Fatalf("AddScanExclusion failed: %v", err)
	}

	// Add with normal mode should clear it
	cleared, err := store.AddScanExclusion("192.168.1.30", "normal", "")
	if err != nil {
		t.Fatalf("AddScanExclusion normal failed: %v", err)
	}
	if cleared.ScanMode != "" {
		t.Fatalf("expected scanMode '', got %q", cleared.ScanMode)
	}

	ex, err := store.GetScanExclusionByTarget("192.168.1.30")
	if err != nil {
		t.Fatalf("GetScanExclusionByTarget failed: %v", err)
	}
	if ex != nil {
		t.Fatalf("expected nil exclusion, got %+v", ex)
	}
}

func TestResolveActiveExclusion(t *testing.T) {
	store := newTestStorage(t)

	// MAC rule
	_, err := store.AddScanExclusion("11:22:33:44:55:66", "skip_deep", "Sensitive instrument")
	if err != nil {
		t.Fatalf("AddScanExclusion failed: %v", err)
	}

	// IP rule
	_, err = store.AddScanExclusion("192.168.1.77", "skip_all", "Honeypot")
	if err != nil {
		t.Fatalf("AddScanExclusion failed: %v", err)
	}

	// Check MAC lookup
	mode, excluded := store.ResolveActiveExclusion("192.168.1.99", "11:22:33:44:55:66")
	if !excluded || mode != "skip_deep" {
		t.Fatalf("expected skip_deep (true), got %s (%v)", mode, excluded)
	}

	// Check IP lookup
	mode, excluded = store.ResolveActiveExclusion("192.168.1.77", "")
	if !excluded || mode != "skip_all" {
		t.Fatalf("expected skip_all (true), got %s (%v)", mode, excluded)
	}

	// Check unexcluded device
	mode, excluded = store.ResolveActiveExclusion("192.168.1.88", "99:88:77:66:55:44")
	if excluded || mode != "" {
		t.Fatalf("expected not excluded, got %s (%v)", mode, excluded)
	}
}

func TestResolveActiveExclusion_ExplicitMACPriority(t *testing.T) {
	store := newTestStorage(t)

	// Add an IP exclusion first
	_, err := store.AddScanExclusion("192.168.1.100", "skip_quick", "Linked IP rule")
	if err != nil {
		t.Fatalf("AddScanExclusion IP failed: %v", err)
	}

	// Link IP exclusion to MAC
	dev := types.Device{
		IP:        "192.168.1.100",
		MAC:       "aa:bb:cc:11:22:33",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	if err := store.LinkPendingExclusionsOnDeviceDiscovery(dev); err != nil {
		t.Fatalf("LinkPendingExclusionsOnDeviceDiscovery failed: %v", err)
	}

	// Add an explicit MAC exclusion with a different scan mode
	_, err = store.AddScanExclusion("aa:bb:cc:11:22:33", "skip_deep", "Explicit MAC rule")
	if err != nil {
		t.Fatalf("AddScanExclusion MAC failed: %v", err)
	}

	// ResolveActiveExclusion must return skip_deep (from explicit MAC rule), not skip_quick (from linked IP rule)
	mode, excluded := store.ResolveActiveExclusion("192.168.1.100", "aa:bb:cc:11:22:33")
	if !excluded || mode != "skip_deep" {
		t.Fatalf("expected skip_deep (true) from explicit MAC priority, got %s (%v)", mode, excluded)
	}

	// Reverse insertion order test
	store2 := newTestStorage(t)
	_, err = store2.AddScanExclusion("aa:bb:cc:44:55:66", "skip_deep", "Explicit MAC rule")
	if err != nil {
		t.Fatalf("AddScanExclusion MAC failed: %v", err)
	}

	_, err = store2.AddScanExclusion("192.168.1.101", "skip_quick", "Linked IP rule")
	if err != nil {
		t.Fatalf("AddScanExclusion IP failed: %v", err)
	}

	dev2 := types.Device{
		IP:        "192.168.1.101",
		MAC:       "aa:bb:cc:44:55:66",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	if err := store2.LinkPendingExclusionsOnDeviceDiscovery(dev2); err != nil {
		t.Fatalf("LinkPendingExclusionsOnDeviceDiscovery failed: %v", err)
	}

	mode2, excluded2 := store2.ResolveActiveExclusion("192.168.1.101", "aa:bb:cc:44:55:66")
	if !excluded2 || mode2 != "skip_deep" {
		t.Fatalf("expected skip_deep (true) from explicit MAC priority in store2, got %s (%v)", mode2, excluded2)
	}
}

func TestDiscoveryAutoLinkPendingExclusion(t *testing.T) {
	store := newTestStorage(t)

	// Operator adds pending IP exclusion before device appears on network
	ex, err := store.AddScanExclusion("192.168.1.42", "skip_quick", "Future printer")
	if err != nil {
		t.Fatalf("AddScanExclusion failed: %v", err)
	}
	if ex.MAC != "" {
		t.Fatalf("expected empty MAC for pending IP exclusion, got %q", ex.MAC)
	}

	// Device sweep discovers device at 192.168.1.42 with MAC aa:bb:cc:11:22:33
	dev := types.Device{
		IP:        "192.168.1.42",
		MAC:       "aa:bb:cc:11:22:33",
		Hostname:  "new-printer",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	_, _, err = store.MergeDevices([]types.Device{dev})
	if err != nil {
		t.Fatalf("MergeDevices failed: %v", err)
	}

	// Check that the pending exclusion was linked to MAC
	linked, err := store.GetScanExclusionByTarget("192.168.1.42")
	if err != nil || linked == nil {
		t.Fatalf("GetScanExclusionByTarget failed: %v", err)
	}
	if linked.MAC != "aa:bb:cc:11:22:33" {
		t.Fatalf("expected linked MAC aa:bb:cc:11:22:33, got %q", linked.MAC)
	}

	// And the device in DB has scan_mode set
	d := store.GetDevice("192.168.1.42")
	if d == nil || d.ScanMode != "skip_quick" {
		t.Fatalf("expected device ScanMode 'skip_quick', got %+v", d)
	}
}

func TestDiscoveryMatchingExistingMACExclusion(t *testing.T) {
	store := newTestStorage(t)

	// MAC exclusion created before the device was ever seen
	_, err := store.AddScanExclusion("aa:bb:cc:dd:ee:88", "skip_all", "Configured before discovery")
	if err != nil {
		t.Fatalf("AddScanExclusion failed: %v", err)
	}

	// Device sweep discovers this device
	dev := types.Device{
		IP:        "192.168.1.88",
		MAC:       "aa:bb:cc:dd:ee:88",
		Hostname:  "sensor-88",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	_, _, err = store.MergeDevices([]types.Device{dev})
	if err != nil {
		t.Fatalf("MergeDevices failed: %v", err)
	}

	d := store.GetDevice("192.168.1.88")
	if d == nil || d.ScanMode != "skip_all" {
		t.Fatalf("expected device ScanMode 'skip_all', got %+v", d)
	}
}

func TestGetScanExclusionByTarget_ExactMatchPriority(t *testing.T) {
	store := newTestStorage(t)

	// Create IP rule and MAC rule where the IP rule has the MAC linked
	_, err := store.AddScanExclusion("192.168.1.90", "skip_quick", "IP rule")
	if err != nil {
		t.Fatalf("AddScanExclusion IP failed: %v", err)
	}

	// Link it to MAC aa:bb:cc:99:99:99
	dev := types.Device{
		IP:        "192.168.1.90",
		MAC:       "aa:bb:cc:99:99:99",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	if err := store.LinkPendingExclusionsOnDeviceDiscovery(dev); err != nil {
		t.Fatalf("LinkPendingExclusionsOnDeviceDiscovery failed: %v", err)
	}

	// Also create a dedicated MAC rule with the same MAC
	_, err = store.AddScanExclusion("aa:bb:cc:99:99:99", "skip_deep", "MAC rule")
	if err != nil {
		t.Fatalf("AddScanExclusion MAC failed: %v", err)
	}

	// Querying by MAC should return the MAC rule (not the IP rule that has this MAC linked)
	exMAC, err := store.GetScanExclusionByTarget("aa:bb:cc:99:99:99")
	if err != nil || exMAC == nil {
		t.Fatalf("GetScanExclusionByTarget MAC failed: %v", err)
	}
	if exMAC.Target != "aa:bb:cc:99:99:99" || exMAC.ScanMode != "skip_deep" {
		t.Fatalf("expected exact MAC match, got %+v", exMAC)
	}

	// Querying by IP should return the IP rule
	exIP, err := store.GetScanExclusionByTarget("192.168.1.90")
	if err != nil || exIP == nil {
		t.Fatalf("GetScanExclusionByTarget IP failed: %v", err)
	}
	if exIP.Target != "192.168.1.90" || exIP.ScanMode != "skip_quick" {
		t.Fatalf("expected exact IP match, got %+v", exIP)
	}
}

func TestDeleteScanExclusionByTarget_ExactTarget(t *testing.T) {
	store := newTestStorage(t)

	// Create IP rule and link to MAC
	_, err := store.AddScanExclusion("192.168.1.91", "skip_quick", "IP rule")
	if err != nil {
		t.Fatalf("AddScanExclusion IP failed: %v", err)
	}
	dev := types.Device{
		IP:        "192.168.1.91",
		MAC:       "aa:bb:cc:91:91:91",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	if err := store.LinkPendingExclusionsOnDeviceDiscovery(dev); err != nil {
		t.Fatalf("LinkPendingExclusionsOnDeviceDiscovery failed: %v", err)
	}

	// Create MAC rule
	_, err = store.AddScanExclusion("aa:bb:cc:91:91:91", "skip_deep", "MAC rule")
	if err != nil {
		t.Fatalf("AddScanExclusion MAC failed: %v", err)
	}

	// Delete MAC rule by target: should only delete MAC rule, not the IP rule
	if err := store.DeleteScanExclusionByTarget("aa:bb:cc:91:91:91"); err != nil {
		t.Fatalf("DeleteScanExclusionByTarget failed: %v", err)
	}

	// IP rule must still exist
	remainingIP, err := store.GetScanExclusionByTarget("192.168.1.91")
	if err != nil || remainingIP == nil {
		t.Fatalf("expected IP exclusion to still exist, got %v (%+v)", err, remainingIP)
	}
	if remainingIP.Target != "192.168.1.91" {
		t.Fatalf("unexpected remaining exclusion: %+v", remainingIP)
	}
}

func TestGetQuickScanExclusionsAndExcludedIPs(t *testing.T) {
	store := newTestStorage(t)

	// Add various exclusions
	_, err := store.AddScanExclusion("192.168.1.10", "skip_deep", "PLC")
	if err != nil {
		t.Fatalf("AddScanExclusion failed: %v", err)
	}
	_, err = store.AddScanExclusion("192.168.1.20", "skip_quick", "Slow IoT")
	if err != nil {
		t.Fatalf("AddScanExclusion failed: %v", err)
	}
	_, err = store.AddScanExclusion("192.168.1.30", "skip_all", "Sensitive equipment")
	if err != nil {
		t.Fatalf("AddScanExclusion failed: %v", err)
	}
	_, err = store.AddScanExclusion("10.0.0.5", "skip_all", "Other subnet host")
	if err != nil {
		t.Fatalf("AddScanExclusion failed: %v", err)
	}

	// Also add a MAC exclusion for a known device in 192.168.1.0/24
	dev := types.Device{
		IP:        "192.168.1.40",
		MAC:       "aa:bb:cc:dd:ee:40",
		FirstSeen: time.Now(),
		LastSeen:  time.Now(),
	}
	_, _, err = store.MergeDevices([]types.Device{dev})
	if err != nil {
		t.Fatalf("MergeDevices failed: %v", err)
	}
	_, err = store.AddScanExclusion("aa:bb:cc:dd:ee:40", "skip_quick", "Medical monitor")
	if err != nil {
		t.Fatalf("AddScanExclusion MAC failed: %v", err)
	}

	// Verify GetQuickScanExclusions returns only skip_quick and skip_all
	quickEx, err := store.GetQuickScanExclusions()
	if err != nil {
		t.Fatalf("GetQuickScanExclusions failed: %v", err)
	}
	if len(quickEx) != 4 {
		t.Fatalf("expected 4 quick exclusions, got %d: %+v", len(quickEx), quickEx)
	}
	for _, ex := range quickEx {
		if ex.ScanMode != types.ScanModeSkipQuick && ex.ScanMode != types.ScanModeSkipAll {
			t.Fatalf("unexpected scan mode %q in quick exclusions", ex.ScanMode)
		}
	}

	// Verify GetQuickScanExcludedIPs for 192.168.1.0/24
	ips, err := store.GetQuickScanExcludedIPs("192.168.1.0/24")
	if err != nil {
		t.Fatalf("GetQuickScanExcludedIPs failed: %v", err)
	}
	expectedIPs := []string{"192.168.1.20", "192.168.1.30", "192.168.1.40"}
	if len(ips) != len(expectedIPs) {
		t.Fatalf("expected excluded IPs %v, got %v", expectedIPs, ips)
	}
	for i, expected := range expectedIPs {
		if ips[i] != expected {
			t.Errorf("ips[%d] = %s, want %s", i, ips[i], expected)
		}
	}
}

func TestProcessMissingDevices_ExemptsQuickScanExclusions(t *testing.T) {
	store := newTestStorage(t)

	// Add 3 devices: normal, skip_quick, skip_all
	devNormal := types.Device{
		IP:        "192.168.1.100",
		MAC:       "00:11:22:33:44:01",
		Hostname:  "host-normal",
		FirstSeen: time.Now().Add(-10 * time.Minute),
		LastSeen:  time.Now().Add(-10 * time.Minute),
	}
	devSkipQuick := types.Device{
		IP:        "192.168.1.101",
		MAC:       "00:11:22:33:44:02",
		Hostname:  "host-skip-quick",
		FirstSeen: time.Now().Add(-10 * time.Minute),
		LastSeen:  time.Now().Add(-10 * time.Minute),
	}
	devSkipAll := types.Device{
		IP:        "192.168.1.102",
		MAC:       "00:11:22:33:44:03",
		Hostname:  "host-skip-all",
		FirstSeen: time.Now().Add(-10 * time.Minute),
		LastSeen:  time.Now().Add(-10 * time.Minute),
	}

	_, _, err := store.MergeDevices([]types.Device{devNormal, devSkipQuick, devSkipAll})
	if err != nil {
		t.Fatalf("MergeDevices failed: %v", err)
	}

	// Add exclusions for 101 and 102
	if _, err := store.AddScanExclusion("192.168.1.101", "skip_quick", "test"); err != nil {
		t.Fatalf("AddScanExclusion failed: %v", err)
	}
	if _, err := store.AddScanExclusion("192.168.1.102", "skip_all", "test"); err != nil {
		t.Fatalf("AddScanExclusion failed: %v", err)
	}

	// Run sweeps 1, 2, 3 where nobody is seen
	for sweep := 1; sweep <= 3; sweep++ {
		_, err := store.ProcessMissingDevices([]string{"192.168.1.0/24"}, nil)
		if err != nil {
			t.Fatalf("ProcessMissingDevices sweep %d failed: %v", sweep, err)
		}
	}

	// Check DB records:
	// devNormal should have is_online = 0
	var online100, missed100 int
	if err := store.db.QueryRow(`SELECT is_online, missed_sweeps FROM devices WHERE ip = '192.168.1.100'`).Scan(&online100, &missed100); err != nil {
		t.Fatalf("query 100 failed: %v", err)
	}
	if online100 != 0 {
		t.Errorf("expected 192.168.1.100 to be offline (0), got %d", online100)
	}

	// devSkipQuick should stay online = 1, missed_sweeps = 0
	var online101, missed101 int
	if err := store.db.QueryRow(`SELECT is_online, missed_sweeps FROM devices WHERE ip = '192.168.1.101'`).Scan(&online101, &missed101); err != nil {
		t.Fatalf("query 101 failed: %v", err)
	}
	if online101 != 1 || missed101 != 0 {
		t.Errorf("expected 192.168.1.101 to stay online (1) with 0 missed sweeps, got online=%d missed=%d", online101, missed101)
	}

	// devSkipAll should stay online = 1, missed_sweeps = 0
	var online102, missed102 int
	if err := store.db.QueryRow(`SELECT is_online, missed_sweeps FROM devices WHERE ip = '192.168.1.102'`).Scan(&online102, &missed102); err != nil {
		t.Fatalf("query 102 failed: %v", err)
	}
	if online102 != 1 || missed102 != 0 {
		t.Errorf("expected 192.168.1.102 to stay online (1) with 0 missed sweeps, got online=%d missed=%d", online102, missed102)
	}
}

func TestProcessMissingDevices_DualExclusionNoDuplicates(t *testing.T) {
	store := newTestStorage(t)

	// Create a device with both an IP exclusion and a MAC exclusion in scan_exclusions
	dev := types.Device{
		IP:        "192.168.1.66",
		MAC:       "aa:bb:cc:66:66:66",
		Hostname:  "dual-excluded",
		FirstSeen: time.Now().Add(-30 * time.Minute),
		LastSeen:  time.Now().Add(-30 * time.Minute),
	}
	if _, _, err := store.MergeDevices([]types.Device{dev}); err != nil {
		t.Fatalf("MergeDevices: %v", err)
	}

	// Set missed_sweeps = 2 directly so the next missed sweep triggers leave
	if _, err := store.db.Exec(`UPDATE devices SET missed_sweeps = 2 WHERE ip = '192.168.1.66'`); err != nil {
		t.Fatalf("update missed_sweeps: %v", err)
	}

	// Insert both an IP exclusion rule and a MAC exclusion rule in scan_exclusions (skip_deep)
	// (Note: devices with skip_deep are NOT exempt from missed sweep offline detection)
	if _, err := store.AddScanExclusion("192.168.1.66", "skip_deep", "IP rule"); err != nil {
		t.Fatalf("AddScanExclusion IP: %v", err)
	}
	if _, err := store.AddScanExclusion("aa:bb:cc:66:66:66", "skip_deep", "MAC rule"); err != nil {
		t.Fatalf("AddScanExclusion MAC: %v", err)
	}

	// Verify both rules exist in scan_exclusions
	var count int
	if err := store.db.QueryRow(`SELECT count(*) FROM scan_exclusions WHERE target = '192.168.1.66' OR target = 'aa:bb:cc:66:66:66'`).Scan(&count); err != nil {
		t.Fatalf("query scan_exclusions count: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 scan_exclusions rows, got %d", count)
	}

	// Process missing devices. If ProcessMissingDevices used a naive LEFT JOIN, this host
	// would produce two candidate rows, inflating leftCount and inserting duplicate leave events.
	leftCount, err := store.ProcessMissingDevices([]string{"192.168.1.0/24"}, nil)
	if err != nil {
		t.Fatalf("ProcessMissingDevices: %v", err)
	}
	if leftCount != 1 {
		t.Fatalf("expected leftCount = 1, got %d (duplicate rows detected)", leftCount)
	}

	// Verify device_presence_history has exactly one leave event
	var eventCount int
	if err := store.db.QueryRow(`SELECT count(*) FROM device_presence_history WHERE ip = '192.168.1.66' AND event = 'leave'`).Scan(&eventCount); err != nil {
		t.Fatalf("query presence events: %v", err)
	}
	if eventCount != 1 {
		t.Fatalf("expected exactly 1 leave event, got %d", eventCount)
	}
}

