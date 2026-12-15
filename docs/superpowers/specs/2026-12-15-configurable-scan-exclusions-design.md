# Configurable Scan Exclusions Design

## Intent and Why

LAN Orangutan automatically conducts network discovery sweeps (quick scans) and port/service/OS enumeration (deep scans). However, certain devices on local networks—such as legacy hardware, fragile IoT equipment, VoIP phones, and medical or specialized network printers—can become unstable, crash, or behave erratically when subjected to active TCP/IP port scans and service probes. Furthermore, network administrators often run honeypots, quiet monitoring taps, or known fixed hosts that they wish to completely omit from routine automated discovery sweeps.

Currently, LAN Orangutan scans entire subnets without any mechanism to exclude specific endpoints. Operators require a flexible, granular way to configure scan exclusions directly from the web interface—both globally in Settings and directly per-device on the Dashboard—so they can protect sensitive hardware while retaining on-demand inspection capabilities when needed.

---

## Goals

1. **Granular Exclusion Modes:**
   - **Skip Deep Scan (`skip_deep`):** Routine ping sweeps discover the device, but active port scanning, service enumeration, and OS fingerprinting are bypassed.
   - **Skip Quick Scan (`skip_quick`):** Fast subnet discovery ping sweeps skip the device.
   - **Skip Both / All (`skip_all`):** The device is completely omitted from both routine discovery sweeps and automated deep scans.
2. **Physical Device Tracking (MAC-Anchored):**
   - Bind exclusions to the physical device's MAC address. If a device receives a new IPv4 address via DHCP, its scan exclusion rules automatically follow the device to its new IP.
   - Support entry by either IPv4 address or MAC address. If an IP is entered:
     - If the device is already known in inventory, immediately resolve and anchor to its MAC address.
     - If the IP is unknown/not yet seen, record the exclusion for that IP; upon first discovery of the device at that IP, automatically attach the MAC to follow future address changes.
3. **Intuitive Web UI Controls:**
   - **Device Modal & Sidebar (Main Dashboard):** A scan configuration control within the device settings view allowing operators to change the scan exclusion mode with one click.
   - **On-Demand Deep Scan Override:** An explicit button on the device (e.g. in the sidebar and modal) allowing an operator to intentionally trigger an on-demand deep scan for that specific device. This overrides the `skip_deep` exclusion for that single user-initiated execution, while all other scans (and routine sweeps) continue to respect exclusions.
   - **Settings Page (`/settings`):** A centralized "Scan Exclusions" table listing all active exclusions (displaying target, device label/hostname, MAC, current IP, exclusion mode, and an action to remove or edit). Includes an "Add Exclusion" form accepting an IP or MAC, exclusion mode, and optional reason/note.
   - **Visual Dashboard Indicator:** Devices with active scan exclusions display an unobtrusive badge or indicator in the device list and sidebar so operators can immediately see why a host is not being probed.
4. **Engine-Level Enforcement:**
   - In `internal/scanner`, discovery sweeps (Nmap `-sn` or ARP scans) exclude target IPs matching active quick-scan or full exclusions (e.g. using Nmap `--exclude` or filtering discovered hosts before state merging).
   - In `internal/api` scan job execution, the Stage 2 deep scan queue filters out any devices whose physical MAC or IP has `skip_deep` or `skip_all` enabled, unless explicitly initiated by the single-device on-demand endpoint.

---

## Non-Goals

- **IPv6 Scope for First Release:** This feature focuses on IPv4 network ranges and MAC addresses matching current LAN Orangutan scan configurations.
- **Dynamic Port Whitelisting/Blacklisting:** This feature provides coarse control (Skip Quick / Skip Deep / Skip All), not arbitrary custom port range definitions per host.
- **Preventing Passive Traffic Accounting:** Excluded devices that generate network traffic through UniFi controllers or OpenWrt routers will still have their passive telemetry collected if configured; scan exclusions specifically govern active probing sweeps.

---

## Anti-Goals

- **Scan Failures from Invalid Exclusions:** Malformed IP inputs, unreachable hosts, or stale exclusions must never cause an entire subnet scan to fail or stall.
- **Ghost Devices Going Offline Unintentionally:** Devices excluded from quick scans should not trigger false positive "Device Left the Network" churn or unwanted offline alerts.
- **Hidden Exclusions:** Exclusions must never be invisible or hard to find. An operator must always have a single unified view in Settings to audit and revoke all active rules.

---

## Constraints

- **Storage & Migrations:** SQLite schema changes must follow the repository's migration numbering system (`internal/storage/migrations/00023_add_scan_exclusions.sql`).
- **Nmap & Remote Scanners:** Nmap executions on local machines or remote SSH gateways (EdgeOS, OpenWrt, RouterOS) must format `--exclude` arguments portably across versions.
- **Theme & Design Consistency:** New UI components in `settings.html` and `index.html` must adhere to existing dark/light CSS variables and responsive design standards.

---

## Architecture & Technical Design

### 1. Data Model & Storage (`internal/storage`)

#### A. Database Schema Migration (`00023_add_scan_exclusions.sql`)
1. Add a `scan_mode` column to the `devices` table:
   ```sql
   ALTER TABLE devices ADD COLUMN scan_mode TEXT NOT NULL DEFAULT '';
   ```
   Valid values: `""` (default, normal scanning), `"skip_deep"`, `"skip_quick"`, `"skip_all"`.
2. Create a dedicated `scan_exclusions` table to support standalone rules (such as manual IP entries for devices not yet discovered, or notes/reasons):
   ```sql
   CREATE TABLE scan_exclusions (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       target TEXT NOT NULL UNIQUE,          -- IP or MAC
       target_type TEXT NOT NULL,            -- 'ip' or 'mac'
       mac TEXT NOT NULL DEFAULT '',         -- Resolved MAC if known
       scan_mode TEXT NOT NULL,              -- 'skip_deep', 'skip_quick', 'skip_all'
       notes TEXT NOT NULL DEFAULT '',
       created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
       updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
   );
   CREATE INDEX idx_scan_exclusions_mac ON scan_exclusions(mac);
   CREATE INDEX idx_scan_exclusions_target ON scan_exclusions(target);
   ```

#### B. Repository Methods (`internal/storage/exclusions_repo.go` & `device_repo.go`)
- `GetScanExclusions() ([]ScanExclusion, error)`
- `AddScanExclusion(target, scanMode, notes string) (*ScanExclusion, error)`:
  - Normalizes target (validates IPv4 or MAC format).
  - If MAC: checks if device exists in `devices`; sets `scan_mode` on device and inserts/updates `scan_exclusions`.
  - If IP: checks if device exists in `devices`. If device exists, fills `mac` field and updates `devices.scan_mode`. If device does not exist, saves with `mac = ""` as pending.
- `DeleteScanExclusion(id int) error` (and `DeleteScanExclusionByTarget(target string) error`):
  - Clears `devices.scan_mode` for the associated MAC/IP and removes the exclusion row.
- `ResolveActiveExclusion(ip, mac string) (scanMode string, excluded bool)`:
  - Fast lookup checked during scans. Matches on MAC first, then IP.
- `LinkPendingExclusionsOnDeviceDiscovery(device types.Device)`:
  - Called during `MergeDevicesWithMoves`. If a device's IP matches an entry in `scan_exclusions` where `mac == ""`, updates the rule with the discovered `mac` and sets `device.ScanMode`.

---

### 2. Scanner & Engine Pipeline (`internal/scanner`, `internal/api`)

#### A. Quick Scan (Subnet Sweep)
- In `internal/api/api.go` (`executeNetworkSweep`):
  - Queries active quick-scan and all-scan exclusions (`h.store.GetQuickScanExclusions()`).
  - Extracts the list of currently active IPv4 addresses to exclude for this network.
  - If using Nmap: appends `--exclude <ip1,ip2,...>` to Nmap arguments.
  - In post-processing / merge step: ensures any excluded devices are not marked missing or offline due to the deliberate lack of ping response.

#### B. Quick Scan & Discovery Probing
- In `internal/api/api.go` (`executeNetworkSweep`):
  - Queries active quick-scan and all-scan exclusions (`h.store.GetQuickScanExclusions()`).
  - Extracts the list of currently active IPv4 addresses to exclude for this network.
  - If using Nmap: appends `--exclude <ip1,ip2,...>` to Nmap arguments.
  - If using ARP scan: filters excluded IPs from sweep results before persistence.
  - In `ProcessMissingDevices`: devices with `skip_quick` or `skip_all` are exempted from missed-sweep increments, preventing false-positive offline churn while leaving passive telemetry updates intact.
- In `internal/scanner` (`enrichWithServices` and NetBIOS sweeps):
  - Any device marked with `skip_deep` or `skip_all` is omitted from Stage 1 active TCP socket connection sweeps (ports 80, 443, 8080, etc.) and NetBIOS name probes, completely protecting fragile hardware from active connection attempts during regular discovery.

#### C. Deep Scan (Port & Service Sweep)
- In `internal/api/scanjob.go`:
  - When filtering devices to deep scan within a target network:
    - Checks `device.ScanMode` (or checks against active exclusions).
    - If `scan_mode == "skip_deep"` or `scan_mode == "skip_all"`, the device is excluded from `h.scanner.ScanHostPortsWithTiming`.
    - Logs an informative debug event in buffer logging: `Skipping deep scan for %s (%s) due to scan exclusion preference`.

#### D. On-Demand Device Deep Scan Override
- In `POST /api/devices/{ip}/deep-scan` (`handleDeviceDeepScan`):
  - Initiated explicitly by the operator clicking "Run deep scan" in the device sidebar or modal.
  - Operates on the single target device directly.
  - Passes an override flag (`overrideExclusion = true`) to `startScanJobWithDeadline`, allowing the deep scan to execute on-demand even if the device has `skip_deep` or `skip_all` configured.
  - All other scan types (such as routine discovery ping sweeps for `skip_all` devices) remain skipped.

---

### 3. Data Synchronization & Storage Architecture

1. **Single Source of Truth (`scan_exclusions`):**
   - The `scan_exclusions` table is the definitive record of all user-configured exclusions.
   - When configured from the device modal/sidebar, an entry is created/updated in `scan_exclusions` with `target_type = 'mac'`, `target = dev.MAC`, `mac = dev.MAC`, and a reference note.
   - `devices.scan_mode` is updated concurrently as a fast query cache on the device entity.
   - For pending IP entries (where MAC is not yet known), the entry is stored with `target_type = 'ip'`, `target = ip`, and `mac = ''`. The IP is excluded immediately. When observed via passive sources or manual scan, `LinkPendingExclusionsOnDeviceDiscovery` attaches the discovered MAC so future DHCP address changes follow the physical host.
2. **Deleting Exclusions:**
   - Deleting an exclusion from the Settings table or resetting a device to `Normal` clears the row from `scan_exclusions` and resets `devices.scan_mode` to `""`.

---

### 3. REST API Endpoints (`internal/api`)

- `GET /api/scan/exclusions`: Returns list of all configured scan exclusions.
- `POST /api/scan/exclusions`: Creates or updates a scan exclusion. Body: `{ "target": "192.168.1.50", "scan_mode": "skip_deep", "notes": "Legacy PLC" }`.
- `DELETE /api/scan/exclusions/{id}`: Deletes an exclusion rule.
- `PUT /api/devices/{ip}` / `POST /api/devices/{ip}`: Updated to accept and persist `scan_mode` field on the device.

---

### 4. User Interface & Frontend

#### A. Device Insights Modal & Sidebar (`index.html`, `app.js`)
- In `modal-panel-right` (Device Customizations) and `device-sidebar`:
  - Add a **Scan Policy** selector:
    - `Normal (All Scans Enabled)`
    - `Skip Deep Scan`
    - `Skip Quick Scan`
    - `Exclude from All Scans`
  - In `sb-last-deep-scan` row:
    - Next to "Last deep scan: Never / <time>", the "Rescan services" button (`#sb-deep-rescan-btn`) remains active with a tooltip explaining: *"Force run deep scan for this device (overrides deep scan exclusion for this scan)"*.
- In Device Row:
  - Add a badge when excluded:
    - `No Deep Scan` (amber badge)
    - `Excluded` (gray/red badge)

#### B. Settings Page (`settings.html`)
- Add a new section **Scan Exclusions**:
  - Explanatory description: *"Configure IPv4 or MAC addresses to skip during routine network sweeps and deep scans."*
  - Add form:
    - Target Input (IP or MAC)
    - Scan Mode Dropdown (`Skip Deep Scan`, `Skip Quick Scan`, `Skip Both`)
    - Notes / Reason Input
    - "+ Add Exclusion" button
  - Table:
    - Target (IP / MAC)
    - Device Name (resolved automatically)
    - Exclusion Type
    - Notes
    - Created / Updated
    - Action: Delete button

---

## What's Left to the Builder

- Exact layout details and responsive styling for the Settings exclusions table.
- Toast notifications on add/delete/update operations.
- Validation regex for IPv4 vs MAC address parsing.
- Automated unit and integration test cases covering exclusion resolution, DHCP MAC tracking, and scanner argument generation.
