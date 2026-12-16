package api

import (
	"context"
	"fmt"
	"log"
	"math/rand"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/spoutin/LAN-Orangutan/internal/config"
	"github.com/spoutin/LAN-Orangutan/internal/notification"
	"github.com/spoutin/LAN-Orangutan/internal/scanner"
	"github.com/spoutin/LAN-Orangutan/internal/storage"
	"github.com/spoutin/LAN-Orangutan/internal/types"
)

// percentUnknown is reported when a network has never been scanned before and
// there is therefore no timing history to estimate progress from.
const percentUnknown = -1

const (
	scanModeQuick = "quick"
	scanModeDeep  = "deep"
	scanModeBoth  = "both"
)

// scanJob tracks a scan running in the background. Scans of large networks take
// minutes, which is far too long to hold an HTTP request open, so the scan runs
// detached and the UI polls for progress.
type networkTiming struct {
	startedAt        time.Time
	estimatedSeconds float64
}

type scanJob struct {
	id       string
	networks []string
	cancel   context.CancelFunc
	done     chan struct{}

	mu               sync.RWMutex
	status           string // running, done, cancelled or failed
	currentNetwork   string
	activeNetworks   map[string]string // CIDR -> gateway
	networkIndex     int               // 1-based; 0 before the first network starts
	networkTimings   map[string]networkTiming
	deviceCount      int
	discoveredIPs    map[string]bool
	startedAt        time.Time
	networkStartedAt time.Time
	// estimatedSeconds is how long the current network took to scan last time,
	// or 0 when it has never been scanned before.
	estimatedSeconds      float64
	estimatedTotalSeconds float64
	results               []networkScanSummary
	err                   string

	// automatic marks a scan the background scanner started, as opposed to one
	// the user clicked. Set once at creation. The UI uses it to stay quiet for
	// automatic scans instead of popping the progress overlay on its own.
	automatic         bool
	mode              string
	nightlyDeep       bool
	overrideExclusion bool
	deepNetworks      []string
	deepDevices       []types.Device

	// Stage 2 port scanning telemetry
	portScanActive      bool
	portScanTotal       int
	portScanComplete    int
	lastPortScanHost    scanHostResult
	portScanStartedAt   time.Time
	deepNetworkProgress []deepNetworkProgress

	accumulatedNew  []string
	accumulatedSeen []string
}

type scanHostResult struct {
	IP        string `json:"ip"`
	Hostname  string `json:"hostname,omitempty"`
	Network   string `json:"network,omitempty"`
	OpenPorts []int  `json:"open_ports"`
	Error     string `json:"error,omitempty"`
}

type deepNetworkProgress struct {
	Network  string `json:"network"`
	Total    int    `json:"total"`
	Complete int    `json:"complete"`
	Active   int    `json:"active"`
}

// scanProgress is the snapshot of a job returned to the UI.
type scanProgress struct {
	JobID               string   `json:"job_id"`
	Status              string   `json:"status"`
	CurrentNetwork      string   `json:"current_network,omitempty"`
	CurrentNetworkName  string   `json:"current_network_name,omitempty"`
	ActiveNetworks      []string `json:"active_networks,omitempty"`
	NetworkIndex        int      `json:"network_index"`
	NetworkCount        int      `json:"network_count"`
	ScannedNetworkCount int      `json:"scanned_network_count"`
	DeviceCount         int      `json:"device_count"`
	NewDeviceCount      int      `json:"new_device_count"`
	Elapsed             float64  `json:"elapsed"`
	// Percent is the estimated completion of the whole job, or -1 when the
	// current network has no timing history and progress cannot be estimated.
	Percent float64 `json:"percent"`
	// Remaining is the estimated number of seconds left, omitted when unknown.
	Remaining *float64             `json:"remaining,omitempty"`
	Networks  []networkScanSummary `json:"networks"`
	Error     string               `json:"error,omitempty"`
	// Automatic is true for a scan the background scanner started. The UI does
	// not show its progress overlay for these, so an automatic scan never pops
	// a dialog with a Cancel button on its own.
	Automatic        bool                  `json:"automatic"`
	Mode             string                `json:"mode"`
	Stage            string                `json:"stage"`
	LastPortScanHost scanHostResult        `json:"last_port_scan_host"`
	DeepNetworks     []deepNetworkProgress `json:"deep_networks"`
	TargetedDeepScan bool                  `json:"targeted_deep_scan"`
	TargetedDeviceIP string                `json:"targeted_device_ip,omitempty"`
	StartedAt        time.Time             `json:"started_at,omitempty"`
	StartedAtUnix    int64                 `json:"started_at_unix,omitempty"`

	// Stage 2 port scanning progress fields
	PortScanActive   bool `json:"port_scan_active"`
	PortScanTotal    int  `json:"port_scan_total"`
	PortScanComplete int  `json:"port_scan_complete"`
}

// snapshot returns the current progress of the job. The estimate is based on
// how long each network took to scan previously, which is real measured data,
// but it is only ever an estimate: nmap cannot report incremental progress for
// a ping sweep, so there is nothing more accurate to use.
func (j *scanJob) snapshot(cfg *config.Config, store *storage.Storage) scanProgress {
	j.mu.RLock()
	defer j.mu.RUnlock()

	p := scanProgress{
		JobID:            j.id,
		Status:           j.status,
		CurrentNetwork:   j.currentNetwork,
		NetworkIndex:     j.networkIndex,
		NetworkCount:     len(j.networks),
		DeviceCount:      j.deviceCount,
		Elapsed:          time.Since(j.startedAt).Seconds(),
		Percent:          percentUnknown,
		Error:            j.err,
		Automatic:        j.automatic,
		Mode:             j.mode,
		LastPortScanHost: j.lastPortScanHost,
		PortScanActive:   j.portScanActive,
		PortScanTotal:    j.portScanTotal,
		PortScanComplete: j.portScanComplete,
		DeepNetworks:     append([]deepNetworkProgress(nil), j.deepNetworkProgress...),
		TargetedDeepScan: len(j.deepDevices) == 1,
		StartedAt:        j.startedAt,
		StartedAtUnix:    j.startedAt.Unix(),
	}

	scannedNetCount := 0
	for _, res := range j.results {
		if !res.IsSupplemental && res.Status == "scanned" {
			scannedNetCount++
		}
	}
	p.ScannedNetworkCount = scannedNetCount

	var activeList []string
	for n := range j.activeNetworks {
		activeList = append(activeList, n)
	}
	sort.Strings(activeList)
	p.ActiveNetworks = activeList
	if len(activeList) > 1 && !j.portScanActive && j.mode != scanModeDeep {
		p.CurrentNetwork = strings.Join(activeList, ", ")
	}
	if j.portScanActive || j.mode == scanModeDeep {
		for _, network := range j.deepNetworkProgress {
			if network.Active > 0 {
				p.CurrentNetwork = network.Network
				break
			}
		}
		if p.CurrentNetwork == "" {
			for _, network := range j.deepNetworkProgress {
				if network.Total > network.Complete {
					p.CurrentNetwork = network.Network
					break
				}
			}
		}
	}
	if len(j.deepDevices) == 1 {
		p.TargetedDeviceIP = j.deepDevices[0].IP
	}
	if j.estimatedTotalSeconds > 0 {
		remaining := j.estimatedTotalSeconds - time.Since(j.startedAt).Seconds()
		if remaining < 0 {
			remaining = 0
		}
		p.Remaining = &remaining
	}

	if j.portScanActive || j.mode == scanModeDeep {
		p.Stage = scanModeDeep
		if j.portScanComplete > 0 && !j.portScanStartedAt.IsZero() && j.portScanTotal > j.portScanComplete {
			averagePerHost := time.Since(j.portScanStartedAt).Seconds() / float64(j.portScanComplete)
			remaining := averagePerHost * float64(j.portScanTotal-j.portScanComplete)
			p.Remaining = &remaining
		}
	} else {
		p.Stage = scanModeQuick
	}

	if j.currentNetwork != "" && cfg != nil {
		if name, ok := cfg.Scanning.NetworkNames[j.currentNetwork]; ok {
			p.CurrentNetworkName = name
		}
	}

	if store != nil {
		p.NewDeviceCount = store.GetNewDevicesCount(j.startedAt)
	}

	// Copy and enrich results with network names
	p.Networks = make([]networkScanSummary, len(j.results))
	for i, res := range j.results {
		summary := res
		if cfg != nil {
			if name, ok := cfg.Scanning.NetworkNames[res.Network]; ok {
				summary.NetworkName = name
			}
		}
		p.Networks[i] = summary
	}

	// Only a job that ran to completion is 100%. A cancelled or failed job
	// stopped wherever it stopped, so leave its progress unknown rather than
	// reporting it as finished.
	if j.status == "done" {
		p.Percent = 100
		return p
	}
	if j.status != "running" {
		return p
	}

	// Without timing history for the current network there is no honest way to
	// estimate progress, so report it as unknown and let the UI show an
	// indeterminate state rather than invent a number.
	if len(j.networkTimings) > 0 && len(j.networks) > 0 {
		finished := make(map[string]bool, len(j.results))
		for _, res := range j.results {
			if !res.IsSupplemental && (res.Status == "scanned" || res.Status == "failed" || res.Status == "skipped") {
				finished[res.Network] = true
			}
		}

		totalProgress := 0.0
		hasEstimate := len(finished) > 0
		for _, cidr := range j.networks {
			if finished[cidr] {
				totalProgress += 1.0
				continue
			}
			if timing, ok := j.networkTimings[cidr]; ok && timing.estimatedSeconds > 0 {
				hasEstimate = true
				fraction := time.Since(timing.startedAt).Seconds() / timing.estimatedSeconds
				if fraction < 0 {
					fraction = 0
				}
				if fraction > 0.99 {
					fraction = 0.99
				}
				totalProgress += fraction
			}
		}
		if !hasEstimate {
			return p
		}
		p.Percent = totalProgress / float64(len(j.networks)) * 100
		return p
	}

	if j.estimatedSeconds <= 0 || j.networkIndex == 0 {
		return p
	}

	// Weight every network equally: finished ones count in full, and the
	// current one counts as its own elapsed fraction. Cap the fraction just
	// below 1 so a network that overruns its estimate does not appear complete
	// while it is still working.
	fraction := time.Since(j.networkStartedAt).Seconds() / j.estimatedSeconds
	if fraction > 0.99 {
		fraction = 0.99
	}
	p.Percent = (float64(j.networkIndex-1) + fraction) / float64(len(j.networks)) * 100

	return p
}

func (j *scanJob) networksCopy() []string {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return append([]string(nil), j.networks...)
}

func (j *scanJob) isNightlyDeep() bool {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.nightlyDeep
}

// startScanJob begins scanning the given networks in the background. The caller
// must hold h.jobMu. automatic marks a scan the background scanner started, so
// the UI can stay quiet for it.
func (h *Handler) startScanJob(networks []string, automatic bool, mode string) *scanJob {
	return h.startScanJobWithDeadline(networks, automatic, mode, time.Time{}, nil, nil)
}

func (h *Handler) startScanJobWithDeadline(networks []string, automatic bool, mode string, deadline time.Time, deepNetworks []string, deepDevices []types.Device, overrideExclusions ...bool) *scanJob {
	// Descend from h.scanCtx (the server's shutdown context) rather than
	// context.Background(), so cancelling it at shutdown cancels a running scan.
	ctx, cancel := context.WithCancel(h.scanCtx)
	if !deadline.IsZero() {
		deadlineCtx, deadlineCancel := context.WithDeadline(ctx, deadline)
		baseCancel := cancel
		ctx = deadlineCtx
		cancel = func() {
			deadlineCancel()
			baseCancel()
		}
	}

	override := false
	if len(overrideExclusions) > 0 && overrideExclusions[0] {
		override = true
	}

	job := &scanJob{
		id:                fmt.Sprintf("scan-%d", time.Now().UnixNano()),
		networks:          networks,
		cancel:            cancel,
		done:              make(chan struct{}),
		status:            "running",
		startedAt:         h.now(),
		results:           make([]networkScanSummary, 0, len(networks)),
		automatic:         automatic,
		mode:              mode,
		nightlyDeep:       !deadline.IsZero(),
		overrideExclusion: override,
		deepNetworks:      append([]string(nil), deepNetworks...),
		deepDevices:       append([]types.Device(nil), deepDevices...),
	}
	for _, network := range networks {
		estimate := h.store.GetLastDuration(network)
		if estimate <= 0 {
			estimate = 30
		}
		job.estimatedTotalSeconds += estimate
	}

	h.store.ClearCompletedNetworks()
	h.store.SetCurrentScanningNetwork("")
	for _, network := range networks {
		h.store.ClearNetworkScanError(network)
		h.store.SetNetworkScanning(network, true)
	}
	if len(deepDevices) != 1 {
		h.store.SetScanRunning(true)
	}

	h.scanWG.Add(1)
	go func() {
		defer h.scanWG.Done()
		defer close(job.done)
		job.run(ctx, h)
	}()
	return job
}

// run scans each network in turn, recording the outcome of each. A network that
// is rate limited or fails does not abort the job, so one bad interface cannot
// hide results from the others.
func (j *scanJob) run(ctx context.Context, h *Handler) {
	activeIPsMap := make(map[string]bool)
	deepTargets := make(map[string][]types.Device)

	defer h.store.SetScanRunning(false)
	defer h.store.ClearScanningNetworks()
	defer h.store.SetCurrentScanningNetwork("")
	defer h.store.ClearCompletedNetworks()

	if j.mode == scanModeDeep {
		j.runDeepScan(ctx, h)
		if ctx.Err() != nil {
			j.finish("cancelled", "")
		} else {
			j.finish("done", "")
		}
		return
	}

	var stage1WG sync.WaitGroup
	var deepMu sync.Mutex
	var activeIPsMu sync.Mutex

	stage1Networks := j.networksCopy()
	for i, cidr := range stage1Networks {
		gwName := h.gatewayForTarget(cidr)
		index := i + 1
		stage1WG.Add(1)
		go func(cidr, gwName string, index int) {
			defer stage1WG.Done()
			if ctx.Err() != nil {
				return
			}

			j.beginNetwork(cidr, index, h.store.GetLastDuration(cidr))
			j.setActiveNetwork(cidr, gwName, true)
			h.store.SetNetworkScanning(cidr, true)
			h.store.ClearNetworkScanError(cidr)
			log.Printf("[scan] starting discovery sweep on %s via gateway %s", cidr, gwName)

			summary := networkScanSummary{Network: cidr}

			lastScan := h.store.GetLastScan(cidr)
			if canScan, waitTime := h.scanner.CheckRateLimit(lastScan); !canScan {
				if waitTime > 0 && waitTime <= 5*time.Second {
					select {
					case <-ctx.Done():
						return
					case <-time.After(waitTime):
					}
				} else {
					j.setActiveNetwork(cidr, gwName, false)
					h.store.SetNetworkScanning(cidr, false)
					summary.Status = "skipped"
					summary.Error = "rate limited, wait " + waitTime.Round(time.Second).String()
					j.addResult(summary, 0)
					h.store.AddCompletedNetwork(cidr)
					return
				}
			}

			sweepStarted := time.Now()
			// executeNetworkSweep applies its own per-network timeout.
			result, err := h.executeNetworkSweep(ctx, cidr)
			j.setActiveNetwork(cidr, gwName, false)
			h.store.SetNetworkScanning(cidr, false)

			if err != nil {
				// A cancelled job surfaces as a scan error, but it is not a failure.
				if ctx.Err() != nil {
					return
				}
				summary.Status = "failed"
				summary.Error = err.Error()
				h.store.SetNetworkScanError(cidr, err.Error())
				log.Printf("[scan] discovery sweep failed on %s via gateway %s: %v", cidr, gwName, err)
				_ = h.store.RecordScanHistory(cidr, false, err.Error(), sweepStarted, time.Since(sweepStarted).Seconds(), nil)
				j.addResult(summary, 0)
				h.store.AddCompletedNetwork(cidr)
				return
			}

			h.store.ClearNetworkScanError(cidr)
			summary.Status = "scanned"
			summary.DeviceCount = result.DeviceCount
			summary.Duration = result.Duration
			log.Printf("[scan] completed discovery sweep on %s via gateway %s (found %d devices in %.2fs)",
				cidr, gwName, result.DeviceCount, result.Duration)
			j.addResult(summary, result.DeviceCount)
			h.store.AddCompletedNetwork(cidr)

			var scanDevs []types.ScanDeviceRecord
			for _, d := range result.Devices {
				scanDevs = append(scanDevs, types.ScanDeviceRecord{
					IP:           d.IP,
					MAC:          d.MAC,
					Hostname:     d.Hostname,
					Vendor:       d.Vendor,
					ResponseTime: d.ResponseTime,
					OpenPorts:    d.OpenPorts,
				})
			}
			_ = h.store.RecordScanHistory(cidr, true, "", sweepStarted, result.Duration, scanDevs)

			activeIPsMu.Lock()
			var sweepIPs []string
			for _, d := range result.Devices {
				if d.IP != "" {
					activeIPsMap[d.IP] = true
					sweepIPs = append(sweepIPs, d.IP)
				}
			}
			activeIPsMu.Unlock()
			j.recordDiscoveredIPs(sweepIPs)

			// Stage 2 begins after discovery has covered every requested network, so
			// each result and progress indicator has one unambiguous network context.
			if j.mode == scanModeBoth && h.cfg.Scanning.PortScanRange != "" && !j.automatic {
				deepMu.Lock()
				deepTargets[cidr] = append(deepTargets[cidr], result.Devices...)
				deepMu.Unlock()
			}
		}(cidr, gwName, index)
	}
	stage1WG.Wait()

	if ctx.Err() != nil {
		j.finish("cancelled", "")
		return
	}

	if j.isNightlyDeep() && ctx.Err() == nil {
		j.runNightlyDeepScan(ctx, h)
		if ctx.Err() == context.DeadlineExceeded {
			j.finish("cancelled", "nightly deep scan stopped at the 06:00 Eastern cutoff")
			return
		}
	} else if len(deepTargets) > 0 && ctx.Err() == nil {
		j.runDeepQueueWithTiming(ctx, h, deepTargets, false)
	} else if ctx.Err() == nil {
		j.runNewDeviceDeepScan(ctx, h)
	}

	// Supplemental discovery, once for the whole job: IPv6 neighbors (an IPv6
	// subnet cannot be swept) and mDNS announcements. Both merge as secondary
	// sources so they enrich rather than overwrite. A cancelled job skips them.
	if ctx.Err() == nil {
		discoverIPv6 := h.discoverIPv6
		if discoverIPv6 == nil && h.scanner != nil {
			discoverIPv6 = h.scanner.DiscoverIPv6
		}
		if discoverIPv6 != nil {
			if ipv6 := discoverIPv6(ctx); len(ipv6) > 0 {
				if err := h.store.MergeIPv6Neighbors(ipv6); err == nil {
					var ips []string
					for _, d := range ipv6 {
						if d.IP != "" {
							activeIPsMap[d.IP] = true
							ips = append(ips, d.IP)
						}
					}
					j.recordDiscoveredIPs(ips)
					j.addResult(networkScanSummary{Network: "IPv6 neighbors", Status: "scanned", DeviceCount: len(ipv6), IsSupplemental: true})
				}
			}
		}
	}
	if ctx.Err() == nil {
		discoverMDNS := h.discoverMDNS
		if discoverMDNS == nil && h.scanner != nil {
			discoverMDNS = h.scanner.DiscoverMDNS
		}
		if discoverMDNS != nil {
			if mdns := discoverMDNS(ctx); len(mdns) > 0 {
				if err := h.store.MergeSupplemental(mdns); err == nil {
					var ips []string
					for _, d := range mdns {
						if d.IP != "" {
							activeIPsMap[d.IP] = true
							ips = append(ips, d.IP)
						}
					}
					j.recordDiscoveredIPs(ips)
					j.addResult(networkScanSummary{Network: "mDNS", Status: "scanned", DeviceCount: len(mdns), IsSupplemental: true})
				}
			}
		}
	}

	// Router DHCP and static mappings discovery
	if ctx.Err() == nil {
		var allLeases []types.Device
		var allReservations []types.Device
		var routerName string

		// Query OpenWrt routers if enabled
		fetchOpenWrtDHCP := h.fetchOpenWrtDHCP
		if fetchOpenWrtDHCP == nil {
			fetchOpenWrtDHCP = scanner.FetchOpenWrtDHCP
		}
		for _, wrt := range h.cfg.AllOpenWrts() {
			if !wrt.Enable {
				continue
			}
			leases, reservations, err := fetchOpenWrtDHCP(ctx, wrt)
			if err == nil {
				h.notifyRouterAPISuccess("OpenWrt", wrt.ID, wrt.Networks)
				allLeases = append(allLeases, leases...)
				allReservations = append(allReservations, reservations...)
				if routerName == "" {
					routerName = "OpenWrt"
				} else if !strings.Contains(routerName, "OpenWrt") {
					routerName += " & OpenWrt"
				}
			} else {
				h.notifyRouterAPIFailure("OpenWrt", wrt.ID, wrt.Networks, err)
				log.Printf("[scan] router OpenWrt (%s) DHCP fetch error: %v", wrt.ID, err)
				j.addResult(networkScanSummary{
					Network:        fmt.Sprintf("OpenWrt (%s) DHCP", wrt.ID),
					Status:         "failed",
					Error:          err.Error(),
					IsSupplemental: true,
				})
			}
		}

		// Query OPNsense if enabled
		if h.cfg.OPNsense.Enable {
			fetchOPNsenseDHCP := h.fetchOPNsenseDHCP
			if fetchOPNsenseDHCP == nil {
				fetchOPNsenseDHCP = scanner.FetchOPNsenseDHCP
			}
			leases, reservations, arpEntries, err := fetchOPNsenseDHCP(ctx, h.cfg.OPNsense)
			if err == nil {
				h.notifyRouterAPISuccess("OPNsense", "OPNsense", h.cfg.OPNsense.Networks)
				allLeases = append(allLeases, leases...)
				allReservations = append(allReservations, reservations...)
				if len(arpEntries) > 0 {
					_ = h.store.MergeSupplemental(arpEntries)
					var arpIPs []string
					for _, d := range arpEntries {
						if d.IP != "" {
							activeIPsMap[d.IP] = true
							arpIPs = append(arpIPs, d.IP)
						}
					}
					j.recordDiscoveredIPs(arpIPs)
				}
				if routerName == "" {
					routerName = "OPNsense"
				} else {
					routerName += " & OPNsense"
				}
			} else {
				h.notifyRouterAPIFailure("OPNsense", "OPNsense", h.cfg.OPNsense.Networks, err)
				log.Printf("[scan] router OPNsense DHCP fetch error: %v", err)
				j.addResult(networkScanSummary{
					Network:        "OPNsense DHCP",
					Status:         "failed",
					Error:          err.Error(),
					IsSupplemental: true,
				})
			}
		}

		if len(allLeases) > 0 || len(allReservations) > 0 {
			if err := h.store.MergeRouterDHCP(allLeases, allReservations); err == nil {
				total := len(allLeases) + len(allReservations)
				var dhcpIPs []string
				for _, d := range allLeases {
					if d.IP != "" {
						dhcpIPs = append(dhcpIPs, d.IP)
					}
				}
				for _, d := range allReservations {
					if d.IP != "" {
						dhcpIPs = append(dhcpIPs, d.IP)
					}
				}
				j.recordDiscoveredIPs(dhcpIPs)
				j.addResult(networkScanSummary{
					Network:        routerName + " DHCP",
					Status:         "scanned",
					DeviceCount:    total,
					IsSupplemental: true,
				})
			}
		}
	}

	// UniFi clients discovery
	if ctx.Err() == nil && h.cfg.UniFi.Enable {
		fetchUniFiClients := h.fetchUniFiClients
		if fetchUniFiClients == nil {
			fetchUniFiClients = scanner.FetchUniFiClients
		}
		unifiClients, err := fetchUniFiClients(ctx, h.cfg.UniFi)
		if err == nil {
			newDevs, seenDevs, mergeErr := h.store.MergeUniFiClients(unifiClients)
			if mergeErr != nil {
				log.Printf("[DEBUG] UniFi client merge error: %v", mergeErr)
			}
			var newIPs, seenIPs []string
			for _, d := range newDevs {
				if d.IP != "" {
					newIPs = append(newIPs, d.IP)
				}
			}
			for _, d := range seenDevs {
				if d.IP != "" {
					seenIPs = append(seenIPs, d.IP)
				}
			}
			if len(newIPs) > 0 || len(seenIPs) > 0 {
				j.accumulate(newIPs, seenIPs)
			}
			var unifiIPs []string
			for _, d := range unifiClients {
				if d.IP != "" {
					activeIPsMap[d.IP] = true
					unifiIPs = append(unifiIPs, d.IP)
				}
			}
			j.recordDiscoveredIPs(unifiIPs)
			j.addResult(networkScanSummary{
				Network:        "UniFi Controller",
				Status:         "scanned",
				DeviceCount:    len(unifiClients),
				IsSupplemental: true,
			})
		} else {
			log.Printf("UniFi client fetch error: %v", err)
		}
	}

	if ctx.Err() == nil && h.cfg.Switches.Enable {
		vlanByMAC := make(map[string]int)
		for _, device := range h.store.GetDevices() {
			if normMAC := storage.NormalizeMAC(device.MAC); normMAC != "" {
				vlanByMAC[normMAC] = device.VLAN
			}
		}
		seenSwitches := make(map[string]struct{}, len(h.cfg.Switches.Names))
		for _, name := range h.cfg.Switches.Names {
			switchCfg, ok := h.cfg.Switches.Configs[name]
			if !ok {
				continue
			}
			if _, seen := seenSwitches[switchCfg.ID]; seen {
				continue
			}
			seenSwitches[switchCfg.ID] = struct{}{}
			if err := switchCfg.Validate(); err != nil {
				log.Printf("Switch %s SNMP configuration invalid", switchCfg.ID)
				j.addResult(networkScanSummary{Network: switchCfg.ID + " SNMP", Status: "failed", Error: "SNMP configuration invalid", IsSupplemental: true})
				continue
			}
			connections, err := h.fetchSwitchConnections(ctx, switchCfg, vlanByMAC)
			if err != nil {
				// SNMP failures can include transport details. Keep user-visible
				// summaries and logs credential-safe.
				log.Printf("Switch %s SNMP poll failed", switchCfg.ID)
				j.addResult(networkScanSummary{Network: switchCfg.ID + " SNMP", Status: "failed", Error: "SNMP polling failed", IsSupplemental: true})
				continue
			}
			storageConnections := make([]storage.SwitchConnection, len(connections))
			for i, connection := range connections {
				storageConnections[i] = storage.SwitchConnection{
					MAC: connection.MAC, SwitchName: connection.SwitchName, SwitchHost: connection.SwitchHost,
					Port: connection.Port, VLAN: connection.VLAN, LinkState: connection.LinkState,
					LinkSpeed: connection.LinkSpeed, Duplex: connection.Duplex, PoEWatts: connection.PoEWatts,
					UpdatedAt: connection.UpdatedAt,
					InOctets:  connection.InOctets,
					OutOctets: connection.OutOctets,
					SingleMAC: connection.SingleMAC,
				}
			}
			if err := h.store.MergeSwitchConnections(storageConnections, switchCfg.ID); err != nil {
				log.Printf("Switch %s SNMP merge failed", switchCfg.ID)
				j.addResult(networkScanSummary{Network: switchCfg.ID + " SNMP", Status: "failed", Error: "SNMP result storage failed", IsSupplemental: true})
				continue
			}
			log.Printf("Switch %s SNMP resolved %d connections", switchCfg.ID, len(connections))
			j.addResult(networkScanSummary{Network: switchCfg.ID + " SNMP", Status: "scanned", DeviceCount: len(connections), IsSupplemental: true})
		}
	}

	if ctx.Err() == nil {
		var activeIPs []string
		for ip := range activeIPsMap {
			activeIPs = append(activeIPs, ip)
		}
		scanInterval := time.Duration(h.cfg.Scanning.ScanInterval) * time.Second
		allNetworks, _ := h.resolveScanTargets("all")
		cycleInterval := scanInterval
		if len(allNetworks) > 1 {
			cycleInterval = time.Duration(len(allNetworks)) * scanInterval
		}
		_, err := h.store.ProcessMissingDevices(j.networksCopy(), activeIPs, cycleInterval)
		if err != nil {
			log.Printf("[DEBUG] ProcessMissingDevices error: %v", err)
		}

		// Reconcile and unify any multi-IP or shared-MAC devices that were scanned across different subnets
		if dedupErr := h.store.DeduplicateMACs(); dedupErr != nil {
			log.Printf("[DEBUG] DeduplicateMACs error: %v", dedupErr)
		}

		// Dispatch deferred notifications using fully complete, enriched database entries
		j.dispatchDeferredNotifications(h)

		var hasFailure bool
		var firstErr string
		var scannedSubnets int
		j.mu.RLock()
		resultsCopy := append([]networkScanSummary(nil), j.results...)
		j.mu.RUnlock()
		for _, res := range resultsCopy {
			if !res.IsSupplemental {
				if res.Status == "failed" {
					hasFailure = true
					if firstErr == "" {
						firstErr = res.Error
					}
				} else if res.Status == "scanned" {
					scannedSubnets++
				}
			}
		}

		if hasFailure && scannedSubnets == 0 {
			j.finish("failed", firstErr)
		} else {
			j.finish("done", "")
		}
	} else {
		j.finish("cancelled", "")
	}
}

func (j *scanJob) isExcludedFromDeepScan(h *Handler, device types.Device) bool {
	if j.overrideExclusion {
		return false
	}
	scanMode := device.ScanMode
	if scanMode == "" && h != nil && h.store != nil {
		if mode, ok := h.store.ResolveActiveExclusion(device.IP, device.MAC); ok {
			scanMode = mode
		}
	}
	return scanMode == types.ScanModeSkipDeep || scanMode == types.ScanModeSkipAll
}

// runNewDeviceDeepScan immediately profiles only records created by this Stage
// 1 job. Known devices are left for manual or monthly deep scans.
func (j *scanJob) runNewDeviceDeepScan(ctx context.Context, h *Handler) {
	j.mu.RLock()
	newIPs := append([]string(nil), j.accumulatedNew...)
	networks := append([]string(nil), j.networks...)
	j.mu.RUnlock()
	if len(newIPs) == 0 {
		return
	}
	targets := make(map[string][]types.Device)
	for _, ip := range newIPs {
		device := h.store.GetDevice(ip)
		if device == nil || !device.IsOnline(time.Duration(h.cfg.Scanning.ScanInterval)*time.Second) {
			continue
		}
		if j.isExcludedFromDeepScan(h, *device) {
			name := device.Hostname
			if name == "" {
				name = "-"
			}
			log.Printf("[scan] skipping deep scan for %s (%s) due to scan exclusion preference", device.IP, name)
			continue
		}
		for _, network := range networks {
			_, cidr, err := net.ParseCIDR(network)
			if err == nil && cidr.Contains(net.ParseIP(ip)) {
				targets[network] = append(targets[network], *device)
				break
			}
		}
	}
	if len(targets) == 0 {
		return
	}
	// New-device probing is intentionally conservative even outside the nightly window.
	j.runDeepQueueWithTiming(ctx, h, targets, true)
}

func prioritizeDeepScanDevices(devices []types.Device) []types.Device {
	res := append([]types.Device(nil), devices...)
	sort.SliceStable(res, func(i, j int) bool {
		iZero := res[i].LastDeepScanAt.IsZero()
		jZero := res[j].LastDeepScanAt.IsZero()
		if iZero != jZero {
			return iZero // zero (never scanned) comes first
		}
		if !iZero && !jZero {
			if !res[i].LastDeepScanAt.Equal(res[j].LastDeepScanAt) {
				return res[i].LastDeepScanAt.Before(res[j].LastDeepScanAt)
			}
		}
		return res[i].IP < res[j].IP
	})
	return res
}

func (j *scanJob) runDeepQueue(ctx context.Context, h *Handler, targetsByNetwork map[string][]types.Device) {
	j.runDeepQueueWithTiming(ctx, h, targetsByNetwork, j.isNightlyDeep())
}

func (j *scanJob) runDeepQueueWithTiming(ctx context.Context, h *Handler, targetsByNetwork map[string][]types.Device, conservative bool) {
	networks := j.networksCopy()
	progress := make([]deepNetworkProgress, 0, len(networks))
	for _, network := range networks {
		if targets := targetsByNetwork[network]; len(targets) > 0 {
			progress = append(progress, deepNetworkProgress{Network: network, Total: len(targets)})
		}
	}
	if len(progress) == 0 {
		return
	}

	j.mu.Lock()
	j.portScanActive = true
	j.portScanStartedAt = time.Now()
	j.deepNetworkProgress = progress
	for _, network := range progress {
		j.portScanTotal += network.Total
	}
	j.mu.Unlock()

	// Group networks with targets by gateway
	gatewayOrder := make([]string, 0)
	subnetsByGateway := make(map[string][]string)
	for _, network := range networks {
		if len(targetsByNetwork[network]) == 0 {
			continue
		}
		gw := h.gatewayForTarget(network)
		if len(subnetsByGateway[gw]) == 0 {
			gatewayOrder = append(gatewayOrder, gw)
		}
		subnetsByGateway[gw] = append(subnetsByGateway[gw], network)
	}

	var gatewayWG sync.WaitGroup
	for _, gw := range gatewayOrder {
		subnets := subnetsByGateway[gw]
		gatewayWG.Add(1)
		go func(gwName string, netList []string) {
			defer gatewayWG.Done()
			// Process ONE subnet at a time for this gateway!
			for _, network := range netList {
				if ctx.Err() != nil {
					return
				}
				targets := targetsByNetwork[network]
				if len(targets) == 0 {
					continue
				}
				targets = prioritizeDeepScanDevices(targets)

				if len(j.deepDevices) == 1 {
					log.Printf("[scan] starting single-device service scan on %s via gateway %s", j.deepDevices[0].IP, gwName)
				} else {
					h.store.SetNetworkDeepScanning(network, true)
					h.store.SetNetworkScanning(network, true)
					log.Printf("[scan] starting service scan queue on %s via gateway %s (%d hosts)", network, gwName, len(targets))
				}

				subnetStarted := time.Now()
				var deepResultsMu sync.Mutex
				var scanDevs []types.ScanDeviceRecord
				var succeededCount, failedCount int
				var firstError string

				concurrency := 2
				if conservative || len(j.deepDevices) == 1 {
					concurrency = 1
				}

				hostChan := make(chan types.Device)
				var subnetWG sync.WaitGroup
				for range concurrency {
					subnetWG.Add(1)
					go func() {
						defer subnetWG.Done()
						for dev := range hostChan {
							if ctx.Err() != nil {
								return
							}
							ports, err := j.scanPortHostWithTiming(ctx, h, network, dev, conservative)
							dur := time.Since(subnetStarted).Seconds()
							deepResultsMu.Lock()
							if err != nil {
								failedCount++
								if firstError == "" {
									firstError = err.Error()
								}
								scanDevs = append(scanDevs, types.ScanDeviceRecord{
									IP:           dev.IP,
									MAC:          dev.MAC,
									Hostname:     dev.Hostname,
									Vendor:       dev.Vendor,
									Status:       "failed: " + err.Error(),
									ResponseTime: &dur,
								})
							} else {
								succeededCount++
								scanDevs = append(scanDevs, types.ScanDeviceRecord{
									IP:           dev.IP,
									MAC:          dev.MAC,
									Hostname:     dev.Hostname,
									Vendor:       dev.Vendor,
									Status:       "scanned",
									ResponseTime: &dur,
									OpenPorts:    ports,
								})
							}
							deepResultsMu.Unlock()
						}
					}()
				}

				for _, dev := range targets {
					if ctx.Err() != nil {
						break
					}
					hostChan <- dev
				}
				close(hostChan)
				subnetWG.Wait()

				deepDur := time.Since(subnetStarted).Seconds()
				status := "success"
				errSummary := ""
				if ctx.Err() != nil {
					status = "failed"
					errSummary = "scan cancelled"
				} else if failedCount > 0 && succeededCount == 0 {
					status = "failed"
					errSummary = firstError
				} else if failedCount > 0 && succeededCount > 0 {
					status = "warning"
					errSummary = fmt.Sprintf("%d of %d host service scans failed: %s", failedCount, len(targets), firstError)
				}

				if len(j.deepDevices) == 1 {
					_ = h.store.RecordScanHistoryWithDetails(network, "deep", status, errSummary, subnetStarted, deepDur, scanDevs)
					log.Printf("[scan] completed single-device service scan on %s via gateway %s", j.deepDevices[0].IP, gwName)
				} else {
					h.store.SetNetworkDeepScanning(network, false)
					h.store.SetNetworkScanning(network, false)
					h.store.AddCompletedNetwork(network)
					_ = h.store.RecordScanHistoryWithDetails(network, "deep", status, errSummary, subnetStarted, deepDur, scanDevs)
					log.Printf("[scan] completed service scan queue on %s via gateway %s", network, gwName)
				}
			}
		}(gw, subnets)
	}
	gatewayWG.Wait()

	if len(j.deepDevices) != 1 {
		h.store.ClearDeepScanningNetworks()
		h.store.ClearScanningNetworks()
	}

	j.mu.Lock()
	j.portScanActive = false
	j.mu.Unlock()
}

// runNightlyDeepScan builds one shuffled all-network queue. It is separate from
// Stage 1 so staggering discovery does not exclude later networks from Stage 2.
func (j *scanJob) runNightlyDeepScan(ctx context.Context, h *Handler) {
	devices := h.store.GetDevices()
	networks := append([]string(nil), j.deepNetworks...)
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	rng.Shuffle(len(networks), func(i, k int) { networks[i], networks[k] = networks[k], networks[i] })
	targetsByNetwork := make(map[string][]types.Device, len(networks))
	for _, cidr := range networks {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		for _, device := range devices {
			ip := net.ParseIP(device.IP)
			isEligiblePresence := !device.LastSeen.IsZero() && time.Since(device.LastSeen) <= 24*time.Hour
			isEligibleAge := device.LastDeepScanAt.IsZero() || time.Since(device.LastDeepScanAt) >= 30*24*time.Hour
			if ip != nil && network.Contains(ip) && isEligiblePresence && isEligibleAge {
				if j.isExcludedFromDeepScan(h, *device) {
					name := device.Hostname
					if name == "" {
						name = "-"
					}
					log.Printf("[scan] skipping deep scan for %s (%s) due to scan exclusion preference", device.IP, name)
					continue
				}
				targetsByNetwork[cidr] = append(targetsByNetwork[cidr], *device)
			}
		}
		rng.Shuffle(len(targetsByNetwork[cidr]), func(i, k int) {
			targetsByNetwork[cidr][i], targetsByNetwork[cidr][k] = targetsByNetwork[cidr][k], targetsByNetwork[cidr][i]
		})
	}
	j.mu.Lock()
	j.networks = networks
	j.mu.Unlock()
	j.runDeepQueueWithTiming(ctx, h, targetsByNetwork, true)
	if ctx.Err() == context.DeadlineExceeded {
		j.notifyNightlyDeepCutoff(h)
	}
}

func (j *scanJob) notifyNightlyDeepCutoff(h *Handler) {
	j.mu.RLock()
	progress := append([]deepNetworkProgress(nil), j.deepNetworkProgress...)
	j.mu.RUnlock()
	for _, network := range progress {
		skipped := network.Total - network.Complete
		if skipped <= 0 {
			continue
		}
		conf, err := h.store.GetNetworkNotification(network.Network)
		if err != nil || conf == nil || !conf.Enabled || conf.SlackWebhook == "" {
			continue
		}
		name := network.Network
		if configured, ok := h.cfg.Scanning.NetworkNames[network.Network]; ok {
			name = configured
		}
		message := notification.FormatDeepScanCutoffSlackMessage(name, network.Network, network.Complete, skipped)
		if err := h.sendSlackNotification(conf.SlackWebhook, message); err != nil {
			log.Printf("Nightly deep scan cutoff notification failed for %s: %v", network.Network, err)
		}
	}
}

// runDeepScan probes currently online inventory records without rediscovering
// the network. This gives users an explicit Stage 2-only operation.
func (j *scanJob) runDeepScan(ctx context.Context, h *Handler) {
	networks := j.networksCopy()
	if len(j.deepDevices) > 0 {
		targets := make(map[string][]types.Device)
		for _, device := range j.deepDevices {
			if j.isExcludedFromDeepScan(h, device) {
				name := device.Hostname
				if name == "" {
					name = "-"
				}
				log.Printf("[scan] skipping deep scan for %s (%s) due to scan exclusion preference", device.IP, name)
				continue
			}
			cidr := findSubnetForIP(device.IP, networks)
			if cidr != "" {
				targets[cidr] = append(targets[cidr], device)
			}
		}
		j.runDeepQueueWithTiming(ctx, h, targets, j.isNightlyDeep())
		return
	}
	devices := h.store.GetDevices()
	interval := time.Duration(h.cfg.Scanning.ScanInterval) * time.Second
	targetsByNetwork := make(map[string][]types.Device)
	for _, cidr := range networks {
		if ctx.Err() != nil {
			return
		}
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			j.addResult(networkScanSummary{Network: cidr, Status: "failed", Error: err.Error()}, 0)
			continue
		}
		var targets []types.Device
		for _, device := range devices {
			ip := net.ParseIP(device.IP)
			if ip != nil && network.Contains(ip) && device.IsOnline(interval) {
				if j.isExcludedFromDeepScan(h, *device) {
					name := device.Hostname
					if name == "" {
						name = "-"
					}
					log.Printf("[scan] skipping deep scan for %s (%s) due to scan exclusion preference", device.IP, name)
					continue
				}
				targets = append(targets, *device)
			}
		}
		targetsByNetwork[cidr] = targets
	}
	j.runDeepQueueWithTiming(ctx, h, targetsByNetwork, j.isNightlyDeep())
	for i, cidr := range networks {
		targets := targetsByNetwork[cidr]
		j.beginNetwork(cidr, i+1, 0)
		j.addResult(networkScanSummary{Network: cidr, Status: "scanned", DeviceCount: len(targets)}, len(targets))
	}
}

// beginNetwork records that the job has started scanning a network.
func (j *scanJob) beginNetwork(cidr string, index int, estimate float64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.currentNetwork = cidr
	if index > j.networkIndex {
		j.networkIndex = index
	}
	now := time.Now()
	j.networkStartedAt = now
	j.estimatedSeconds = estimate
	if j.networkTimings == nil {
		j.networkTimings = make(map[string]networkTiming)
	}
	j.networkTimings[cidr] = networkTiming{
		startedAt:        now,
		estimatedSeconds: estimate,
	}
}

// recordDiscoveredIPs records newly discovered active IPs and updates unique device count.
func (j *scanJob) recordDiscoveredIPs(ips []string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.discoveredIPs == nil {
		j.discoveredIPs = make(map[string]bool)
	}
	for _, ip := range ips {
		if ip != "" {
			j.discoveredIPs[ip] = true
		}
	}
	j.deviceCount = len(j.discoveredIPs)
}

// addResult records the outcome of one network.
func (j *scanJob) addResult(summary networkScanSummary, devices ...int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.results = append(j.results, summary)
	if len(j.discoveredIPs) > 0 {
		j.deviceCount = len(j.discoveredIPs)
	} else if len(devices) > 0 && devices[0] > 0 {
		j.deviceCount += devices[0]
	}
}

func (j *scanJob) setActiveNetwork(cidr, gw string, active bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.activeNetworks == nil {
		j.activeNetworks = make(map[string]string)
	}
	if active {
		j.activeNetworks[cidr] = gw
		j.currentNetwork = cidr
	} else {
		delete(j.activeNetworks, cidr)
		if j.currentNetwork == cidr {
			j.currentNetwork = ""
			for n := range j.activeNetworks {
				j.currentNetwork = n
				break
			}
		}
	}
}

// finish marks the job as no longer running.
func (j *scanJob) finish(status, err string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.status = status
	j.err = err
	j.currentNetwork = ""
	j.activeNetworks = make(map[string]string)
}

// isRunning reports whether the job is still in progress.
func (j *scanJob) isRunning() bool {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.status == "running"
}

// adopt marks a running job as user-initiated. When someone clicks Scan while
// the background scanner is mid-scan, the manual request attaches to that scan
// (rather than being rejected) and adopts it so the progress overlay follows it
// to completion instead of treating it as a silent automatic scan.
func (j *scanJob) adopt() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.automatic = false
}

// StartBackgroundScanner rotates through detected networks, waiting for one
// automatic scan to complete and then spacing the next one by interval. This
// prevents an all-network sweep from concentrating its connection state at once.
func (h *Handler) StartBackgroundScanner(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}

	runCtx, cancel := h.bgContext(ctx)
	h.bgWG.Add(1)
	go func() {
		defer h.bgWG.Done()
		defer cancel()

		startup := time.NewTimer(5 * time.Second)
		defer startup.Stop()
		select {
		case <-runCtx.Done():
			return
		case <-startup.C:
		}

		for {
			if !h.store.ContinuousScanEnabled(h.cfg.Scanning.ContinuousScan) {
				if !waitForBackgroundScan(runCtx, nil, interval) {
					return
				}
				continue
			}

			networks, err := h.resolveScanTargets("all")
			if err != nil || len(networks) == 0 {
				if !waitForBackgroundScan(runCtx, nil, interval) {
					return
				}
				continue
			}

			job := h.startBackgroundNetworks(networks, networks)
			wasNightlyDeep := job != nil && job.isNightlyDeep()
			if job != nil && !waitForBackgroundScan(runCtx, job.done, interval) {
				return
			}
			if job == nil && !waitForBackgroundScan(runCtx, nil, interval) {
				return
			}
			if wasNightlyDeep {
				// The overnight deep scan window has ended. Run an immediate Stage 1
				// discovery sweep across all networks so device presence is fully refreshed.
				allNetworks, err := h.resolveScanTargets("all")
				if err == nil && len(allNetworks) > 0 {
					h.jobMu.Lock()
					if h.job == nil || !h.job.isRunning() {
						sweepJob := h.startScanJob(allNetworks, true, scanModeQuick)
						h.jobMu.Unlock()
						if sweepJob != nil {
							_ = waitForBackgroundScan(runCtx, sweepJob.done, 0)
						}
					} else {
						h.jobMu.Unlock()
					}
				}
			}
		}
	}()
}

func (h *Handler) claimNightlyDeepDeadline() (time.Time, bool) {
	if !h.cfg.Scanning.EnablePortScan || h.cfg.Scanning.PortScanRange == "" {
		return time.Time{}, false
	}
	h.nightlyMu.Lock()
	defer h.nightlyMu.Unlock()

	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		loc = time.UTC
	}
	nowFn := h.now
	if nowFn == nil {
		nowFn = time.Now
	}
	nowET := nowFn().In(loc)
	if nowET.Hour() != 3 {
		return time.Time{}, false
	}
	date := nowET.Format("2006-01-02")
	last, _ := h.store.GetSetting("last_deep_scan_date")
	if last == date {
		return time.Time{}, false
	}
	if err := h.store.SetSetting("last_deep_scan_date", date); err != nil {
		return time.Time{}, false
	}
	return time.Date(nowET.Year(), nowET.Month(), nowET.Day(), 6, 0, 0, 0, loc), true
}

func (h *Handler) startBackgroundNetworks(selectedNetworks []string, allNetworks []string) *scanJob {
	h.jobMu.Lock()
	defer h.jobMu.Unlock()

	if h.job != nil && h.job.isRunning() {
		return nil
	}
	var deadline time.Time
	var deepNetworks []string
	if d, ok := h.claimNightlyDeepDeadline(); ok {
		deadline = d
		deepNetworks = append([]string(nil), allNetworks...)
	}
	h.job = h.startScanJobWithDeadline(selectedNetworks, true, scanModeBoth, deadline, deepNetworks, nil)
	return h.job
}

func (h *Handler) startBackgroundNetwork(network string, allNetworks []string) *scanJob {
	return h.startBackgroundNetworks([]string{network}, allNetworks)
}

// runBackgroundScan preserves the immediate refresh when continuous scanning is
// enabled from the UI, sweeping all networks.
func (h *Handler) runBackgroundScan() {
	if !h.store.ContinuousScanEnabled(h.cfg.Scanning.ContinuousScan) {
		return
	}
	networks, err := h.resolveScanTargets("all")
	if err != nil || len(networks) == 0 {
		return
	}
	h.startBackgroundNetworks(networks, networks)
}

// selectOldestScannedNetworksPerGateway returns the single oldest scanned network for each gateway.
// If multiple gateways are configured, each gateway gets one network to scan in parallel.
func selectOldestScannedNetworksPerGateway(h *Handler, networks []string) []string {
	if len(networks) == 0 {
		return nil
	}
	gatewayOrder := make([]string, 0)
	subnetsByGateway := make(map[string][]string)
	for _, cidr := range networks {
		gw := h.gatewayForTarget(cidr)
		if len(subnetsByGateway[gw]) == 0 {
			gatewayOrder = append(gatewayOrder, gw)
		}
		subnetsByGateway[gw] = append(subnetsByGateway[gw], cidr)
	}

	var selected []string
	for _, gw := range gatewayOrder {
		if net, ok := selectOldestScannedNetwork(h.store, subnetsByGateway[gw]); ok {
			selected = append(selected, net)
		}
	}
	return selected
}

func selectOldestScannedNetwork(store *storage.Storage, networks []string) (string, bool) {
	if len(networks) == 0 {
		return "", false
	}
	oldestNet := networks[0]
	oldestTime := store.GetLastScan(oldestNet)

	for _, n := range networks[1:] {
		t := store.GetLastScan(n)
		if t.IsZero() {
			return n, true
		}
		if oldestTime.IsZero() || t.Before(oldestTime) {
			oldestNet = n
			oldestTime = t
		}
	}
	return oldestNet, true
}

func waitForBackgroundScan(ctx context.Context, done <-chan struct{}, delay time.Duration) bool {
	if done != nil {
		select {
		case <-ctx.Done():
			return false
		case <-done:
		}
	}
	if delay <= 0 {
		return true
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (j *scanJob) scanPortHost(ctx context.Context, h *Handler, network string, device types.Device) ([]int, error) {
	return j.scanPortHostWithTiming(ctx, h, network, device, j.isNightlyDeep())
}

func (j *scanJob) scanPortHostWithTiming(ctx context.Context, h *Handler, network string, device types.Device, conservative bool) ([]int, error) {
	if j.isExcludedFromDeepScan(h, device) {
		name := device.Hostname
		if name == "" {
			name = "-"
		}
		log.Printf("[scan] skipping deep scan for %s (%s) due to scan exclusion preference", device.IP, name)
		j.mu.Lock()
		j.portScanComplete++
		for i := range j.deepNetworkProgress {
			if j.deepNetworkProgress[i].Network == network {
				j.deepNetworkProgress[i].Complete++
				if j.deepNetworkProgress[i].Complete >= j.deepNetworkProgress[i].Total && len(j.deepDevices) != 1 {
					h.store.AddCompletedNetwork(network)
				}
				break
			}
		}
		j.mu.Unlock()
		return nil, nil
	}

	j.mu.Lock()
	for i := range j.deepNetworkProgress {
		if j.deepNetworkProgress[i].Network == network {
			j.deepNetworkProgress[i].Active++
			break
		}
	}
	j.mu.Unlock()

	gwName := h.gatewayForTarget(network)
	start := time.Now()
	name := device.Hostname
	if name == "" {
		name = "-"
	}
	log.Printf("[scan] starting service scan on %s (%s) via gateway %s", device.IP, name, gwName)

	ports, sshPorts, services, osName, osVersion, osFamily, err := h.scanner.ScanHostPortsWithTiming(ctx, device.IP, h.cfg.Scanning.PortScanRange, conservative)
	dur := time.Since(start).Seconds()
	if err != nil {
		log.Printf("[scan] service scan failed for %s via gateway %s: %v (%.2fs)", device.IP, gwName, err, dur)
	} else {
		log.Printf("[scan] completed service scan for %s via gateway %s (found %d ports in %.2fs)", device.IP, gwName, len(ports), dur)
		// Fetch current device from store to preserve customized fields
		current := h.store.GetDevice(device.IP)
		if current == nil {
			current = &device
		}
		current.OpenPorts = ports
		current.OpenServices = services
		current.DetectedSSHPort = 0
		if len(sshPorts) > 0 {
			current.DetectedSSHPort = sshPorts[0]
		}
		if osName != "" {
			current.OS = osName
		}
		if osVersion != "" {
			current.OSVersion = osVersion
		}
		if osFamily != "" {
			current.OSFamily = osFamily
		}
		current.LastSeen = time.Now()

		// Enrich device with open ports (re-classifies types and finds web servers)
		tempDevices := []types.Device{*current}
		enrichWithServices := h.enrichWithServices
		if enrichWithServices == nil {
			enrichWithServices = scanner.EnrichWithServices
		}
		enrichWithServices(ctx, tempDevices)
		*current = tempDevices[0]
		current.Probed = true

		// Save back to database
		_ = h.store.UpdateDevice(current)
		_ = h.store.UpdateOpenPorts(current.IP, ports, services)
	}

	// Increment completion count
	j.mu.Lock()
	j.portScanComplete++
	for i := range j.deepNetworkProgress {
		if j.deepNetworkProgress[i].Network == network {
			j.deepNetworkProgress[i].Active--
			j.deepNetworkProgress[i].Complete++
			if j.deepNetworkProgress[i].Complete >= j.deepNetworkProgress[i].Total && len(j.deepDevices) != 1 {
				h.store.AddCompletedNetwork(network)
			}
			break
		}
	}
	j.lastPortScanHost = scanHostResult{IP: device.IP, Hostname: device.Hostname, Network: network, OpenPorts: ports}
	if err != nil {
		j.lastPortScanHost.Error = err.Error()
	}
	j.mu.Unlock()
	return ports, err
}

// StartBackgroundCleanup runs a daily task to delete history older than a year.
func (h *Handler) StartBackgroundCleanup(ctx context.Context) {
	runCtx, cancel := h.bgContext(ctx)
	h.bgWG.Add(1)
	go func() {
		defer h.bgWG.Done()
		defer cancel()

		// Run cleanup shortly after startup
		startup := time.NewTimer(30 * time.Second)
		defer startup.Stop()
		select {
		case <-runCtx.Done():
			return
		case <-startup.C:
		}
		h.runCleanup()

		// Run every 24 hours
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				h.runCleanup()
			}
		}
	}()
}

func (h *Handler) runCleanup() {
	oneYearAgo := time.Now().AddDate(-1, 0, 0)
	deleted, err := h.store.PruneOldHistory(oneYearAgo)
	if err != nil {
		log.Printf("[CLEANUP] Failed to prune old history: %v", err)
	} else if deleted > 0 {
		log.Printf("[CLEANUP] Pruned %d records older than a year", deleted)
	}
}

// accumulate appends discovered new and seen device IPs to the scan job
func (j *scanJob) accumulate(newIPs, seenIPs []string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.accumulatedNew = append(j.accumulatedNew, newIPs...)
	j.accumulatedSeen = append(j.accumulatedSeen, seenIPs...)
}

// dispatchDeferredNotifications pulls complete, enriched rows from SQLite and sends the Slack reports
func (j *scanJob) dispatchDeferredNotifications(h *Handler) {
	j.mu.Lock()
	newIPs := append([]string(nil), j.accumulatedNew...)
	seenIPs := append([]string(nil), j.accumulatedSeen...)
	startedAt := j.startedAt
	networks := append([]string(nil), j.networks...)
	j.mu.Unlock()

	if len(newIPs) == 0 && len(seenIPs) == 0 {
		return
	}

	newByNetwork := make(map[string][]types.Device)
	seenByNetwork := make(map[string][]types.Device)

	// Pull fully complete, enriched models from storage
	for _, ip := range newIPs {
		d := h.store.GetDevice(ip)
		if d != nil {
			// If d was first seen well before this job started (or has multiple attachments), it is an existing device!
			if !d.FirstSeen.IsZero() && d.FirstSeen.Before(startedAt) {
				continue
			}
			cidr := findSubnetForIP(d.IP, networks)
			if cidr != "" {
				newByNetwork[cidr] = append(newByNetwork[cidr], *d)
			}
		}
	}

	for _, ip := range seenIPs {
		d := h.store.GetDevice(ip)
		if d != nil {
			cidr := findSubnetForIP(d.IP, networks)
			if cidr != "" {
				seenByNetwork[cidr] = append(seenByNetwork[cidr], *d)
			}
		}
	}

	// Dispatch consolidated notifications for each subnet
	for _, cidr := range networks {
		news := newByNetwork[cidr]
		seens := seenByNetwork[cidr]
		if len(news) > 0 || len(seens) > 0 {
			h.dispatchNotifications(cidr, news, seens)
		}
	}
}

// findSubnetForIP returns the network CIDR block that contains the given IP
func findSubnetForIP(ipStr string, subnets []string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}
	for _, subnetStr := range subnets {
		_, subnet, err := net.ParseCIDR(subnetStr)
		if err == nil && subnet.Contains(ip) {
			return subnetStr
		}
	}
	return ""
}
