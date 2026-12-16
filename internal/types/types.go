// Package types defines the core domain types for LAN Orangutan
package types

import (
	"fmt"
	"strings"
	"time"
)

// OpenService describes an open TCP port identified by a deep Nmap scan.
type OpenService struct {
	Port    int    `json:"port"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// IPAttachment represents a network attachment (IP and its associated network name)
type IPAttachment struct {
	IP           string    `json:"ip"`
	NetworkName  string    `json:"network_name,omitempty"`
	LastSeen     time.Time `json:"last_seen,omitempty"`
	MissedSweeps int       `json:"missed_sweeps,omitempty"`
	IsActive     bool      `json:"is_active,omitempty"`
}

// DeviceMoveEvent records a device relocating between IP addresses / networks
type DeviceMoveEvent struct {
	MAC            string    `json:"mac"`
	Hostname       string    `json:"hostname"`
	Label          string    `json:"label"`
	OldIP          string    `json:"old_ip"`
	OldNetworkName string    `json:"old_network_name"`
	NewIP          string    `json:"new_ip"`
	NewNetworkName string    `json:"new_network_name"`
	MovedAt        time.Time `json:"moved_at"`
}

// IPToLong converts an IPv4 address to a sortable integer
func IPToLong(ip string) int64 {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return 0x7FFFFFFFFFFFFFFF
	}
	var result int64
	for i, p := range parts {
		if p == "" || len(p) > 3 {
			return 0x7FFFFFFFFFFFFFFF
		}
		var n int
		for _, c := range p {
			if c < '0' || c > '9' {
				return 0x7FFFFFFFFFFFFFFF
			}
			n = n*10 + int(c-'0')
		}
		if n > 255 {
			return 0x7FFFFFFFFFFFFFFF
		}
		result |= int64(n) << (24 - 8*i)
	}
	return result
}

// LowestIP returns the lowest numerical IP among active attachments in d.IPs (or d.IP if empty)
func (d *Device) LowestIP() string {
	best := d.IP
	bestLong := IPToLong(best)
	for _, att := range d.IPs {
		if att.IP != "" {
			l := IPToLong(att.IP)
			if best == "" || l < bestLong {
				best = att.IP
				bestLong = l
			}
		}
	}
	return best
}

// MostActiveIP returns the IP with the most recent LastSeen (falling back to LowestIP)
func (d *Device) MostActiveIP() string {
	var bestIP string
	var bestTime time.Time
	for _, att := range d.IPs {
		if att.IP != "" && att.IsActive {
			if bestIP == "" || att.LastSeen.After(bestTime) {
				bestIP = att.IP
				bestTime = att.LastSeen
			}
		}
	}
	if bestIP != "" {
		return bestIP
	}
	for _, att := range d.IPs {
		if att.IP != "" {
			if bestIP == "" || att.LastSeen.After(bestTime) {
				bestIP = att.IP
				bestTime = att.LastSeen
			}
		}
	}
	if bestIP != "" {
		return bestIP
	}
	return d.LowestIP()
}

// Device represents a discovered network device
type Device struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Hostname string `json:"hostname"`
	Vendor   string `json:"vendor"`
	// IPs lists all active IP attachments for this device (including VIPs, secondary IPs, and multi-network interfaces)
	IPs []IPAttachment `json:"ips,omitempty"`
	// Type is the inferred device kind (Phone, Printer, TV, and so on), or ""
	// when it could not be determined. It is derived at scan time from the
	// vendor, the hostname and, when service detection is on, the open ports.
	Type string `json:"type,omitempty"`
	// WebUI is true when the device answered on a common web port during an
	// opt-in service probe, meaning it likely serves a dashboard or admin page.
	// Always false when service detection is off.
	WebUI bool `json:"web_ui,omitempty"`
	// Risks lists security concerns found during an opt-in service probe, such as
	// an exposed unencrypted service. Empty when nothing notable was found or the
	// probe is off.
	Risks           []string      `json:"risks,omitempty"`
	Label           string        `json:"label"`
	Notes           string        `json:"notes"`
	Group           string        `json:"group"`
	ScanMode        string        `json:"scan_mode,omitempty"`
	CustomHostname  string        `json:"custom_hostname,omitempty"`
	CustomWebURL    string        `json:"custom_web_url,omitempty"`
	CustomType      string        `json:"custom_type,omitempty"`
	WebPort         int           `json:"web_port,omitempty"`
	WebScheme       string        `json:"web_scheme,omitempty"`
	Probed          bool          `json:"probed,omitempty"`
	Assignment      string        `json:"assignment,omitempty"`
	OpenPorts       []int         `json:"-"`
	OpenServices    []OpenService `json:"open_services,omitempty"`
	DetectedSSHPort int           `json:"detected_ssh_port,omitempty"`
	SSHOverride     string        `json:"ssh_override,omitempty"`
	SSHOverridePort int           `json:"ssh_override_port,omitempty"`
	OS              string        `json:"os,omitempty"`
	OSVersion       string        `json:"os_version,omitempty"`
	OSFamily        string        `json:"os_family,omitempty"`
	CustomOS        string        `json:"custom_os,omitempty"`
	CustomOSVersion string        `json:"custom_os_version,omitempty"`
	CustomOSFamily  string        `json:"custom_os_family,omitempty"`
	NetworkName     string        `json:"network_name,omitempty"`
	FirstSeen       time.Time     `json:"first_seen"`
	LastSeen        time.Time     `json:"last_seen"`
	LastDeepScanAt  time.Time     `json:"last_deep_scan_at,omitempty"`
	ResponseTime    *float64      `json:"response_time,omitempty"`

	// AddressHistory lists earlier IPs this device (matched by its MAC) was seen
	// at, oldest first. Empty for a device that has never changed address.
	AddressHistory []AddressChange `json:"address_history,omitempty"`

	// LinkedMAC specifies the parent MAC address this device is linked (aliased) to.
	LinkedMAC string `json:"linked_mac,omitempty"`

	// NotifyOnSeen specifies if a Slack notification should be sent each time the device comes online.
	NotifyOnSeen bool `json:"notify_on_seen"`

	// AnsibleManaged specifies whether this host is managed by Ansible.
	AnsibleManaged bool `json:"ansible_managed"`

	// LinkedChildren lists the display labels of child devices linked to this device.
	LinkedChildren []string `json:"linked_children,omitempty"`

	// LinkedChildrenDetails stores structured details about each linked child device.
	LinkedChildrenDetails []LinkedChild `json:"linked_children_details,omitempty"`

	// UniFi wireless telemetry
	SSID              string `json:"ssid,omitempty"`
	APName            string `json:"ap_name,omitempty"`
	RadioBand         string `json:"radio_band,omitempty"`
	Channel           int    `json:"channel,omitempty"`
	WiFiStandard      string `json:"wifi_standard,omitempty"`
	Signal            int    `json:"signal,omitempty"`
	SignalQuality     int    `json:"signal_quality,omitempty"`
	RxRate            int    `json:"rx_rate,omitempty"`
	TxRate            int    `json:"tx_rate,omitempty"`
	RxBytes           int64  `json:"rx_bytes,omitempty"`
	TxBytes           int64  `json:"tx_bytes,omitempty"`
	AssociationUptime int64  `json:"association_uptime,omitempty"`
	UniFiModel        string `json:"unifi_model,omitempty"`
	UniFiName         string `json:"unifi_name,omitempty"`
	VLAN              int    `json:"vlan,omitempty"`

	// Extended router fields
	RouterSource    string    `json:"router_source,omitempty"`
	RouterInterface string    `json:"router_interface,omitempty"`
	LeaseExpires    time.Time `json:"lease_expires,omitempty"`
	LeaseLifetime   int       `json:"lease_lifetime,omitempty"`
	RouterNotes     string    `json:"router_notes,omitempty"`

	// Switch connection telemetry
	SwitchName      string    `json:"switch_name,omitempty"`
	SwitchHost      string    `json:"switch_host,omitempty"`
	SwitchPort      string    `json:"switch_port,omitempty"`
	SwitchVLAN      int       `json:"switch_vlan,omitempty"`
	SwitchLinkState string    `json:"switch_link_state,omitempty"`
	SwitchLinkSpeed int       `json:"switch_link_speed,omitempty"`
	SwitchDuplex    string    `json:"switch_duplex,omitempty"`
	SwitchPoEWatts  *float64  `json:"switch_poe_watts,omitempty"`
	SwitchUpdatedAt time.Time `json:"switch_updated_at,omitempty"`

	// Traffic telemetry
	TrafficSource string `json:"traffic_source,omitempty"`
	RxRateBps     int64  `json:"rx_rate_bps,omitempty"`
	TxRateBps     int64  `json:"tx_rate_bps,omitempty"`

	// WAN / Routed throughput (OPNsense NetFlow / Gateway)
	WanRxRateBps int64 `json:"wan_rx_rate_bps,omitempty"`
	WanTxRateBps int64 `json:"wan_tx_rate_bps,omitempty"`
	WanRxBytes   int64 `json:"wan_rx_bytes,omitempty"`
	WanTxBytes   int64 `json:"wan_tx_bytes,omitempty"`
}

const (
	ScanModeNormal    = ""
	ScanModeSkipDeep  = "skip_deep"
	ScanModeSkipQuick = "skip_quick"
	ScanModeSkipAll   = "skip_all"
)

// ScanExclusion represents a configured scan exclusion rule.
type ScanExclusion struct {
	ID         int       `json:"id"`
	Target     string    `json:"target"`
	TargetType string    `json:"target_type"`
	MAC        string    `json:"mac,omitempty"`
	ScanMode   string    `json:"scan_mode"`
	Notes      string    `json:"notes"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

const (
	SSHOverrideAuto        = ""
	SSHOverrideAvailable   = "available"
	SSHOverrideUnavailable = "unavailable"
)

// EffectiveSSH returns the SSH availability and port after applying a manual
// override, if one exists, to the scanner-detected service.
func (d Device) EffectiveSSH() (int, bool) {
	switch d.SSHOverride {
	case SSHOverrideAvailable:
		return d.SSHOverridePort, d.SSHOverridePort > 0
	case SSHOverrideUnavailable:
		return 0, false
	default:
		return d.DetectedSSHPort, d.DetectedSSHPort > 0
	}
}

// LinkedChild represents brief state details of a linked child device
type LinkedChild struct {
	IP          string `json:"ip"`
	MAC         string `json:"mac"`
	Hostname    string `json:"hostname"`
	NetworkName string `json:"network_name"`
	IsOnline    bool   `json:"is_online"`
}

// AddressChange records an IP a device was previously seen at, and when it moved
// away from it, so the dashboard can show that a device has changed address.
type AddressChange struct {
	IP        string    `json:"ip"`
	ChangedAt time.Time `json:"changed_at"`
}

// IsOnline returns true if the device was seen within the last 3 scan intervals (or 1 hour default)
func (d *Device) IsOnline(scanIntervals ...time.Duration) bool {
	interval := time.Hour
	if len(scanIntervals) > 0 && scanIntervals[0] > 0 {
		interval = 3 * scanIntervals[0]
	}
	return time.Since(d.LastSeen) < interval
}

// IsRecent returns true through two scan intervals. Automatic scans can be
// staggered across networks, so one complete interval is not enough time before
// a device should be shown as stale.
func (d *Device) IsRecent(scanIntervals ...time.Duration) bool {
	interval := 5 * time.Minute
	if len(scanIntervals) > 0 && scanIntervals[0] > 0 {
		interval = scanIntervals[0]
	}
	return time.Since(d.LastSeen) < 2*interval
}

// Network represents a detected network interface
type Network struct {
	CIDR         string `json:"cidr"`
	Interface    string `json:"interface"`
	FriendlyName string `json:"friendly_name"`
	IP           string `json:"ip"`
	IsTailscale  bool   `json:"is_tailscale"`
	IsWireless   bool   `json:"is_wireless"`
}

// ScanState holds the last scan time for rate limiting
type ScanState struct {
	LastScan map[string]time.Time `json:"last_scan"`
	// LastDuration records how long the previous scan of each network took,
	// in seconds, so the UI can estimate progress for subsequent scans.
	LastDuration map[string]float64 `json:"last_duration,omitempty"`
	// ContinuousScan is a runtime override for background scanning, set from the
	// UI. nil means "use the configured default"; a set value wins over config
	// so the user's choice survives a restart.
	ContinuousScan *bool `json:"continuous_scan,omitempty"`
}

// ScanResult represents the outcome of a network scan
type ScanResult struct {
	Success     bool      `json:"success"`
	Error       string    `json:"error,omitempty"`
	Devices     []Device  `json:"devices"`
	DeviceCount int       `json:"device_count"`
	Network     string    `json:"network"`
	Scanner     string    `json:"scanner"`
	Duration    float64   `json:"duration"`
	Timestamp   time.Time `json:"timestamp"`
}

// APIToken represents an authenticated external API token.
type APIToken struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	CreatedAt   time.Time  `json:"created_at"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
}

// TailscaleStatus represents Tailscale connection status
type TailscaleStatus struct {
	Installed bool `json:"installed"`
	// Running reports only that the Tailscale daemon answered. It stays true
	// when the user is logged out or has stopped Tailscale, so it must not be
	// used to decide whether traffic can flow: use Connected for that.
	Running bool `json:"running"`
	// Connected reports whether Tailscale is actually up and usable.
	Connected    bool   `json:"connected"`
	BackendState string `json:"backend_state"`
	Version      string `json:"version"`
	TailnetName  string `json:"tailnet_name"`
	SelfIP       string `json:"self_ip"`
	SelfHostname string `json:"self_hostname"`
	PeerCount    int    `json:"peer_count"`
	ExitNode     string `json:"exit_node,omitempty"`
}

// StatusLabel describes the Tailscale connection in words suitable for display.
func (t TailscaleStatus) StatusLabel() string {
	if !t.Installed {
		return "Not installed"
	}
	if !t.Running {
		return "Not running"
	}

	switch t.BackendState {
	case "Running":
		return "Connected"
	case "Stopped":
		return "Stopped"
	case "NeedsLogin":
		return "Logged out"
	case "NeedsMachineAuth":
		return "Awaiting approval"
	case "Starting":
		return "Starting"
	case "NoState", "":
		return "Unknown"
	default:
		return t.BackendState
	}
}

// APIResponse is the standard API response wrapper
type APIResponse struct {
	Success bool        `json:"success"`
	Data    interface{} `json:"data,omitempty"`
	Error   string      `json:"error,omitempty"`
}

// ScanDeviceRecord represents a device snapshot discovered during a scan
type ScanDeviceRecord struct {
	IP           string   `json:"ip"`
	MAC          string   `json:"mac,omitempty"`
	Hostname     string   `json:"hostname,omitempty"`
	Vendor       string   `json:"vendor,omitempty"`
	Status       string   `json:"status,omitempty"`
	ResponseTime *float64 `json:"response_time,omitempty"`
	OpenPorts    []int    `json:"open_ports,omitempty"`
}

// ScanHistoryRecord represents a past scan execution log
type ScanHistoryRecord struct {
	ID              int                `json:"id"`
	Network         string             `json:"network"`
	ScanType        string             `json:"scan_type"`
	Success         bool               `json:"success"`
	Status          string             `json:"status"`
	Error           string             `json:"error,omitempty"`
	DevicesOnline   int                `json:"devices_online"`
	DevicesJoined   int                `json:"devices_joined"`
	DevicesReturned int                `json:"devices_returned"`
	DevicesLeft     int                `json:"devices_left"`
	Duration        float64            `json:"duration"`
	Timestamp       time.Time          `json:"timestamp"`
	DevicesFound    []ScanDeviceRecord `json:"devices_found,omitempty"`
}

// PresenceEventRecord represents a device presence history log
type PresenceEventRecord struct {
	ID          int       `json:"id"`
	IP          string    `json:"ip"`
	MAC         string    `json:"mac"`
	Hostname    string    `json:"hostname"`
	Event       string    `json:"event"`
	Duration    float64   `json:"duration"`
	CreatedAt   time.Time `json:"created_at"`
	NetworkName string    `json:"network_name,omitempty"`
}

// DeviceStats holds device statistics for the dashboard
type DeviceStats struct {
	Total   int            `json:"total"`
	Online  int            `json:"online"`
	Offline int            `json:"offline"`
	Groups  map[string]int `json:"groups"`
}

// WebURL returns the full web interface URL for the device.
func (d Device) WebURL() string {
	if d.CustomWebURL != "" {
		return d.CustomWebURL
	}

	scheme := d.WebScheme
	if scheme == "" {
		scheme = "http" // default fallback
	}

	host := d.IP
	if d.CustomHostname != "" {
		host = d.CustomHostname
	} else if d.Hostname != "" {
		host = d.Hostname
	}

	portSuffix := ""
	if d.WebPort > 0 {
		// Only include port if it is non-standard for the scheme
		if !(scheme == "http" && d.WebPort == 80) && !(scheme == "https" && d.WebPort == 443) {
			portSuffix = fmt.Sprintf(":%d", d.WebPort)
		}
	}

	return fmt.Sprintf("%s://%s%s", scheme, host, portSuffix)
}

// NetworkNotification represents the webhook configurations per network CIDR
type NetworkNotification struct {
	NetworkCIDR  string `json:"network_cidr"`
	SlackWebhook string `json:"slack_webhook"`
	Enabled      bool   `json:"enabled"`
}

// TrafficSample represents a high-resolution 1-minute traffic measurement.
type TrafficSample struct {
	ID        int64     `json:"id,omitempty"`
	MAC       string    `json:"mac"`
	Timestamp time.Time `json:"timestamp"`
	RxBytes   int64     `json:"rx_bytes"`
	TxBytes   int64     `json:"tx_bytes"`
	RxRate    int64     `json:"rx_rate"` // bytes/sec
	TxRate    int64     `json:"tx_rate"` // bytes/sec
	Source    string    `json:"source"`  // "switch", "unifi", "opnsense"
}

// TrafficHourly represents a rolled-up 1-hour traffic aggregation.
type TrafficHourly struct {
	ID           int64     `json:"id,omitempty"`
	MAC          string    `json:"mac"`
	BucketTime   time.Time `json:"bucket_time"`
	RxBytesDelta int64     `json:"rx_bytes_delta"`
	TxBytesDelta int64     `json:"tx_bytes_delta"`
	AvgRxRate    int64     `json:"avg_rx_rate"`
	AvgTxRate    int64     `json:"avg_tx_rate"`
	Source       string    `json:"source"`
}

// TrafficCurrentSummary represents the latest real-time bandwidth and totals.
type TrafficCurrentSummary struct {
	RxRateBytesSec    int64     `json:"rx_rate_bytes_sec"`
	TxRateBytesSec    int64     `json:"tx_rate_bytes_sec"`
	RxBytesTotal      int64     `json:"rx_bytes_total"`
	TxBytesTotal      int64     `json:"tx_bytes_total"`
	WanRxRateBytesSec int64     `json:"wan_rx_rate_bytes_sec,omitempty"`
	WanTxRateBytesSec int64     `json:"wan_tx_rate_bytes_sec,omitempty"`
	WanRxBytesTotal   int64     `json:"wan_rx_bytes_total,omitempty"`
	WanTxBytesTotal   int64     `json:"wan_tx_bytes_total,omitempty"`
	LastUpdated       time.Time `json:"last_updated"`
}

// TrafficSeriesPoint is an individual point on the traffic chart.
type TrafficSeriesPoint struct {
	Timestamp time.Time `json:"timestamp"`
	RxRate    int64     `json:"rx_rate"`
	TxRate    int64     `json:"tx_rate"`
	RxBytes   int64     `json:"rx_bytes,omitempty"`
	TxBytes   int64     `json:"tx_bytes,omitempty"`
}

// DeviceTrafficResponse is returned by GET /api/devices/{mac}/traffic.
type DeviceTrafficResponse struct {
	MAC      string                `json:"mac"`
	IP       string                `json:"ip,omitempty"`
	Hostname string                `json:"hostname,omitempty"`
	Source   string                `json:"source,omitempty"`
	Range    string                `json:"range"`
	Current  TrafficCurrentSummary `json:"current"`
	Series   []TrafficSeriesPoint  `json:"series"`
}

// NetFlowDeviceStats contains aggregated traffic counters from a firewall or router.
type NetFlowDeviceStats struct {
	IP      string `json:"ip"`
	RxBytes int64  `json:"rx_bytes"`
	TxBytes int64  `json:"tx_bytes"`
}
