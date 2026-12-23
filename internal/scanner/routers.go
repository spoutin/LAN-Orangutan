package scanner

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/spoutin/LAN-Orangutan/internal/config"
	"github.com/spoutin/LAN-Orangutan/internal/logging"
	"github.com/spoutin/LAN-Orangutan/internal/types"
)

// OpenWrt API Structs
type openWrtLease struct {
	IP            string      `json:"ip"`
	MAC           string      `json:"mac"`
	Hostname      string      `json:"hostname"`
	Expires       interface{} `json:"expires"`
	LeaseTime     interface{} `json:"leasetime"`
	ValidLifetime interface{} `json:"valid_lifetime"`
	Lifetime      interface{} `json:"lifetime"`
	Device        string      `json:"device"`
	Interface     string      `json:"interface"`
	Network       string      `json:"network"`
}

type openWrtHost struct {
	Name     string   `json:"name"`
	IP       string   `json:"ip"`
	MACs     []string `json:"macs"`
	MAC      string   `json:"mac"`
	Note     string   `json:"note"`
	Notes    string   `json:"notes"`
	Comment  string   `json:"comment"`
	Comments string   `json:"comments"`
}

// OPNsense API Structs
type opnSenseLease struct {
	Address       string      `json:"address"`
	HwAddr        string      `json:"hwaddr"`
	Hostname      string      `json:"hostname"`
	ValidLifetime interface{} `json:"valid_lifetime"`
	Cltt          interface{} `json:"cltt"`
	Expire        interface{} `json:"expire"`
	Intf          string      `json:"intf"`
	Interface     string      `json:"interface"`
}

type opnSenseLeasesResponse struct {
	Rows []opnSenseLease `json:"rows"`
}

type opnSenseReservation struct {
	IPAddress   string `json:"ip_address"`
	HwAddr      string `json:"hwaddr"`
	Hostname    string `json:"hostname"`
	Description string `json:"description"`
	Notes       string `json:"notes"`
	Comment     string `json:"comment"`
	Comments    string `json:"comments"`
}

type opnSenseReservationsResponse struct {
	Rows []opnSenseReservation `json:"rows"`
}

type opnSenseArp struct {
	IP              string `json:"ip"`
	MAC             string `json:"mac"`
	Hostname        string `json:"hostname"`
	Intf            string `json:"intf"`
	IntfDescription string `json:"intf_description"`
}

func parseNumeric(v interface{}) (int64, bool) {
	if v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case float64:
		return int64(n), true
	case float32:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		if err == nil {
			return i, true
		}
		f, err := n.Float64()
		if err == nil {
			return int64(f), true
		}
	case string:
		s := strings.TrimSpace(n)
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return i, true
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return int64(f), true
		}
	}
	return 0, false
}

func parseTimeFlexible(v interface{}) (time.Time, bool) {
	if v == nil {
		return time.Time{}, false
	}
	if str, ok := v.(string); ok {
		str = strings.TrimSpace(str)
		if str == "" {
			return time.Time{}, false
		}
		layouts := []string{
			time.RFC3339,
			time.RFC3339Nano,
			"2006-01-02 15:04:05",
			"2006-01-02T15:04:05",
			"2006/01/02 15:04:05",
		}
		for _, l := range layouts {
			if t, err := time.Parse(l, str); err == nil {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

func formatRouterInterface(intf, desc string) string {
	intf = strings.TrimSpace(intf)
	desc = strings.TrimSpace(desc)
	if intf != "" && desc != "" {
		if strings.EqualFold(intf, desc) {
			return intf
		}
		return fmt.Sprintf("%s (%s)", intf, desc)
	}
	if desc != "" {
		return desc
	}
	return intf
}

func formatOpenWrtInterface(iface, device, network string) string {
	iface = strings.TrimSpace(iface)
	device = strings.TrimSpace(device)
	network = strings.TrimSpace(network)

	if iface != "" {
		return iface
	}
	if device != "" {
		return device
	}
	return network
}

func sameOriginRedirect(reqURL, origURL *url.URL) bool {
	if reqURL == nil || origURL == nil {
		return false
	}
	if !strings.EqualFold(reqURL.Scheme, origURL.Scheme) {
		return false
	}
	if !strings.EqualFold(reqURL.Hostname(), origURL.Hostname()) {
		return false
	}
	return effectiveURLPort(reqURL) == effectiveURLPort(origURL)
}

func effectiveURLPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

func openWrtCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if len(via) > 0 {
		allSameOrigin := true
		for _, prev := range via {
			if !sameOriginRedirect(req.URL, prev.URL) {
				allSameOrigin = false
				break
			}
		}
		if allSameOrigin {
			if auth := via[0].Header.Get("Authorization"); auth != "" {
				req.Header.Set("Authorization", auth)
			}
		} else {
			req.Header.Del("Authorization")
		}
	}
	return nil
}

var (
	routerVerifiedTransport = &http.Transport{
		MaxIdleConns:        16,
		IdleConnTimeout:     4 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	routerInsecureTransport = &http.Transport{
		MaxIdleConns:        16,
		IdleConnTimeout:     4 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
	}
)

func routerTransport(verifySSL bool) *http.Transport {
	if verifySSL {
		return routerVerifiedTransport
	}
	return routerInsecureTransport
}

func isTransientRouterError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	errStr := strings.ToLower(err.Error())
	if strings.Contains(errStr, "eof") ||
		strings.Contains(errStr, "connection reset") ||
		strings.Contains(errStr, "broken pipe") ||
		strings.Contains(errStr, "connection refused") ||
		strings.Contains(errStr, "tls handshake timeout") ||
		strings.Contains(errStr, "server closed idle connection") {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return false
}

func doRouterRequestWithRetry(ctx context.Context, client *http.Client, makeReq func() (*http.Request, error)) (*http.Response, error) {
	const maxAttempts = 3
	var lastErr error

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		req, err := makeReq()
		if err != nil {
			return nil, err
		}

		if attempt > 1 {
			// Force closing connection on retry to avoid picking another stale keep-alive socket
			req.Close = true
		}

		resp, err := client.Do(req)
		if err == nil {
			if (resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout) && attempt < maxAttempts {
				resp.Body.Close()
				backoff := time.Duration(attempt*250) * time.Millisecond
				logging.GlobalBuffer.Add("warn", fmt.Sprintf("[router] %s returned HTTP %d; retrying in %v (attempt %d/%d)", req.URL.Path, resp.StatusCode, backoff, attempt, maxAttempts))
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(backoff):
				}
				continue
			}
			return resp, nil
		}

		lastErr = err
		if attempt < maxAttempts && isTransientRouterError(err) {
			backoff := time.Duration(attempt*250) * time.Millisecond
			logging.GlobalBuffer.Add("warn", fmt.Sprintf("[router] %s failed with transient error: %v; retrying in %v (attempt %d/%d)", req.URL.Path, err, backoff, attempt, maxAttempts))
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
			continue
		}

		return nil, err
	}

	return nil, lastErr
}

// FetchOpenWrtDHCP contacts the OpenWrt router to retrieve active leases and static reservations.
func FetchOpenWrtDHCP(ctx context.Context, cfg config.OpenWrtConfig) (leases []types.Device, reservations []types.Device, err error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	client := &http.Client{
		Timeout:       10 * time.Second,
		Transport:     routerTransport(cfg.VerifySSL),
		CheckRedirect: openWrtCheckRedirect,
	}

	// 1. Fetch Active Leases
	respLeases, err := doRouterRequestWithRetry(ctx, client, func() (*http.Request, error) {
		r, err := http.NewRequestWithContext(ctx, "GET", baseURL+"/api/v3/dhcp/leases", nil)
		if err != nil {
			return nil, err
		}
		r.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		r.Header.Set("Accept", "application/json")
		return r, nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to execute leases request: %w", err)
	}
	if respLeases.StatusCode != http.StatusOK {
		respLeases.Body.Close()
		return nil, nil, fmt.Errorf("unexpected openwrt leases API response status: %s", respLeases.Status)
	}

	var rawLeases []openWrtLease
	decodeLeasesErr := json.NewDecoder(respLeases.Body).Decode(&rawLeases)
	respLeases.Body.Close()
	if decodeLeasesErr != nil {
		return nil, nil, fmt.Errorf("failed to decode openwrt leases: %w", decodeLeasesErr)
	}

	for _, rl := range rawLeases {
		if rl.IP == "" {
			continue
		}
		vendor := GetMACVendor(rl.MAC)

		var leaseExpires time.Time
		var leaseLifetime int

		if lt, ok := parseNumeric(rl.LeaseTime); ok && lt > 0 {
			leaseLifetime = int(lt)
		} else if lt, ok := parseNumeric(rl.ValidLifetime); ok && lt > 0 {
			leaseLifetime = int(lt)
		} else if lt, ok := parseNumeric(rl.Lifetime); ok && lt > 0 {
			leaseLifetime = int(lt)
		}

		if exp, ok := parseNumeric(rl.Expires); ok && exp > 0 {
			if exp > 1000000000 {
				leaseExpires = time.Unix(exp, 0)
			} else {
				leaseExpires = time.Now().Add(time.Duration(exp) * time.Second)
				if leaseLifetime == 0 {
					leaseLifetime = int(exp)
				}
			}
		} else if t, ok := parseTimeFlexible(rl.Expires); ok {
			leaseExpires = t
		}

		leases = append(leases, types.Device{
			IP:              rl.IP,
			MAC:             rl.MAC,
			Hostname:        rl.Hostname,
			Vendor:          vendor,
			Type:            Classify(vendor, rl.Hostname, nil),
			RouterSource:    "OpenWrt",
			RouterInterface: formatOpenWrtInterface(rl.Interface, rl.Device, rl.Network),
			LeaseExpires:    leaseExpires,
			LeaseLifetime:   leaseLifetime,
		})
	}

	// 2. Fetch Static Reservations (Hosts)
	respHosts, err := doRouterRequestWithRetry(ctx, client, func() (*http.Request, error) {
		r, err := http.NewRequestWithContext(ctx, "GET", baseURL+"/api/v3/dhcp/hosts", nil)
		if err != nil {
			return nil, err
		}
		r.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		r.Header.Set("Accept", "application/json")
		return r, nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to execute hosts request: %w", err)
	}
	if respHosts.StatusCode != http.StatusOK {
		respHosts.Body.Close()
		return nil, nil, fmt.Errorf("unexpected openwrt hosts API response status: %s", respHosts.Status)
	}

	var rawHosts []openWrtHost
	decodeHostsErr := json.NewDecoder(respHosts.Body).Decode(&rawHosts)
	respHosts.Body.Close()
	if decodeHostsErr != nil {
		return nil, nil, fmt.Errorf("failed to decode openwrt hosts: %w", decodeHostsErr)
	}

	for _, rh := range rawHosts {
		if rh.IP == "" {
			continue
		}
		mac := ""
		if len(rh.MACs) > 0 {
			mac = rh.MACs[0]
		} else if rh.MAC != "" {
			mac = rh.MAC
		}
		vendor := GetMACVendor(mac)

		notes := strings.TrimSpace(rh.Note)
		if notes == "" {
			notes = strings.TrimSpace(rh.Notes)
		}
		if notes == "" {
			notes = strings.TrimSpace(rh.Comment)
		}
		if notes == "" {
			notes = strings.TrimSpace(rh.Comments)
		}

		reservations = append(reservations, types.Device{
			IP:           rh.IP,
			MAC:          mac,
			Hostname:     rh.Name,
			Vendor:       vendor,
			Type:         Classify(vendor, rh.Name, nil),
			RouterSource: "OpenWrt",
			RouterNotes:  notes,
		})
	}

	return leases, reservations, nil
}

// FetchOpenWrtNlbwmon queries OpenWrt via uapi REST API (/api/v3/traffic/hosts)
// or falls back to ubus JSON-RPC for nlbwmon traffic counters.
func FetchOpenWrtNlbwmon(ctx context.Context, cfg config.OpenWrtConfig) (map[string]*types.NetFlowDeviceStats, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("missing openwrt url")
	}
	client := &http.Client{
		Timeout:       10 * time.Second,
		Transport:     routerTransport(cfg.VerifySSL),
		CheckRedirect: openWrtCheckRedirect,
	}

	// 1. Try uapi REST endpoint: GET /api/v3/traffic/hosts
	reqUAPI, err := http.NewRequestWithContext(ctx, "GET", baseURL+"/api/v3/traffic/hosts", nil)
	if err == nil {
		if cfg.APIToken != "" {
			reqUAPI.Header.Set("Authorization", "Bearer "+cfg.APIToken)
		}
		reqUAPI.Header.Set("Accept", "application/json")
		respUAPI, err := client.Do(reqUAPI)
		if err == nil {
			var items []struct {
				IP      string      `json:"ip"`
				MAC     string      `json:"mac"`
				RxBytes interface{} `json:"rx_bytes"`
				TxBytes interface{} `json:"tx_bytes"`
			}
			statusOK := respUAPI.StatusCode == http.StatusOK
			var decodeErr error
			if statusOK {
				decodeErr = json.NewDecoder(respUAPI.Body).Decode(&items)
			}
			respUAPI.Body.Close()
			if statusOK && decodeErr == nil && len(items) > 0 {
				result := make(map[string]*types.NetFlowDeviceStats)
				for _, item := range items {
					ip := cleanHostIP(item.IP)
					if ip == "" {
						continue
					}
					rxBytes, _ := parseNumeric(item.RxBytes)
					txBytes, _ := parseNumeric(item.TxBytes)

					st, exists := result[ip]
					if !exists {
						st = &types.NetFlowDeviceStats{IP: ip}
						result[ip] = st
					}
					st.RxBytes += rxBytes
					st.TxBytes += txBytes
				}
				return result, nil
			}
		}
	}

	// 2. Fallback: ubus JSON-RPC call
	rpcReq := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "call",
		"params": []interface{}{
			cfg.APIToken,
			"nlbwmon",
			"dump",
			map[string]interface{}{"format": "json"},
		},
	}
	reqBytes, err := json.Marshal(rpcReq)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal nlbwmon request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", baseURL+"/ubus", bytes.NewReader(reqBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to create nlbwmon request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.APIToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to execute nlbwmon request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected openwrt ubus response status: %s", resp.Status)
	}

	var rpcResp struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      interface{}     `json:"id"`
		Error   interface{}     `json:"error"`
		Result  json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rpcResp); err != nil {
		return nil, fmt.Errorf("failed to decode ubus response: %w", err)
	}
	if rpcResp.Error != nil {
		return nil, fmt.Errorf("openwrt ubus rpc error: %v", rpcResp.Error)
	}

	result := make(map[string]*types.NetFlowDeviceStats)
	if len(rpcResp.Result) == 0 || string(rpcResp.Result) == "null" {
		return result, nil
	}

	var resultArr []json.RawMessage
	dataRaw := rpcResp.Result
	if err := json.Unmarshal(rpcResp.Result, &resultArr); err == nil {
		if len(resultArr) >= 1 {
			var code int
			if err := json.Unmarshal(resultArr[0], &code); err == nil && code != 0 {
				return nil, fmt.Errorf("openwrt ubus call failed with code: %d", code)
			}
		}
		if len(resultArr) >= 2 {
			dataRaw = resultArr[1]
		} else {
			return result, nil
		}
	}

	var dump struct {
		Columns []string        `json:"columns"`
		Rows    [][]interface{} `json:"rows"`
		Data    [][]interface{} `json:"data"`
	}
	dec := json.NewDecoder(bytes.NewReader(dataRaw))
	dec.UseNumber()
	if err := dec.Decode(&dump); err != nil {
		return nil, fmt.Errorf("failed to decode nlbwmon dump data: %w", err)
	}

	rows := dump.Rows
	if len(rows) == 0 && len(dump.Data) > 0 {
		rows = dump.Data
	}

	findCol := func(columns []string, candidates ...string) int {
		for _, cand := range candidates {
			for idx, col := range columns {
				if strings.EqualFold(strings.TrimSpace(col), cand) {
					return idx
				}
			}
		}
		return -1
	}

	ipIdx := findCol(dump.Columns, "ip", "addr", "host")
	rxIdx := findCol(dump.Columns, "rx_bytes", "rx", "in", "in_bytes", "download")
	txIdx := findCol(dump.Columns, "tx_bytes", "tx", "out", "out_bytes", "upload")

	if ipIdx == -1 {
		return nil, fmt.Errorf("nlbwmon dump missing ip column")
	}
	if rxIdx == -1 && txIdx == -1 {
		return nil, fmt.Errorf("nlbwmon dump missing rx/tx columns")
	}

	for _, row := range rows {
		if ipIdx >= len(row) {
			continue
		}
		var ipStr string
		switch v := row[ipIdx].(type) {
		case string:
			ipStr = v
		default:
			if v != nil {
				ipStr = fmt.Sprint(v)
			}
		}
		ip := cleanHostIP(ipStr)
		if ip == "" {
			continue
		}

		var rxBytes int64
		if rxIdx >= 0 && rxIdx < len(row) {
			if n, ok := parseNumeric(row[rxIdx]); ok {
				rxBytes = n
			}
		}

		var txBytes int64
		if txIdx >= 0 && txIdx < len(row) {
			if n, ok := parseNumeric(row[txIdx]); ok {
				txBytes = n
			}
		}

		st, exists := result[ip]
		if !exists {
			st = &types.NetFlowDeviceStats{IP: ip}
			result[ip] = st
		}
		st.RxBytes += rxBytes
		st.TxBytes += txBytes
	}

	return result, nil
}

// FetchOPNsenseDHCP contacts the OPNsense firewall to retrieve Kea leases, reservations, and ARP entries.
func FetchOPNsenseDHCP(ctx context.Context, cfg config.OPNsenseConfig) (leases []types.Device, reservations []types.Device, arpEntries []types.Device, err error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: routerTransport(cfg.VerifySSL),
	}

	searchBody := []byte(`{"current": 1, "rowCount": -1}`)

	// 1. Fetch Kea Leases
	respLeases, err := doRouterRequestWithRetry(ctx, client, func() (*http.Request, error) {
		r, err := http.NewRequestWithContext(ctx, "POST", baseURL+"/api/kea/leases4/search", bytes.NewReader(searchBody))
		if err != nil {
			return nil, err
		}
		r.SetBasicAuth(cfg.APIKey, cfg.APISecret)
		r.Header.Set("Content-Type", "application/json")
		return r, nil
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to execute leases request: %w", err)
	}
	if respLeases.StatusCode != http.StatusOK {
		respLeases.Body.Close()
		return nil, nil, nil, fmt.Errorf("unexpected opnsense leases API response status: %s", respLeases.Status)
	}

	var rawLeases opnSenseLeasesResponse
	decodeLeasesErr := json.NewDecoder(respLeases.Body).Decode(&rawLeases)
	respLeases.Body.Close()
	if decodeLeasesErr != nil {
		return nil, nil, nil, fmt.Errorf("failed to decode opnsense leases: %w", decodeLeasesErr)
	}

	for _, rl := range rawLeases.Rows {
		if rl.Address == "" {
			continue
		}
		vendor := GetMACVendor(rl.HwAddr)

		var leaseExpires time.Time
		var leaseLifetime int

		if vl, ok := parseNumeric(rl.ValidLifetime); ok && vl > 0 {
			leaseLifetime = int(vl)
		}

		cltt, hasCltt := parseNumeric(rl.Cltt)
		if hasCltt && cltt > 0 && leaseLifetime > 0 {
			leaseExpires = time.Unix(cltt+int64(leaseLifetime), 0)
		}

		if leaseExpires.IsZero() {
			if exp, ok := parseNumeric(rl.Expire); ok && exp > 0 {
				if exp > 1000000000 {
					leaseExpires = time.Unix(exp, 0)
				} else {
					leaseExpires = time.Now().Add(time.Duration(exp) * time.Second)
					if leaseLifetime == 0 {
						leaseLifetime = int(exp)
					}
				}
			} else if t, ok := parseTimeFlexible(rl.Expire); ok {
				leaseExpires = t
			}
		}

		leases = append(leases, types.Device{
			IP:              rl.Address,
			MAC:             rl.HwAddr,
			Hostname:        rl.Hostname,
			Vendor:          vendor,
			Type:            Classify(vendor, rl.Hostname, nil),
			RouterSource:    "OPNsense",
			RouterInterface: formatRouterInterface(rl.Intf, rl.Interface),
			LeaseExpires:    leaseExpires,
			LeaseLifetime:   leaseLifetime,
		})
	}

	// 2. Fetch Kea Reservations
	respReservations, err := doRouterRequestWithRetry(ctx, client, func() (*http.Request, error) {
		r, err := http.NewRequestWithContext(ctx, "POST", baseURL+"/api/kea/dhcpv4/searchReservation", bytes.NewReader(searchBody))
		if err != nil {
			return nil, err
		}
		r.SetBasicAuth(cfg.APIKey, cfg.APISecret)
		r.Header.Set("Content-Type", "application/json")
		return r, nil
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to execute reservations request: %w", err)
	}
	if respReservations.StatusCode != http.StatusOK {
		respReservations.Body.Close()
		return nil, nil, nil, fmt.Errorf("unexpected opnsense reservations API response status: %s", respReservations.Status)
	}

	var rawReservations opnSenseReservationsResponse
	decodeReservationsErr := json.NewDecoder(respReservations.Body).Decode(&rawReservations)
	respReservations.Body.Close()
	if decodeReservationsErr != nil {
		return nil, nil, nil, fmt.Errorf("failed to decode opnsense reservations: %w", decodeReservationsErr)
	}

	for _, rr := range rawReservations.Rows {
		if rr.IPAddress == "" {
			continue
		}
		vendor := GetMACVendor(rr.HwAddr)

		notes := strings.TrimSpace(rr.Description)
		if notes == "" {
			notes = strings.TrimSpace(rr.Notes)
		}
		if notes == "" {
			notes = strings.TrimSpace(rr.Comment)
		}
		if notes == "" {
			notes = strings.TrimSpace(rr.Comments)
		}

		reservations = append(reservations, types.Device{
			IP:           rr.IPAddress,
			MAC:          rr.HwAddr,
			Hostname:     rr.Hostname,
			Vendor:       vendor,
			Type:         Classify(vendor, rr.Hostname, nil),
			RouterSource: "OPNsense",
			RouterNotes:  notes,
		})
	}

	// 3. Fetch OPNsense ARP Table as supplementary leases/devices
	respArp, err := doRouterRequestWithRetry(ctx, client, func() (*http.Request, error) {
		r, err := http.NewRequestWithContext(ctx, "GET", baseURL+"/api/diagnostics/interface/getArp", nil)
		if err != nil {
			return nil, err
		}
		r.SetBasicAuth(cfg.APIKey, cfg.APISecret)
		return r, nil
	})
	if err != nil {
		logging.GlobalBuffer.Add("warn", fmt.Sprintf("[router] OPNsense getArp request failed: %v", err))
	} else {
		if respArp.StatusCode != http.StatusOK {
			logging.GlobalBuffer.Add("warn", fmt.Sprintf("[router] OPNsense getArp returned HTTP %d %s", respArp.StatusCode, respArp.Status))
			respArp.Body.Close()
		} else {
			var rawArp []opnSenseArp
			decodeErr := json.NewDecoder(respArp.Body).Decode(&rawArp)
			respArp.Body.Close()
			if decodeErr != nil {
				logging.GlobalBuffer.Add("warn", fmt.Sprintf("[router] OPNsense getArp decode failed: %v", decodeErr))
			} else {
				for _, ra := range rawArp {
					if ra.IP == "" {
						continue
					}
					vendor := GetMACVendor(ra.MAC)
					arpEntries = append(arpEntries, types.Device{
						IP:              ra.IP,
						MAC:             ra.MAC,
						Hostname:        ra.Hostname,
						Vendor:          vendor,
						Type:            Classify(vendor, ra.Hostname, nil),
						RouterSource:    "OPNsense",
						RouterInterface: formatRouterInterface(ra.Intf, ra.IntfDescription),
					})
				}
			}
		}
	}

	return leases, reservations, arpEntries, nil
}

// FetchOPNsenseNetFlow queries OPNsense for per-device traffic bytes via NetFlow or active firewall states.
func FetchOPNsenseNetFlow(ctx context.Context, cfg config.OPNsenseConfig) (map[string]*types.NetFlowDeviceStats, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	if baseURL == "" || cfg.APIKey == "" || cfg.APISecret == "" {
		return nil, fmt.Errorf("missing opnsense credentials")
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: routerTransport(cfg.VerifySSL),
	}

	result := make(map[string]*types.NetFlowDeviceStats)

	// 1. Try NetFlow / NetworkInsight endpoint first
	reqFlow, err := http.NewRequestWithContext(ctx, "GET", baseURL+"/api/diagnostics/networkinsight/top?field=address&measure=bytes", nil)
	if err == nil {
		reqFlow.SetBasicAuth(cfg.APIKey, cfg.APISecret)
		respFlow, err := client.Do(reqFlow)
		if err != nil {
			logging.GlobalBuffer.Add("warn", fmt.Sprintf("[traffic] OPNsense networkinsight/top connection failed: %v", err))
		} else {
			rawBody, readErr := io.ReadAll(respFlow.Body)
			statusCode := respFlow.StatusCode
			statusStr := respFlow.Status
			respFlow.Body.Close()
			if readErr != nil {
				logging.GlobalBuffer.Add("warn", fmt.Sprintf("[traffic] OPNsense networkinsight/top read failed: %v", readErr))
			} else if statusCode != http.StatusOK {
				preview := string(rawBody)
				if len(preview) > 160 {
					preview = preview[:160] + "..."
				}
				logging.GlobalBuffer.Add("warn", fmt.Sprintf("[traffic] OPNsense networkinsight/top returned HTTP %d %s: %s", statusCode, statusStr, preview))
			} else {
				records := parseNetFlowRecords(rawBody)
				if len(records) > 0 {
					logging.GlobalBuffer.Add("info", fmt.Sprintf("[traffic] OPNsense networkinsight/top: HTTP 200, parsed %d flow records", len(records)))
				}
				for _, rec := range records {
					srcIP := cleanHostIP(extractFlowField(rec, "source", "src", "src_addr", "source_address", "address", "ip"))
					dstIP := cleanHostIP(extractFlowField(rec, "destination", "dst", "dst_addr", "destination_address"))
					origBytes, replyBytes := extractFlowDirectionalBytes(rec, "octets", "bytes", "byte_count", "total_bytes")
					if origBytes <= 0 && replyBytes <= 0 {
						continue
					}
					if srcIP != "" {
						st, ok := result[srcIP]
						if !ok {
							st = &types.NetFlowDeviceStats{IP: srcIP}
							result[srcIP] = st
						}
						st.TxBytes += origBytes
						st.RxBytes += replyBytes
					}
					if dstIP != "" {
						st, ok := result[dstIP]
						if !ok {
							st = &types.NetFlowDeviceStats{IP: dstIP}
							result[dstIP] = st
						}
						st.RxBytes += origBytes
						st.TxBytes += replyBytes
					}
				}
				if len(result) > 0 {
					return result, nil
				}
			}
		}
	}

	// 2. Active firewall states query
	searchBody := []byte(`{"current": 1, "rowCount": 5000}`)
	reqStates, err := http.NewRequestWithContext(ctx, "POST", baseURL+"/api/diagnostics/firewall/query_states", bytes.NewReader(searchBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create states request: %w", err)
	}
	reqStates.SetBasicAuth(cfg.APIKey, cfg.APISecret)
	reqStates.Header.Set("Content-Type", "application/json")
	respStates, err := client.Do(reqStates)
	if err != nil {
		logging.GlobalBuffer.Add("warn", fmt.Sprintf("[traffic] OPNsense firewall/query_states connection failed: %v", err))
		return nil, fmt.Errorf("failed to execute firewall states request: %w", err)
	}

	if respStates.StatusCode != http.StatusOK {
		statusCode := respStates.StatusCode
		statusStr := respStates.Status
		respStates.Body.Close()
		logging.GlobalBuffer.Add("warn", fmt.Sprintf("[traffic] OPNsense firewall/query_states returned HTTP %d %s", statusCode, statusStr))
		// Fallback to GET /api/diagnostics/firewall/pf_states
		reqPf, errPf := http.NewRequestWithContext(ctx, "GET", baseURL+"/api/diagnostics/firewall/pf_states", nil)
		if errPf == nil {
			reqPf.SetBasicAuth(cfg.APIKey, cfg.APISecret)
			respPf, errDo := client.Do(reqPf)
			if errDo == nil {
				pfStatusOK := respPf.StatusCode == http.StatusOK
				var rawPf []byte
				var pfReadErr error
				if pfStatusOK {
					rawPf, pfReadErr = io.ReadAll(respPf.Body)
				}
				respPf.Body.Close()
				if pfStatusOK && pfReadErr != nil {
					logging.GlobalBuffer.Add("warn", fmt.Sprintf("[traffic] OPNsense firewall/pf_states read failed: %v", pfReadErr))
				} else if pfStatusOK {
					records := parseNetFlowRecords(rawPf)
					logging.GlobalBuffer.Add("info", fmt.Sprintf("[traffic] OPNsense firewall/pf_states: HTTP 200, parsed %d records", len(records)))
					for _, rec := range records {
						origBytes, replyBytes := extractFlowDirectionalBytes(rec, "bytes", "octets", "byte_count")
						if origBytes <= 0 && replyBytes <= 0 {
							continue
						}
						srcIP := cleanHostIP(extractFlowField(rec, "src_addr", "source", "src", "address"))
						dstIP := cleanHostIP(extractFlowField(rec, "dst_addr", "destination", "dst"))
						if srcIP != "" {
							st, ok := result[srcIP]
							if !ok {
								st = &types.NetFlowDeviceStats{IP: srcIP}
								result[srcIP] = st
							}
							st.TxBytes += origBytes
							st.RxBytes += replyBytes
						}
						if dstIP != "" {
							st, ok := result[dstIP]
							if !ok {
								st = &types.NetFlowDeviceStats{IP: dstIP}
								result[dstIP] = st
							}
							st.RxBytes += origBytes
							st.TxBytes += replyBytes
						}
					}
					if len(result) > 0 {
						return result, nil
					}
				}
			}
		}
		return nil, fmt.Errorf("unexpected firewall states response status: %s", statusStr)
	}

	rawStates, readStatesErr := io.ReadAll(respStates.Body)
	respStates.Body.Close()
	if readStatesErr != nil {
		logging.GlobalBuffer.Add("warn", fmt.Sprintf("[traffic] OPNsense firewall/query_states read failed: %v", readStatesErr))
		return nil, fmt.Errorf("failed to read firewall states response: %w", readStatesErr)
	}
	previewStates := string(rawStates)
	if len(previewStates) > 160 {
		previewStates = previewStates[:160] + "..."
	}
	records := parseNetFlowRecords(rawStates)
	logging.GlobalBuffer.Add("info", fmt.Sprintf("[traffic] OPNsense firewall/query_states: HTTP 200, %d bytes, parsed %d records: %s", len(rawStates), len(records), previewStates))
	for _, rec := range records {
		origBytes, replyBytes := extractFlowDirectionalBytes(rec, "bytes", "octets", "byte_count")
		if origBytes <= 0 && replyBytes <= 0 {
			continue
		}
		srcIP := cleanHostIP(extractFlowField(rec, "src_addr", "source", "src", "address"))
		dstIP := cleanHostIP(extractFlowField(rec, "dst_addr", "destination", "dst"))
		if srcIP != "" {
			st, ok := result[srcIP]
			if !ok {
				st = &types.NetFlowDeviceStats{IP: srcIP}
				result[srcIP] = st
			}
			st.TxBytes += origBytes
			st.RxBytes += replyBytes
		}
		if dstIP != "" {
			st, ok := result[dstIP]
			if !ok {
				st = &types.NetFlowDeviceStats{IP: dstIP}
				result[dstIP] = st
			}
			st.RxBytes += origBytes
			st.TxBytes += replyBytes
		}
	}

	return result, nil
}

func parseNetFlowRecords(body []byte) []map[string]interface{} {
	var list []map[string]interface{}
	if err := json.Unmarshal(body, &list); err == nil && len(list) > 0 {
		return list
	}

	var obj map[string]interface{}
	if err := json.Unmarshal(body, &obj); err == nil {
		if rows, ok := obj["rows"].([]interface{}); ok {
			for _, r := range rows {
				if m, ok := r.(map[string]interface{}); ok {
					list = append(list, m)
				}
			}
		} else if data, ok := obj["data"].([]interface{}); ok {
			for _, r := range data {
				if m, ok := r.(map[string]interface{}); ok {
					list = append(list, m)
				}
			}
		}
	}
	return list
}

func extractFlowField(rec map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := rec[k]; ok && v != nil {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
			if m, ok := v.(map[string]interface{}); ok {
				for _, subKey := range []string{"address", "ip", "addr", "host"} {
					if subVal, ok := m[subKey].(string); ok && strings.TrimSpace(subVal) != "" {
						return strings.TrimSpace(subVal)
					}
				}
			}
		}
	}
	return ""
}

func extractFlowDirectionalBytes(rec map[string]interface{}, keys ...string) (int64, int64) {
	for _, k := range keys {
		v, ok := rec[k]
		if !ok || v == nil {
			continue
		}

		// 1. Slice of values (e.g. OPNsense query_states: "bytes": [3450, 89120])
		if slice, ok := v.([]interface{}); ok {
			var orig, reply int64
			if len(slice) >= 1 {
				if n, ok := parseNumeric(slice[0]); ok {
					orig = n
				}
			}
			if len(slice) >= 2 {
				if n, ok := parseNumeric(slice[1]); ok {
					reply = n
				}
			}
			if orig > 0 || reply > 0 {
				return orig, reply
			}
		}

		if slice, ok := v.([]int64); ok {
			var orig, reply int64
			if len(slice) >= 1 {
				orig = slice[0]
			}
			if len(slice) >= 2 {
				reply = slice[1]
			}
			if orig > 0 || reply > 0 {
				return orig, reply
			}
		}

		// 2. Colon-separated string (e.g. "3450:89120" or "3.4M:8.9M")
		if s, ok := v.(string); ok {
			s = strings.TrimSpace(s)
			if strings.Contains(s, ":") {
				parts := strings.Split(s, ":")
				var orig, reply int64
				if len(parts) >= 1 {
					if n, ok := parseBytesWithUnits(parts[0]); ok {
						orig = n
					}
				}
				if len(parts) >= 2 {
					if n, ok := parseBytesWithUnits(parts[1]); ok {
						reply = n
					}
				}
				if orig > 0 || reply > 0 {
					return orig, reply
				}
			} else if n, ok := parseBytesWithUnits(s); ok && n > 0 {
				return n, 0
			}
		}

		// 3. Scalar numeric value
		if n, ok := parseNumeric(v); ok && n > 0 {
			return n, 0
		}
	}
	return 0, 0
}

func extractFlowBytes(rec map[string]interface{}, keys ...string) int64 {
	orig, reply := extractFlowDirectionalBytes(rec, keys...)
	return orig + reply
}

func parseBytesWithUnits(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	if strings.Contains(s, "/") {
		parts := strings.Split(s, "/")
		sum := int64(0)
		for _, part := range parts {
			if n, ok := parseBytesWithUnits(part); ok {
				sum += n
			}
		}
		return sum, sum > 0
	}

	lower := strings.ToLower(s)
	multiplier := float64(1)
	if strings.HasSuffix(lower, "gb") || strings.HasSuffix(lower, "g") {
		multiplier = 1024 * 1024 * 1024
		s = strings.TrimRight(strings.TrimRight(s, "bB"), "gG")
	} else if strings.HasSuffix(lower, "mb") || strings.HasSuffix(lower, "m") {
		multiplier = 1024 * 1024
		s = strings.TrimRight(strings.TrimRight(s, "bB"), "mM")
	} else if strings.HasSuffix(lower, "kb") || strings.HasSuffix(lower, "k") {
		multiplier = 1024
		s = strings.TrimRight(strings.TrimRight(s, "bB"), "kK")
	} else if strings.HasSuffix(lower, "b") {
		s = strings.TrimRight(s, "bB")
	}
	s = strings.TrimSpace(s)
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return int64(f * multiplier), true
	}
	return 0, false
}

func cleanHostIP(addr string) string {
	addr = strings.TrimSpace(addr)
	if strings.Contains(addr, "->") {
		parts := strings.Split(addr, "->")
		addr = strings.TrimSpace(parts[0])
	} else if strings.Contains(addr, "<-") {
		parts := strings.Split(addr, "<-")
		addr = strings.TrimSpace(parts[0])
	}
	addr = strings.TrimPrefix(addr, "[")
	if idx := strings.Index(addr, "]"); idx != -1 {
		addr = addr[:idx]
	} else if idx := strings.Index(addr, ":"); idx != -1 {
		if strings.Count(addr, ":") == 1 {
			addr = addr[:idx]
		}
	}
	return strings.TrimSpace(addr)
}
