package storage

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/spoutin/LAN-Orangutan/internal/types"
)

// AddDeviceIPAttachment attaches a new IP address to a device matched by MAC or IP.
func (s *Storage) AddDeviceIPAttachment(macOrIP, newIP string) (*types.Device, error) {
	cleanIP := strings.TrimSpace(newIP)
	parsed := net.ParseIP(cleanIP)
	if parsed == nil || parsed.To4() == nil {
		return nil, fmt.Errorf("invalid IPv4 address: %s", newIP)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dev := s.getDeviceByMacOrIPLocked(macOrIP)
	if dev == nil {
		return nil, fmt.Errorf("device not found: %s", macOrIP)
	}

	netName := s.resolveNetworkNameLocked(cleanIP)
	if netName == "" {
		netName = "LAN"
	}

	// Check if already attached
	exists := false
	for i := range dev.IPs {
		if dev.IPs[i].IP == cleanIP {
			dev.IPs[i].IsActive = true
			dev.IPs[i].LastSeen = time.Now()
			if dev.IPs[i].NetworkName == "" {
				dev.IPs[i].NetworkName = netName
			}
			exists = true
			break
		}
	}
	if !exists {
		dev.IPs = append(dev.IPs, types.IPAttachment{
			IP:          cleanIP,
			NetworkName: netName,
			LastSeen:    time.Now(),
			IsActive:    true,
		})
	}

	ipsJSON, _ := json.Marshal(dev.IPs)
	if _, err := s.db.Exec(`UPDATE devices SET ips = ? WHERE ip = ?`, string(ipsJSON), dev.IP); err != nil {
		return nil, fmt.Errorf("failed to update device ips: %w", err)
	}

	return dev, nil
}

// RemoveDeviceIPAttachment detaches an IP address from a device matched by MAC or IP,
// and optionally purges presence history, open ports, and address change logs for that IP.
func (s *Storage) RemoveDeviceIPAttachment(macOrIP, targetIP string, purgeHistory bool) (*types.Device, error) {
	cleanTarget := strings.TrimSpace(targetIP)
	if cleanTarget == "" {
		return nil, fmt.Errorf("target IP cannot be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dev := s.getDeviceByMacOrIPLocked(macOrIP)
	if dev == nil {
		return nil, fmt.Errorf("device not found: %s", macOrIP)
	}

	// Filter out targetIP from dev.IPs
	var remaining []types.IPAttachment
	for _, att := range dev.IPs {
		if att.IP != cleanTarget {
			remaining = append(remaining, att)
		}
	}
	dev.IPs = remaining

	// If the removed IP was the primary IP, promote one of the remaining IPs
	oldPrimary := dev.IP
	if oldPrimary == cleanTarget {
		if len(remaining) > 0 {
			dev.IP = remaining[0].IP
			if remaining[0].NetworkName != "" {
				dev.NetworkName = remaining[0].NetworkName
			}
		} else {
			// No remaining IPs; delete the device row completely
			if _, err := s.db.Exec(`DELETE FROM devices WHERE ip = ?`, oldPrimary); err != nil {
				return nil, fmt.Errorf("failed to delete device: %w", err)
			}
			if purgeHistory {
				s.purgeIPHistoryLocked(cleanTarget, dev.MAC)
			}
			return nil, nil
		}

		// Update the primary row key in devices table
		if _, err := s.db.Exec(`UPDATE devices SET ip = ?, network_name = ? WHERE ip = ?`, dev.IP, dev.NetworkName, oldPrimary); err != nil {
			return nil, fmt.Errorf("failed to promote new primary IP: %w", err)
		}
	}

	// Filter out targetIP from AddressHistory
	var remainingHist []types.AddressChange
	for _, ac := range dev.AddressHistory {
		if ac.IP != cleanTarget {
			remainingHist = append(remainingHist, ac)
		}
	}
	dev.AddressHistory = remainingHist
	histJSON, _ := json.Marshal(dev.AddressHistory)

	ipsJSON, _ := json.Marshal(dev.IPs)
	if _, err := s.db.Exec(`UPDATE devices SET ips = ?, address_history = ? WHERE ip = ?`, string(ipsJSON), string(histJSON), dev.IP); err != nil {
		return nil, fmt.Errorf("failed to update device: %w", err)
	}

	// Remove any duplicate devices row that might still exist for the detached IP
	if cleanTarget != dev.IP {
		_, _ = s.db.Exec(`DELETE FROM devices WHERE ip = ?`, cleanTarget)
	}

	if purgeHistory {
		s.purgeIPHistoryLocked(cleanTarget, dev.MAC)
	}

	return dev, nil
}

// SetPrimaryDeviceIP sets targetIP as the primary IP for a device matched by MAC or IP.
func (s *Storage) SetPrimaryDeviceIP(macOrIP, targetIP string) (*types.Device, error) {
	cleanTarget := strings.TrimSpace(targetIP)
	parsed := net.ParseIP(cleanTarget)
	if parsed == nil || parsed.To4() == nil {
		return nil, fmt.Errorf("invalid IPv4 address: %s", targetIP)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dev := s.getDeviceByMacOrIPLocked(macOrIP)
	if dev == nil {
		return nil, fmt.Errorf("device not found: %s", macOrIP)
	}

	if dev.IP == cleanTarget {
		return dev, nil
	}

	oldPrimary := dev.IP

	// Ensure target is in IPs slice and promote it to front
	var newIPs []types.IPAttachment
	netName := s.resolveNetworkNameLocked(cleanTarget)
	if netName == "" {
		netName = "LAN"
	}

	newIPs = append(newIPs, types.IPAttachment{
		IP:          cleanTarget,
		NetworkName: netName,
		LastSeen:    time.Now(),
		IsActive:    true,
	})

	for _, att := range dev.IPs {
		if att.IP == cleanTarget {
			continue
		}
		newIPs = append(newIPs, att)
	}
	dev.IPs = newIPs
	dev.IP = cleanTarget
	dev.NetworkName = netName

	ipsJSON, _ := json.Marshal(dev.IPs)

	// Check if a row already exists for cleanTarget
	var count int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM devices WHERE ip = ?`, cleanTarget).Scan(&count)
	if count > 0 {
		_, _ = s.db.Exec(`DELETE FROM devices WHERE ip = ?`, cleanTarget)
	}

	if _, err := s.db.Exec(`UPDATE devices SET ip = ?, network_name = ?, ips = ? WHERE ip = ?`, dev.IP, dev.NetworkName, string(ipsJSON), oldPrimary); err != nil {
		return nil, fmt.Errorf("failed to update primary IP: %w", err)
	}

	return dev, nil
}

func (s *Storage) getDeviceByMacOrIPLocked(macOrIP string) *types.Device {
	trimmed := strings.TrimSpace(macOrIP)
	if trimmed == "" {
		return nil
	}

	normMAC := NormalizeMAC(trimmed)
	if normMAC != "" {
		row := s.db.QueryRow(`SELECT `+deviceJoinedSelectColumns+deviceParentJoinClause+`
			WHERE LOWER(REPLACE(d.mac, '-', ':')) = ?
			LIMIT 1
		`, normMAC)
		d, err := s.scanDevice(row)
		if err == nil && d != nil {
			_ = s.loadOpenPorts(d)
			s.populateDeviceChildrenLocked(d)
			return d
		}
	}

	// Try by IP
	row := s.db.QueryRow(`SELECT `+deviceJoinedSelectColumns+deviceParentJoinClause+`
		WHERE d.ip = ?
		LIMIT 1
	`, trimmed)
	d, err := s.scanDevice(row)
	if err == nil && d != nil {
		_ = s.loadOpenPorts(d)
		s.populateDeviceChildrenLocked(d)
		return d
	}

	return nil
}

func (s *Storage) purgeIPHistoryLocked(ip, mac string) {
	normMAC := NormalizeMAC(mac)
	if normMAC != "" {
		_, _ = s.db.Exec(`DELETE FROM device_presence_history WHERE ip = ? AND (LOWER(REPLACE(mac, '-', ':')) = ? OR mac = '')`, ip, normMAC)
	} else {
		_, _ = s.db.Exec(`DELETE FROM device_presence_history WHERE ip = ?`, ip)
	}
	_, _ = s.db.Exec(`DELETE FROM device_open_ports WHERE ip = ?`, ip)
	_, _ = s.db.Exec(`DELETE FROM scan_history_devices WHERE ip = ?`, ip)
}
