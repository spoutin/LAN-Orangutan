package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/spoutin/LAN-Orangutan/internal/types"
)

// ParseAndValidateTarget validates whether target is an IPv4 address or MAC address,
// canonicalizing MAC addresses to lowercase colon-separated format.
func ParseAndValidateTarget(target string) (targetType string, canonicalTarget string, err error) {
	clean := strings.TrimSpace(target)
	if clean == "" {
		return "", "", fmt.Errorf("target cannot be empty")
	}

	// 1. Check IPv4
	if ip := net.ParseIP(clean); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return "ip", ip4.String(), nil
		}
		return "", "", fmt.Errorf("invalid target %q: IPv6 addresses are not currently supported", clean)
	}

	// 2. Check standard MAC address delimiters
	if hw, err := net.ParseMAC(clean); err == nil && len(hw) == 6 {
		return "mac", hw.String(), nil
	}

	// 3. Check raw 12-hex MAC format without delimiters (e.g. aabbccddeeff)
	if len(clean) == 12 {
		formatted := fmt.Sprintf("%s:%s:%s:%s:%s:%s", clean[0:2], clean[2:4], clean[4:6], clean[6:8], clean[8:10], clean[10:12])
		if hw, err := net.ParseMAC(formatted); err == nil && len(hw) == 6 {
			return "mac", hw.String(), nil
		}
	}

	return "", "", fmt.Errorf("invalid target %q: must be a valid IPv4 address or MAC address", clean)
}

// ValidateScanMode validates and normalizes the exclusion scan mode.
func ValidateScanMode(mode string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(mode))
	switch norm {
	case types.ScanModeNormal, "normal":
		return types.ScanModeNormal, nil
	case types.ScanModeSkipDeep:
		return types.ScanModeSkipDeep, nil
	case types.ScanModeSkipQuick:
		return types.ScanModeSkipQuick, nil
	case types.ScanModeSkipAll:
		return types.ScanModeSkipAll, nil
	default:
		return "", fmt.Errorf("invalid scan mode %q: must be normal, skip_deep, skip_quick, or skip_all", mode)
	}
}

// GetScanExclusions returns all configured scan exclusions.
func (s *Storage) GetScanExclusions() ([]types.ScanExclusion, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query(`
		SELECT id, target, target_type, mac, scan_mode, notes, created_at, updated_at
		FROM scan_exclusions
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query scan exclusions: %w", err)
	}
	defer rows.Close()

	exclusions := make([]types.ScanExclusion, 0)
	for rows.Next() {
		var ex types.ScanExclusion
		var macVal, notesVal sql.NullString
		if err := rows.Scan(
			&ex.ID,
			&ex.Target,
			&ex.TargetType,
			&macVal,
			&ex.ScanMode,
			&notesVal,
			&ex.CreatedAt,
			&ex.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan exclusion row: %w", err)
		}
		if macVal.Valid {
			ex.MAC = macVal.String
		}
		if notesVal.Valid {
			ex.Notes = notesVal.String
		}
		exclusions = append(exclusions, ex)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed iterating scan exclusions: %w", err)
	}
	return exclusions, nil
}

// GetScanExclusionByTarget looks up a scan exclusion by target IP or MAC.
func (s *Storage) GetScanExclusionByTarget(target string) (*types.ScanExclusion, error) {
	clean := strings.TrimSpace(target)
	if clean == "" {
		return nil, nil
	}

	targetType, canonicalTarget, err := ParseAndValidateTarget(clean)
	if err != nil {
		canonicalTarget = strings.ToLower(clean)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	var ex types.ScanExclusion
	var macVal, notesVal sql.NullString
	query := `
		SELECT id, target, target_type, mac, scan_mode, notes, created_at, updated_at
		FROM scan_exclusions
		WHERE target = ?
	`
	args := []interface{}{canonicalTarget}
	if targetType == "mac" {
		query += ` OR mac = ?`
		args = append(args, canonicalTarget)
	}
	query += ` ORDER BY (target = ?) DESC LIMIT 1`
	args = append(args, canonicalTarget)

	err = s.db.QueryRow(query, args...).Scan(
		&ex.ID,
		&ex.Target,
		&ex.TargetType,
		&macVal,
		&ex.ScanMode,
		&notesVal,
		&ex.CreatedAt,
		&ex.UpdatedAt,
	)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to get scan exclusion by target: %w", err)
	}
	if macVal.Valid {
		ex.MAC = macVal.String
	}
	if notesVal.Valid {
		ex.Notes = notesVal.String
	}
	return &ex, nil
}

// AddScanExclusion creates or updates an exclusion rule and updates devices.scan_mode.
func (s *Storage) AddScanExclusion(target, scanMode, notes string) (*types.ScanExclusion, error) {
	targetType, canonicalTarget, err := ParseAndValidateTarget(target)
	if err != nil {
		return nil, err
	}

	mode, err := ValidateScanMode(scanMode)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	// If mode is normal (""), remove exclusion and reset devices.scan_mode
	if mode == types.ScanModeNormal {
		var exMAC string
		_ = tx.QueryRow("SELECT mac FROM scan_exclusions WHERE target = ?", canonicalTarget).Scan(&exMAC)
		if _, err := tx.Exec("DELETE FROM scan_exclusions WHERE target = ?", canonicalTarget); err != nil {
			return nil, fmt.Errorf("failed to delete scan exclusion: %w", err)
		}
		if err := syncDeviceScanModeLocked(tx, targetType, canonicalTarget, exMAC); err != nil {
			return nil, fmt.Errorf("failed to sync device scan mode: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("failed to commit: %w", err)
		}
		return &types.ScanExclusion{
			Target:     canonicalTarget,
			TargetType: targetType,
			ScanMode:   types.ScanModeNormal,
			Notes:      strings.TrimSpace(notes),
		}, nil
	}

	// Determine MAC if known
	resolvedMAC := ""
	if targetType == "mac" {
		resolvedMAC = canonicalTarget
	} else {
		// Look up device in DB to see if device with this IP exists and has a MAC
		var dMAC string
		err := tx.QueryRow("SELECT mac FROM devices WHERE ip = ? LIMIT 1", canonicalTarget).Scan(&dMAC)
		if err == nil && dMAC != "" {
			resolvedMAC = NormalizeMAC(dMAC)
		}
	}

	now := time.Now().UTC()
	// Insert or update scan_exclusions
	_, err = tx.Exec(`
		INSERT INTO scan_exclusions (target, target_type, mac, scan_mode, notes, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target) DO UPDATE SET
			target_type = excluded.target_type,
			mac = CASE WHEN excluded.mac != '' THEN excluded.mac ELSE scan_exclusions.mac END,
			scan_mode = excluded.scan_mode,
			notes = excluded.notes,
			updated_at = excluded.updated_at
	`, canonicalTarget, targetType, resolvedMAC, mode, strings.TrimSpace(notes), now, now)
	if err != nil {
		return nil, fmt.Errorf("failed to insert/update scan exclusion: %w", err)
	}

	// Sync devices.scan_mode
	if resolvedMAC != "" {
		if _, err := tx.Exec("UPDATE devices SET scan_mode = ? WHERE LOWER(REPLACE(mac, '-', ':')) = ?", mode, resolvedMAC); err != nil {
			return nil, fmt.Errorf("failed to update device scan mode by mac: %w", err)
		}
	}
	if targetType == "ip" {
		if _, err := tx.Exec("UPDATE devices SET scan_mode = ? WHERE ip = ?", mode, canonicalTarget); err != nil {
			return nil, fmt.Errorf("failed to update device scan mode by ip: %w", err)
		}
	}

	// Read back the saved row
	var ex types.ScanExclusion
	var macVal, notesVal sql.NullString
	if err := tx.QueryRow(`
		SELECT id, target, target_type, mac, scan_mode, notes, created_at, updated_at
		FROM scan_exclusions
		WHERE target = ?
	`, canonicalTarget).Scan(
		&ex.ID,
		&ex.Target,
		&ex.TargetType,
		&macVal,
		&ex.ScanMode,
		&notesVal,
		&ex.CreatedAt,
		&ex.UpdatedAt,
	); err != nil {
		return nil, fmt.Errorf("failed to read back scan exclusion: %w", err)
	}
	if macVal.Valid {
		ex.MAC = macVal.String
	}
	if notesVal.Valid {
		ex.Notes = notesVal.String
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit transaction: %w", err)
	}

	return &ex, nil
}

// syncDeviceScanModeLocked updates devices.scan_mode for devices matching target/mac
// by checking if any remaining active exclusion rules apply to them.
func syncDeviceScanModeLocked(tx *sql.Tx, targetType, target, mac string) error {
	normMAC := NormalizeMAC(mac)
	cleanIP := ""
	if targetType == "ip" {
		cleanIP = strings.TrimSpace(target)
	}

	// If we have an IP but no MAC, try to look up its MAC from devices table
	if normMAC == "" && cleanIP != "" {
		var devMAC string
		if err := tx.QueryRow("SELECT mac FROM devices WHERE ip = ? LIMIT 1", cleanIP).Scan(&devMAC); err == nil && devMAC != "" {
			normMAC = NormalizeMAC(devMAC)
		}
	}

	// If we have a MAC, check active exclusion rules for this host
	if normMAC != "" {
		// 1. Check if a MAC-level rule exists for this MAC
		var macMode string
		err := tx.QueryRow(`
			SELECT scan_mode FROM scan_exclusions
			WHERE (target_type = 'mac' AND target = ?) OR (mac != '' AND mac = ?)
			ORDER BY (target_type = 'mac') DESC
			LIMIT 1
		`, normMAC, normMAC).Scan(&macMode)
		if err != nil && err != sql.ErrNoRows {
			return err
		}

		if macMode != "" {
			// A MAC rule is active: set devices with this MAC to this mode
			if _, err := tx.Exec("UPDATE devices SET scan_mode = ? WHERE LOWER(REPLACE(mac, '-', ':')) = ?", macMode, normMAC); err != nil {
				return err
			}
			return nil
		}

		// 2. No MAC rule exists. For all devices with this MAC, check if individual IP rules exist
		rows, err := tx.Query("SELECT ip FROM devices WHERE LOWER(REPLACE(mac, '-', ':')) = ?", normMAC)
		if err != nil {
			return err
		}
		defer rows.Close()

		var ips []string
		for rows.Next() {
			var ip string
			if err := rows.Scan(&ip); err == nil && ip != "" {
				ips = append(ips, ip)
			}
		}
		rows.Close()

		for _, ip := range ips {
			var ipMode string
			_ = tx.QueryRow("SELECT scan_mode FROM scan_exclusions WHERE target_type = 'ip' AND target = ? LIMIT 1", ip).Scan(&ipMode)
			if _, err := tx.Exec("UPDATE devices SET scan_mode = ? WHERE ip = ?", ipMode, ip); err != nil {
				return err
			}
		}

		if cleanIP != "" {
			var ipMode string
			_ = tx.QueryRow("SELECT scan_mode FROM scan_exclusions WHERE target_type = 'ip' AND target = ? LIMIT 1", cleanIP).Scan(&ipMode)
			if _, err := tx.Exec("UPDATE devices SET scan_mode = ? WHERE ip = ?", ipMode, cleanIP); err != nil {
				return err
			}
		}
		return nil
	}

	// If we only have an IP and no MAC
	if cleanIP != "" {
		var ipMode string
		_ = tx.QueryRow("SELECT scan_mode FROM scan_exclusions WHERE target_type = 'ip' AND target = ? LIMIT 1", cleanIP).Scan(&ipMode)
		if _, err := tx.Exec("UPDATE devices SET scan_mode = ? WHERE ip = ?", ipMode, cleanIP); err != nil {
			return err
		}
	}

	return nil
}

// DeleteScanExclusion removes an exclusion by ID and clears devices.scan_mode.
func (s *Storage) DeleteScanExclusion(id int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	var target, targetType, mac string
	if err := tx.QueryRow("SELECT target, target_type, mac FROM scan_exclusions WHERE id = ?", id).Scan(&target, &targetType, &mac); err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("scan exclusion with id %d not found", id)
		}
		return fmt.Errorf("failed to find scan exclusion: %w", err)
	}

	if _, err := tx.Exec("DELETE FROM scan_exclusions WHERE id = ?", id); err != nil {
		return fmt.Errorf("failed to delete scan exclusion: %w", err)
	}

	if err := syncDeviceScanModeLocked(tx, targetType, target, mac); err != nil {
		return fmt.Errorf("failed to sync device scan mode: %w", err)
	}

	return tx.Commit()
}

// DeleteScanExclusionByTarget removes an exclusion matching target IP or MAC.
func (s *Storage) DeleteScanExclusionByTarget(target string) error {
	clean := strings.TrimSpace(target)
	if clean == "" {
		return fmt.Errorf("target cannot be empty")
	}

	_, canonicalTarget, err := ParseAndValidateTarget(clean)
	if err != nil {
		canonicalTarget = strings.ToLower(clean)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	var id int
	var targetType, mac string
	err = tx.QueryRow(`
		SELECT id, target_type, mac FROM scan_exclusions
		WHERE target = ?
		LIMIT 1
	`, canonicalTarget).Scan(&id, &targetType, &mac)
	if err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("scan exclusion for target %q not found", target)
		}
		return fmt.Errorf("failed to find scan exclusion: %w", err)
	}

	if _, err := tx.Exec("DELETE FROM scan_exclusions WHERE id = ?", id); err != nil {
		return fmt.Errorf("failed to delete scan exclusion: %w", err)
	}

	if err := syncDeviceScanModeLocked(tx, targetType, canonicalTarget, mac); err != nil {
		return fmt.Errorf("failed to sync device scan mode: %w", err)
	}

	return tx.Commit()
}

// linkPendingExclusionsTx links any pending IP exclusion to the device MAC within a transaction,
// and sets the device scan_mode according to any matching IP or MAC exclusion rule.
func (s *Storage) linkPendingExclusionsTx(tx *sql.Tx, device types.Device) error {
	if device.IP == "" || device.MAC == "" {
		return nil
	}
	normMAC := NormalizeMAC(device.MAC)
	if normMAC == "" {
		return nil
	}

	// 1. Check if an existing MAC exclusion exists for this device's MAC
	var macMode string
	macFound := false
	err := tx.QueryRow(`
		SELECT scan_mode FROM scan_exclusions
		WHERE (target_type = 'mac' AND target = ?) OR (mac != '' AND mac = ?)
		ORDER BY (target_type = 'mac') DESC
		LIMIT 1
	`, normMAC, normMAC).Scan(&macMode)
	if err == nil && macMode != "" {
		macFound = true
	}

	// 2. Check if a pending IP exclusion exists for this device's IP
	var id int
	var ipScanMode string
	err = tx.QueryRow(`
		SELECT id, scan_mode FROM scan_exclusions
		WHERE target = ? AND target_type = 'ip' AND (mac = '' OR mac IS NULL)
		LIMIT 1
	`, device.IP).Scan(&id, &ipScanMode)

	if err == nil {
		now := time.Now().UTC()
		if _, updateErr := tx.Exec(`
			UPDATE scan_exclusions
			SET mac = ?, updated_at = ?
			WHERE id = ?
		`, normMAC, now, id); updateErr != nil {
			return fmt.Errorf("failed to update scan exclusion mac: %w", updateErr)
		}
	} else if err != sql.ErrNoRows {
		return fmt.Errorf("failed to query pending scan exclusions: %w", err)
	}

	// 3. Determine effective scan mode for the device
	effectiveMode := ""
	if macFound {
		effectiveMode = macMode
	} else if err == nil && ipScanMode != "" {
		effectiveMode = ipScanMode
	} else {
		var existingIPMode string
		if ipErr := tx.QueryRow(`
			SELECT scan_mode FROM scan_exclusions
			WHERE target_type = 'ip' AND target = ?
			LIMIT 1
		`, device.IP).Scan(&existingIPMode); ipErr == nil {
			effectiveMode = existingIPMode
		}
	}

	if effectiveMode != "" {
		if _, updateDevErr := tx.Exec(`
			UPDATE devices
			SET scan_mode = ?
			WHERE LOWER(REPLACE(mac, '-', ':')) = ? OR ip = ?
		`, effectiveMode, normMAC, device.IP); updateDevErr != nil {
			return fmt.Errorf("failed to update device scan mode: %w", updateDevErr)
		}
	}

	return nil
}

// LinkPendingExclusionsOnDeviceDiscovery links any pending IP exclusion for device.IP to device.MAC.
func (s *Storage) LinkPendingExclusionsOnDeviceDiscovery(device types.Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback()

	if err := s.linkPendingExclusionsTx(tx, device); err != nil {
		return err
	}
	return tx.Commit()
}

// ResolveActiveExclusion resolves if an IP or MAC is excluded and returns its scan mode.
func (s *Storage) ResolveActiveExclusion(ip, mac string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if mac != "" {
		normMAC := NormalizeMAC(mac)
		var mode string
		err := s.db.QueryRow(`
			SELECT scan_mode FROM scan_exclusions
			WHERE (target_type = 'mac' AND target = ?) OR (mac != '' AND mac = ?)
			ORDER BY (target_type = 'mac') DESC
			LIMIT 1
		`, normMAC, normMAC).Scan(&mode)
		if err == nil && mode != "" {
			return mode, true
		}
	}

	if ip != "" {
		var mode string
		err := s.db.QueryRow(`
			SELECT scan_mode FROM scan_exclusions
			WHERE target_type = 'ip' AND target = ?
			LIMIT 1
		`, strings.TrimSpace(ip)).Scan(&mode)
		if err == nil && mode != "" {
			return mode, true
		}
	}

	return "", false
}

// GetQuickScanExclusions returns all scan exclusions configured with skip_quick or skip_all.
func (s *Storage) GetQuickScanExclusions() ([]types.ScanExclusion, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rows, err := s.db.Query(`
		SELECT id, target, target_type, mac, scan_mode, notes, created_at, updated_at
		FROM scan_exclusions
		WHERE scan_mode IN ('skip_quick', 'skip_all')
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query quick scan exclusions: %w", err)
	}
	defer rows.Close()

	exclusions := make([]types.ScanExclusion, 0)
	for rows.Next() {
		var ex types.ScanExclusion
		var macVal, notesVal sql.NullString
		if err := rows.Scan(
			&ex.ID,
			&ex.Target,
			&ex.TargetType,
			&macVal,
			&ex.ScanMode,
			&notesVal,
			&ex.CreatedAt,
			&ex.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan exclusion row: %w", err)
		}
		if macVal.Valid {
			ex.MAC = macVal.String
		}
		if notesVal.Valid {
			ex.Notes = notesVal.String
		}
		exclusions = append(exclusions, ex)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed iterating quick scan exclusions: %w", err)
	}
	return exclusions, nil
}

// GetQuickScanExcludedIPs returns a deduplicated, sorted list of IP addresses in the given CIDR
// that should be excluded from quick discovery sweeps (mode is skip_quick or skip_all).
func (s *Storage) GetQuickScanExcludedIPs(cidr string) ([]string, error) {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	excludedIPMap := make(map[string]bool)

	// 1. IP exclusions in scan_exclusions
	rows, err := s.db.Query(`
		SELECT target
		FROM scan_exclusions
		WHERE target_type = 'ip' AND scan_mode IN ('skip_quick', 'skip_all')
	`)
	if err == nil {
		for rows.Next() {
			var ipStr string
			if scanErr := rows.Scan(&ipStr); scanErr == nil {
				ip := net.ParseIP(ipStr)
				if ip != nil && ipNet.Contains(ip) {
					excludedIPMap[ipStr] = true
				}
			}
		}
		rows.Close()
	}

	// 2. MAC exclusions in scan_exclusions: find IPs for those MACs from devices table
	macRows, err := s.db.Query(`
		SELECT target, mac
		FROM scan_exclusions
		WHERE (target_type = 'mac' OR (mac != '' AND mac IS NOT NULL))
		  AND scan_mode IN ('skip_quick', 'skip_all')
	`)
	if err == nil {
		var macs []string
		for macRows.Next() {
			var target, mac string
			if scanErr := macRows.Scan(&target, &mac); scanErr == nil {
				if m := NormalizeMAC(target); m != "" {
					macs = append(macs, m)
				}
				if m := NormalizeMAC(mac); m != "" {
					macs = append(macs, m)
				}
			}
		}
		macRows.Close()

		for _, m := range macs {
			devRows, devErr := s.db.Query(`SELECT ip, COALESCE(ips, '[]') FROM devices WHERE LOWER(REPLACE(mac, '-', ':')) = ?`, m)
			if devErr == nil {
				for devRows.Next() {
					var pIP, ipsJSON string
					if devRows.Scan(&pIP, &ipsJSON) == nil {
						if ip := net.ParseIP(pIP); ip != nil && ipNet.Contains(ip) {
							excludedIPMap[pIP] = true
						}
						var atts []types.IPAttachment
						if json.Unmarshal([]byte(ipsJSON), &atts) == nil {
							for _, att := range atts {
								if aIP := net.ParseIP(att.IP); aIP != nil && ipNet.Contains(aIP) {
									excludedIPMap[att.IP] = true
								}
							}
						}
					}
				}
				devRows.Close()
			}
		}
	}

	// 3. Devices with scan_mode in skip_quick or skip_all
	devRows, err := s.db.Query(`SELECT ip, COALESCE(ips, '[]') FROM devices WHERE scan_mode IN ('skip_quick', 'skip_all')`)
	if err == nil {
		for devRows.Next() {
			var pIP, ipsJSON string
			if devRows.Scan(&pIP, &ipsJSON) == nil {
				if ip := net.ParseIP(pIP); ip != nil && ipNet.Contains(ip) {
					excludedIPMap[pIP] = true
				}
				var atts []types.IPAttachment
				if json.Unmarshal([]byte(ipsJSON), &atts) == nil {
					for _, att := range atts {
						if aIP := net.ParseIP(att.IP); aIP != nil && ipNet.Contains(aIP) {
							excludedIPMap[att.IP] = true
						}
					}
				}
			}
		}
		devRows.Close()
	}

	result := make([]string, 0, len(excludedIPMap))
	for ip := range excludedIPMap {
		result = append(result, ip)
	}
	sort.Strings(result)
	return result, nil
}
