const test = require('node:test');
const assert = require('node:assert/strict');
const {
  shouldSyncSidebarForm,
  isElementProtectedFromTimeUpdate,
  formatLastDeepScan,
  formatSidebarIPDisplay,
  ipToComparable,
  getEffectiveRowIP,
  getOrderedAttachments,
  getNetworkColorKey,
  resolveDeviceRow,
  findSubrowForDeviceRow,
} = require('./device-operation-state.js');

test('shouldSyncSidebarForm rejects sync when user has unsaved edits', () => {
  assert.equal(shouldSyncSidebarForm({ hasUnsavedChanges: true, isFormFocused: false }), false);
  assert.equal(shouldSyncSidebarForm({ hasUnsavedChanges: true, isFormFocused: true }), false);
});

test('shouldSyncSidebarForm rejects sync when user is actively focused on form input', () => {
  assert.equal(shouldSyncSidebarForm({ hasUnsavedChanges: false, isFormFocused: true }), false);
});

test('shouldSyncSidebarForm permits sync when form is clean and unfocused', () => {
  assert.equal(shouldSyncSidebarForm({ hasUnsavedChanges: false, isFormFocused: false }), true);
});

test('isElementProtectedFromTimeUpdate protects elements inside scanning containers', () => {
  const insideSpinner = {
    closest: selector => (selector === '.deep-scan-progress' ? {} : null),
  };
  const insideScanning = {
    closest: selector => (selector === '.scanning' ? {} : null),
  };
  const normalElement = {
    closest: () => null,
  };

  assert.equal(isElementProtectedFromTimeUpdate(insideSpinner), true);
  assert.equal(isElementProtectedFromTimeUpdate(insideScanning), true);
  assert.equal(isElementProtectedFromTimeUpdate(normalElement), false);
  assert.equal(isElementProtectedFromTimeUpdate(null), true);
});

test('formatLastDeepScan returns spinner markup and no relative-time attribute when scanning', () => {
  const result = formatLastDeepScan('2026-10-09T18:00:00Z', true);
  assert.equal(result.hasRelativeTime, false);
  assert.match(result.html, /class="deep-scan-progress"/);
  assert.match(result.html, /Scanning services\.\.\./);
  assert.doesNotMatch(result.html, /data-relative-time/);
});

test('formatLastDeepScan returns timestamp with relative-time child when not scanning', () => {
  const result = formatLastDeepScan('2026-10-09T18:00:00Z', false);
  assert.equal(result.hasRelativeTime, true);
  assert.equal(typeof result.unix, 'number');
  assert.match(result.html, /data-relative-time=/);
  assert.doesNotMatch(result.html, /class="deep-scan-progress"/);
});

test('formatLastDeepScan returns Never when timestamp is missing or invalid', () => {
  assert.deepEqual(formatLastDeepScan('', false), {
    html: 'Never',
    hasRelativeTime: false,
    unix: null,
  });
  assert.deepEqual(formatLastDeepScan(null, false), {
    html: 'Never',
    hasRelativeTime: false,
    unix: null,
  });
  assert.deepEqual(formatLastDeepScan('invalid-date', false), {
    html: 'Never',
    hasRelativeTime: false,
    unix: null,
  });
});

test('formatSidebarIPDisplay safely handles string ips from DOM dataset without crashing', () => {
  // Case from bug report: data.ips is a string "192.168.1.50" from dataset
  const res = formatSidebarIPDisplay({ ip: '192.168.1.50', ips: '192.168.1.50' });
  assert.equal(res.isHTML, false);
  assert.equal(res.text, '192.168.1.50');
});

test('formatSidebarIPDisplay renders multi-IP HTML when ips is an array with > 1 items', () => {
  const res = formatSidebarIPDisplay({
    ip: '10.0.0.10',
    ips: [
      { ip: '10.0.0.10', network_name: 'Home LAN' },
      { ip: '10.0.0.20', network_name: 'Home LAN' },
    ],
  });
  assert.equal(res.isHTML, true);
  assert.match(res.html, /10\.0\.0\.10/);
  assert.match(res.html, /10\.0\.0\.20/);
  assert.match(res.html, /Home LAN/);
});

test('formatSidebarIPDisplay renders multi-IP HTML when ipsJson string contains > 1 items', () => {
  const res = formatSidebarIPDisplay({
    ip: '10.0.0.10',
    ips: '10.0.0.10,10.0.0.20',
    ipsJson: '[{"ip":"10.0.0.10","network_name":"Home LAN"},{"ip":"10.0.0.20","network_name":"Home LAN"}]',
  });
  assert.equal(res.isHTML, true);
  assert.match(res.html, /10\.0\.0\.10/);
  assert.match(res.html, /10\.0\.0\.20/);
});

test('formatSidebarIPDisplay falls back to dash for empty device data', () => {
  const res = formatSidebarIPDisplay({});
  assert.equal(res.isHTML, false);
  assert.equal(res.text, '—');
});

test('ipToComparable formats IPv4 into zero-padded comparable string', () => {
  assert.equal(ipToComparable('10.0.0.1'), '010.000.000.001');
  assert.equal(ipToComparable('10.0.4.1'), '010.000.004.001');
  assert.equal(ipToComparable('10.0.0.1') < ipToComparable('10.0.4.1'), true);
});

test('getEffectiveRowIP selects matching subnet IP when network filter is active', () => {
  const dataset = {
    ip: '10.0.4.1',
    ipsJson: '[{"ip":"10.0.4.1","network_name":"VLAN 4"},{"ip":"10.0.0.1","network_name":"Home LAN"}]',
  };

  // When filtered on Home LAN, the row's effective sort IP must be 10.0.0.1 (not 10.0.4.1)
  assert.equal(getEffectiveRowIP(dataset, ['home lan']), '10.0.0.1');

  // When filtered on CIDR '10.0.0.0/24', must match 10.0.0.1 via CIDR containment
  assert.equal(getEffectiveRowIP(dataset, ['10.0.0.0/24']), '10.0.0.1');

  // When filtered on VLAN 4, returns 10.0.4.1
  assert.equal(getEffectiveRowIP(dataset, ['vlan 4']), '10.0.4.1');

  // When All Networks (empty active filter), sorts based on lowest IP (10.0.0.1)
  assert.equal(getEffectiveRowIP(dataset, []), '10.0.0.1');

  // When filter doesn't match, falls back to lowest IP
  assert.equal(getEffectiveRowIP(dataset, ['tailscale']), '10.0.0.1');
});

test('getOrderedAttachments orders matching subnet attachments first when filtered', () => {
  const dataset = {
    ip: '10.0.4.1',
    ipsJson: '[{"ip":"10.0.4.1","network_name":"VLAN 4"},{"ip":"10.0.0.1","network_name":"Home LAN"}]',
  };

  // When filtered on Home LAN, Home LAN (10.0.0.1) attachment moves to index 0
  const ordered = getOrderedAttachments(dataset, ['home lan']);
  assert.equal(ordered.length, 2);
  assert.equal(ordered[0].ip, '10.0.0.1');
  assert.equal(ordered[0].network_name, 'Home LAN');
  assert.equal(ordered[1].ip, '10.0.4.1');
  assert.equal(ordered[1].network_name, 'VLAN 4');

  // When filtered on CIDR '10.0.0.0/24', 10.0.0.1 moves to index 0
  const orderedCIDR = getOrderedAttachments(dataset, ['10.0.0.0/24']);
  assert.equal(orderedCIDR[0].ip, '10.0.0.1');

  // When All Networks (empty filter), attachments are ordered by lowest IP first
  const original = getOrderedAttachments(dataset, []);
  assert.equal(original[0].ip, '10.0.0.1');
  assert.equal(original[1].ip, '10.0.4.1');
});

test('effective IP ordering compares correctly with or without network filter', () => {
  const rowA = {
    ip: '10.0.4.1',
    ipsJson: '[{"ip":"10.0.4.1","network_name":"VLAN 4"},{"ip":"10.0.0.1","network_name":"Home LAN"}]',
  };
  const rowB = {
    ip: '10.0.0.15',
    ipsJson: '[{"ip":"10.0.0.15","network_name":"Home LAN"}]',
  };

  // Even without network filter: rowA's lowest IP is 10.0.0.1, so rowA comes BEFORE rowB (10.0.0.15)!
  const noFilterA = ipToComparable(getEffectiveRowIP(rowA, []));
  const noFilterB = ipToComparable(getEffectiveRowIP(rowB, []));
  assert.equal(noFilterA < noFilterB, true);

  // With Home LAN filter: rowA effective IP is 10.0.0.1, so rowA still comes BEFORE rowB (10.0.0.15)!
  const filteredA = ipToComparable(getEffectiveRowIP(rowA, ['home lan']));
  const filteredB = ipToComparable(getEffectiveRowIP(rowB, ['home lan']));
  assert.equal(filteredA < filteredB, true);
});

test('getNetworkColorKey maps common networks to expected theme colors and falls back deterministically', () => {
  assert.equal(getNetworkColorKey('LAN'), 'blue');
  assert.equal(getNetworkColorKey('Home LAN'), 'blue');
  assert.equal(getNetworkColorKey('DMZ'), 'pink');
  assert.equal(getNetworkColorKey('IoT LAN'), 'amber');
  assert.equal(getNetworkColorKey('Guest WiFi'), 'purple');
  assert.equal(getNetworkColorKey('Tailscale'), 'cyan');
  assert.equal(getNetworkColorKey('Management'), 'emerald');

  // Empty or invalid
  assert.equal(getNetworkColorKey(''), 'neutral');
  assert.equal(getNetworkColorKey(null), 'neutral');

  // Custom arbitrary name produces consistent deterministic color
  const customColor1 = getNetworkColorKey('Lab-VLAN-99');
  const customColor2 = getNetworkColorKey('Lab-VLAN-99');
  assert.equal(customColor1, customColor2);
  assert.notEqual(customColor1, 'neutral');

  // Semiprivate must match server-rendered emerald and not collide with guestwifi (purple)
  assert.equal(getNetworkColorKey('guestwifi'), 'purple');
  assert.equal(getNetworkColorKey('semiprivate'), 'emerald');
  assert.notEqual(getNetworkColorKey('semiprivate'), getNetworkColorKey('guestwifi'));
});

test('resolveDeviceRow resolves parent device-row when clicking subrow or child elements', () => {
  const mainRow = {
    classList: { contains: cls => cls === 'device-row' },
    dataset: { ip: '10.0.0.1' },
    nextElementSibling: null,
  };
  const subrow = {
    classList: { contains: cls => cls === 'device-subrow' },
    dataset: { ip: '10.0.0.1' },
    previousElementSibling: mainRow,
  };
  mainRow.nextElementSibling = subrow;

  const sshIndicator = {
    closest: selector => {
      if (selector === '.device-subrow') return subrow;
      if (selector === '.device-row') return null;
      return null;
    },
  };
  const mainRowCell = {
    closest: selector => {
      if (selector === '.device-row') return mainRow;
      if (selector === '.device-subrow') return null;
      return null;
    },
  };

  // Clicking an element in the subrow (like SSH indicator) resolves to the mainRow
  assert.equal(resolveDeviceRow(sshIndicator), mainRow);

  // Clicking subrow directly resolves to mainRow
  assert.equal(resolveDeviceRow(subrow), mainRow);

  // Clicking element in mainRow resolves to mainRow
  assert.equal(resolveDeviceRow(mainRowCell), mainRow);

  // Clicking mainRow directly resolves to mainRow
  assert.equal(resolveDeviceRow(mainRow), mainRow);

  // Outside element resolves to null
  const outsideEl = { closest: () => null };
  assert.equal(resolveDeviceRow(outsideEl), null);
});

test('findSubrowForDeviceRow finds corresponding subrow element', () => {
  const mainRow = {
    dataset: { ip: '10.0.0.1' },
    nextElementSibling: null,
  };
  const subrow = {
    classList: { contains: cls => cls === 'device-subrow' },
    dataset: { ip: '10.0.0.1' },
  };
  mainRow.nextElementSibling = subrow;

  assert.equal(findSubrowForDeviceRow(mainRow), subrow);
});

test('resolveDeviceRow and findSubrowForDeviceRow escape selector values via CSS.escape', () => {
  const prevCSS = globalThis.CSS;
  const escapedInputs = [];
  globalThis.CSS = {
    escape(val) {
      escapedInputs.push(val);
      return String(val).replace(/([^\w-])/g, '\\$1');
    },
  };

  try {
    const maliciousIP = '10.0.0.1"], .evil[data-x="';
    const seenSelectors = [];
    const expectedRow = { classList: { contains: () => false }, dataset: { ip: maliciousIP } };
    const expectedSubrow = { classList: { contains: () => false }, dataset: { ip: maliciousIP } };
    const doc = {
      querySelector(sel) {
        seenSelectors.push(sel);
        if (sel.startsWith('.device-row')) return expectedRow;
        if (sel.startsWith('.device-subrow')) return expectedSubrow;
        return null;
      },
    };

    assert.equal(resolveDeviceRow(maliciousIP, doc), expectedRow);
    assert.equal(findSubrowForDeviceRow({ dataset: { ip: maliciousIP }, nextElementSibling: null }, doc), expectedSubrow);
    assert.ok(escapedInputs.includes(maliciousIP), 'expected CSS.escape to be called');
    for (const sel of seenSelectors) {
      assert.doesNotMatch(sel, /(^|[^\\])\.evil/);
      assert.match(sel, /\\"/);
    }
  } finally {
    if (prevCSS === undefined) {
      delete globalThis.CSS;
    } else {
      globalThis.CSS = prevCSS;
    }
  }
});
