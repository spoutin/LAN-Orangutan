// Theme

// applyTheme switches the theme with transitions turned off for the switch, so
// every element changes at the same instant. Left on, some elements fade over
// their own transition while others (the page background) snap immediately,
// which reads as the page changing in pieces.
function applyTheme(theme) {
    const root = document.documentElement;
    // Do this synchronously with forced reflows rather than on an animation
    // frame: requestAnimationFrame does not fire in a background tab, which
    // would leave transitions disabled if the tab lost focus mid-switch.
    root.classList.add('theme-switching');
    void root.offsetWidth;                 // commit "transitions off"
    root.setAttribute('data-theme', theme);
    void root.offsetWidth;                 // commit the new theme instantly
    root.classList.remove('theme-switching'); // restore transitions for hover
    localStorage.setItem('theme', theme);
    syncThemeRadios(theme);
    updateThemeToggle(theme);
}

// Keep the Settings page's Light/Dark/Auto radios showing the theme that is
// actually applied. Without this they are checked from the server's config
// default, so a browser that pinned Light/Dark with the header button would
// still show "Auto" selected and leave the user unable to tell what is active
// (or to re-pick a value that already looks chosen). A no-op on pages without
// the radios (the dashboard).
function syncThemeRadios(theme) {
    document.querySelectorAll('input[name="theme"]').forEach(function (radio) {
        radio.checked = radio.value === theme;
    });
}

// Icons and labels for the header theme button, one per state. The icon always
// changes on click, so cycling into Auto is visibly different even when Auto
// happens to match the current system look (a sun for light, a moon for dark, a
// monitor for "follow the system"). Feather-style strokes, currentColor so they
// sit on the header in either theme.
const THEME_TOGGLE = {
    light: {
        title: 'Theme: Light — click for Dark',
        icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>'
    },
    dark: {
        title: 'Theme: Dark — click for Auto',
        icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>'
    },
    auto: {
        title: 'Theme: Auto (follows your system) — click for Light',
        icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>'
    }
};

// Point the header button(s) at the state the given theme will land on, so the
// icon and tooltip always describe what is actually active.
function updateThemeToggle(theme) {
    const state = THEME_TOGGLE[theme] ? theme : 'auto';
    document.querySelectorAll('.theme-toggle').forEach(function (btn) {
        btn.innerHTML = THEME_TOGGLE[state].icon;
        btn.setAttribute('title', THEME_TOGGLE[state].title);
        btn.setAttribute('aria-label', THEME_TOGGLE[state].title);
    });
}

// The header button cycles light -> dark -> auto -> light, matching the three
// choices on the settings page so the two controls can never disagree. The icon
// changes on every click (see updateThemeToggle), so landing on Auto is always
// a visible change even when Auto looks like the current system theme.
function toggleTheme() {
    const current = document.documentElement.getAttribute('data-theme');
    const next = current === 'light' ? 'dark' : current === 'dark' ? 'auto' : 'light';
    applyTheme(next);
}

// Initialize theme
(function() {
    const saved = localStorage.getItem('theme');
    if (saved) {
        document.documentElement.setAttribute('data-theme', saved);
        // Reflect the real (localStorage) choice in the Settings radios, which
        // the server rendered from the config default and would otherwise show
        // a value the browser is not actually using.
        syncThemeRadios(saved);
    }
    // Point the header button at whatever is actually active (the saved choice,
    // or the server's config default when nothing is saved).
    updateThemeToggle(document.documentElement.getAttribute('data-theme') || 'auto');
})();

// Accent colour. Blue is the default. Orange is the stylesheet's base and
// carries no attribute; every other accent (including blue) sets data-accent,
// which the stylesheet turns into the accent for both light and dark. The
// choice is stored so it applies on every page and every visit.
function applyAccent(name) {
    name = name || 'blue';
    if (name === 'orange') {
        document.documentElement.removeAttribute('data-accent');
    } else {
        document.documentElement.setAttribute('data-accent', name);
    }
    localStorage.setItem('accent', name);
}

// setAccent is called from the settings swatches: apply and mark the active one.
function setAccent(name) {
    applyAccent(name);
    document.querySelectorAll('.accent-swatch').forEach(function(sw) {
        sw.classList.toggle('active', sw.dataset.accent === name);
    });
}

(function() {
    applyAccent(localStorage.getItem('accent'));
    // Mark the active swatch on the settings page once it has rendered.
    document.addEventListener('DOMContentLoaded', function() {
        const current = localStorage.getItem('accent') || 'blue';
        document.querySelectorAll('.accent-swatch').forEach(function(sw) {
            sw.classList.toggle('active', sw.dataset.accent === current);
        });
    });
})();

// Toast notifications & Error Details
let currentToastDetails = null;
let toastTimeout = null;

function showToast(message, type = 'info', duration = null, details = null) {
    const toast = document.getElementById('toast');
    if (!toast) return;

    if (toastTimeout) {
        clearTimeout(toastTimeout);
        toastTimeout = null;
    }

    currentToastDetails = details || (type === 'error' ? { title: 'Error Details', error: message } : null);

    const isError = type === 'error';
    const isWarning = type === 'warning';

    if (duration == null) {
        duration = (isError || isWarning) ? 10000 : 3500;
    }

    const clickHint = (isError || currentToastDetails) ? ' <span style="opacity: 0.85; font-size: 0.8rem; margin-left: 0.5rem; text-decoration: underline;">(Click for details)</span>' : '';
    toast.innerHTML = `<span class="toast-message">${escapeHtml(message)}</span>${clickHint}`;
    toast.className = 'toast ' + type + ' show';

    if (isError || currentToastDetails) {
        toast.style.cursor = 'pointer';
        toast.title = 'Click to view full error details';
        toast.onclick = () => openErrorDetailsModal(currentToastDetails);
    } else {
        toast.style.cursor = 'default';
        toast.removeAttribute('title');
        toast.onclick = null;
    }

    toastTimeout = setTimeout(() => {
        toast.classList.remove('show');
        toastTimeout = null;
    }, duration);
}

function openErrorDetailsModal(details) {
    if (!details) return;
    const modal = document.getElementById('error-details-modal');
    if (!modal) return;

    const titleEl = document.getElementById('error-modal-title');
    const metaEl = document.getElementById('error-modal-meta');
    const targetBox = document.getElementById('error-modal-target-box');
    const targetEl = document.getElementById('error-modal-target');
    const textEl = document.getElementById('error-modal-text');

    if (titleEl) titleEl.textContent = details.title || 'Error Details';
    if (metaEl) {
        const timeStr = details.timestamp ? new Date(details.timestamp).toLocaleString() : new Date().toLocaleString();
        metaEl.textContent = `Occurred: ${timeStr}`;
    }

    if (details.ip || details.target) {
        if (targetBox) targetBox.style.display = 'block';
        if (targetEl) targetEl.textContent = details.ip || details.target;
    } else if (targetBox) {
        targetBox.style.display = 'none';
    }

    if (textEl) {
        textEl.textContent = details.error || details.message || 'No additional error details recorded';
    }

    modal.style.display = 'flex';
}

function closeErrorDetailsModal() {
    const modal = document.getElementById('error-details-modal');
    if (modal) modal.style.display = 'none';
}

function copyErrorDetails() {
    const textEl = document.getElementById('error-modal-text');
    if (textEl && textEl.textContent) {
        navigator.clipboard.writeText(textEl.textContent).then(() => {
            showToast('Error copied to clipboard', 'success');
        });
    }
}

function openLogsModalForError() {
    const target = document.getElementById('error-modal-target')?.textContent;
    closeErrorDetailsModal();
    openLogsModal(target || '');
}

// Logs Modal
let currentLogsQuery = '';
let logsFilterTimeout = null;

function openLogsModal(initialQuery = '') {
    const modal = document.getElementById('logs-modal');
    if (!modal) return;

    const searchInput = document.getElementById('logs-search-input');
    if (searchInput) {
        searchInput.value = initialQuery;
        currentLogsQuery = initialQuery;
    }

    modal.style.display = 'flex';
    fetchAndRenderLogs();
}

function closeLogsModal() {
    const modal = document.getElementById('logs-modal');
    if (modal) modal.style.display = 'none';
}

function filterLogsDebounced() {
    if (logsFilterTimeout) clearTimeout(logsFilterTimeout);
    logsFilterTimeout = setTimeout(() => {
        currentLogsQuery = (document.getElementById('logs-search-input')?.value || '').trim();
        fetchAndRenderLogs();
    }, 250);
}

async function fetchAndRenderLogs() {
    const container = document.getElementById('logs-terminal-content');
    const counter = document.getElementById('logs-status-counter');
    const levelSelect = document.getElementById('logs-level-select');
    const level = levelSelect ? levelSelect.value : 'all';
    const q = currentLogsQuery;

    let url = `/api/logs?limit=300`;
    if (q) url += `&q=${encodeURIComponent(q)}`;
    if (level && level !== 'all') url += `&level=${encodeURIComponent(level)}`;

    try {
        const res = await fetch(url);
        const data = await res.json();
        if (!data.success) {
            if (container) container.innerHTML = `<div style="color: var(--danger, #d9483f);">Failed to load logs: ${escapeHtml(data.error || 'Server error')}</div>`;
            return;
        }

        const entries = data.data || [];
        if (counter) {
            counter.textContent = `${entries.length} log line${entries.length === 1 ? '' : 's'}${q ? ` matching "${q}"` : ''}`;
        }

        if (entries.length === 0) {
            if (container) container.innerHTML = `<div style="color: var(--text-muted); padding: 2rem 0; text-align: center;">No log entries found${q ? ` matching "${escapeHtml(q)}"` : ''}</div>`;
            return;
        }

        const reversed = [...entries].reverse();
        if (container) {
            container.innerHTML = reversed.map(e => {
                const date = new Date(e.timestamp);
                const timeStr = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
                let levelBadge = '';
                if (e.level === 'error') {
                    levelBadge = `<span style="background: rgba(217, 72, 63, 0.2); color: #e05c5c; padding: 1px 5px; border-radius: 3px; font-weight: bold; font-size: 0.75rem;">ERROR</span>`;
                } else if (e.level === 'warn') {
                    levelBadge = `<span style="background: rgba(224, 132, 44, 0.2); color: #e0842c; padding: 1px 5px; border-radius: 3px; font-weight: bold; font-size: 0.75rem;">WARN</span>`;
                } else {
                    levelBadge = `<span style="background: rgba(47, 127, 212, 0.15); color: #2f7fd4; padding: 1px 5px; border-radius: 3px; font-weight: bold; font-size: 0.75rem;">INFO</span>`;
                }
                return `<div class="log-line" style="margin-bottom: 4px; display: flex; gap: 0.75rem; align-items: baseline;">
                    <span style="color: var(--text-muted); flex-shrink: 0; font-size: 0.8rem;">${timeStr}</span>
                    <span style="flex-shrink: 0;">${levelBadge}</span>
                    <span style="word-break: break-all; flex-grow: 1;">${escapeHtml(e.message)}</span>
                </div>`;
            }).join('');
            const terminalContainer = document.getElementById('logs-terminal-container');
            if (terminalContainer) {
                terminalContainer.scrollTop = terminalContainer.scrollHeight;
            }
        }
    } catch (err) {
        if (container) container.innerHTML = `<div style="color: var(--danger, #d9483f);">Error loading logs: ${escapeHtml(err.message)}</div>`;
    }
}

function copyLogsToClipboard() {
    const lines = Array.from(document.querySelectorAll('#logs-terminal-content .log-line'));
    if (!lines || lines.length === 0) return;
    const text = lines.map(l => l.innerText.replace(/\s+/g, ' ').trim()).join('\n');
    navigator.clipboard.writeText(text).then(() => {
        showToast('Logs copied to clipboard', 'success');
    });
}

// API helper
async function api(action, params = {}, method = 'GET') {
    let url = `/api/${action}`;
    const options = { method };
    if (method === 'GET') {
        const queryParams = Object.keys(params).map(key => `${key}=${encodeURIComponent(params[key])}`).join('&');
        if (queryParams) url += `?${queryParams}`;
    } else {
        options.headers = { 'Content-Type': 'application/json' };
        options.body = JSON.stringify(params);
    }
    try {
        const response = await fetch(url, options);
        const text = await response.text();
        if (!response.ok) {
            // Try to parse error from response body
            try {
                const errData = JSON.parse(text);
                if (response.status === 429) {
                    throw new Error(errData.error || 'Rate limited - please wait before scanning again');
                }
                throw new Error(errData.error || `HTTP error: ${response.status}`);
            } catch (parseErr) {
                if (parseErr.message.includes('Rate limited') || parseErr.message.includes('rate limited')) {
                    throw parseErr;
                }
                throw new Error(`HTTP error: ${response.status}`);
            }
        }
        if (!text) throw new Error('Empty response');
        return JSON.parse(text);
    } catch (error) {
        console.error('API error:', error);
        throw error;
    }
}

// Network scanning
//
// Scans run in the background on the server and the page polls for progress.
// A large network takes minutes, which is far too long to hold a request open.
const SCAN_POLL_MS = 1000;
let activeScanProgress = null;

const scanCoordinator = {
    timer: null,
    isPolling: false,
    activeProgress: null,
    refreshedNetworkKeys: new Set(),
    listeners: new Set(),

    start() {
        if (this.timer) return;
        this.refreshedNetworkKeys.clear();
        this.poll();
        this.timer = setInterval(() => this.poll(), SCAN_POLL_MS);
    },

    stop() {
        if (this.timer) {
            clearInterval(this.timer);
            this.timer = null;
        }
    },

    addListener(fn) {
        this.listeners.add(fn);
        if (this.activeProgress) {
            try { fn(this.activeProgress); } catch (_) {}
        }
    },

    removeListener(fn) {
        this.listeners.delete(fn);
    },

    notifyListeners(progress) {
        for (const listener of this.listeners) {
            try { listener(progress); } catch (_) {}
        }
    },

    async poll() {
        if (this.isPolling) return;
        this.isPolling = true;
        try {
            const res = await api('scan/progress');
            const progress = res?.data;
            if (!progress) return;
            this.activeProgress = progress;
            activeScanProgress = progress;
            this.notifyListeners(progress);

            if (progress.status !== 'running') {
                this.stop();
                if (!progress.automatic) {
                    reportScanOutcome(progress);
                } else if (window.scanRefresh?.automaticScanFailureMessage) {
                    const failMsg = window.scanRefresh.automaticScanFailureMessage(progress);
                    if (failMsg) {
                        showToast(failMsg, 'warning');
                    }
                }
                if (document.getElementById('devices-tbody')) {
                    await refreshInPlace();
                } else if (typeof refreshConfiguredNetworksInPlace === 'function') {
                    await refreshConfiguredNetworksInPlace();
                }
                return;
            }

            // While the scan is running across scheduled networks, keep the table frozen on
            // pre-scan data and defer table replacement until the entire scan is complete.
            if (window.scanRefresh?.shouldDeferTableRefreshDuringScan && window.scanRefresh.shouldDeferTableRefreshDuringScan(progress)) {
                return;
            }

            const completedNetworks = window.scanRefresh?.completedNetworkKeys
                ? window.scanRefresh.completedNetworkKeys(progress)
                : [];
            if (completedNetworks.some(key => !this.refreshedNetworkKeys.has(key))) {
                completedNetworks.forEach(key => this.refreshedNetworkKeys.add(key));
                if (document.getElementById('devices-tbody')) {
                    await refreshInPlace();
                } else if (typeof refreshConfiguredNetworksInPlace === 'function') {
                    await refreshConfiguredNetworksInPlace();
                }
            }
        } catch (_) {
        } finally {
            this.isPolling = false;
        }
    }
};

function formatSeconds(total) {
    const s = Math.max(0, Math.round(total));
    return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, '0')}s`;
}

async function cancelScan() {
    try {
        await api('scan/cancel', {}, 'POST');
        showToast('Scan cancelled', 'warning');
    } catch (e) {
        showToast('Could not cancel: ' + e.message, 'error');
    }
}

// Reports the outcome of a finished job. Networks that were rate limited or
// failed are surfaced rather than being hidden behind a success message.
function reportScanOutcome(p) {
	if (p.targeted_deep_scan) {
		if (p.status === 'cancelled') {
			showToast('Service rescan cancelled', 'warning');
			return;
		}
		const host = p.last_port_scan_host || {};
		if (host.error) {
			showToast('Service rescan failed: ' + host.error, 'error', 10000, {
				title: `Service Rescan Failed (${host.ip || 'Device'})`,
				target: host.ip,
				error: host.error,
				timestamp: new Date().toISOString()
			});
			return;
		}
		showToast('Service rescan complete', 'success');
		return;
	}
	const scanned = (p.networks || []).filter(n => n.status === 'scanned');
	const failed = (p.networks || []).filter(n => !n.is_supplemental && n.status === 'failed');
    if (p.status === 'cancelled') {
        showToast('Scan cancelled', 'warning');
        if (scanned.length) setTimeout(refreshAfterScan, 1000);
        return;
    }
    if (scanned.length === 0) {
        const reason = (p.networks || []).find(n => n.error)?.error;
        showToast(reason ? 'Scan failed: ' + reason : 'No networks could be scanned', 'warning');
        return;
    }
    const msg = window.scanRefresh?.formatScanCompletionSummary
        ? window.scanRefresh.formatScanCompletionSummary(p)
        : `Found ${p.device_count} device${p.device_count === 1 ? '' : 's'}`;
    const toastType = failed.length > 0 ? 'warning' : 'success';
    showToast(msg, toastType);
    setTimeout(refreshAfterScan, 1000);
}

// refreshAfterScan brings in the newly discovered devices without throwing away
// the user's scroll position, search text or filters.
async function refreshAfterScan() {
    if (typeof refreshScansData === 'function') {
        refreshScansData();
    }
    if (!(await refreshInPlace())) {
        if (!document.getElementById('live-progress-card')) {
            location.reload();
        }
    }
}

function setNetworkScanningUI(target) {
    const spinnerSvg = '<svg class="spinner-svg" width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="2" x2="12" y2="6"/><line x1="12" y1="18" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="7.76" y2="7.76"/><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="6" y2="12"/><line x1="18" y1="12" x2="22" y2="12"/><line x1="4.93" y1="19.07" x2="7.76" y2="16.24"/><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"/></svg>';

    if (target === 'all') {
        const scanAllBtn = document.querySelector('.btn-scan-all');
        if (scanAllBtn) {
            scanAllBtn.classList.add('scanning');
            scanAllBtn.disabled = true;
            scanAllBtn.innerHTML = `${spinnerSvg} <span>Scanning...</span>`;
        }
    }

    document.querySelectorAll('.sidebar-net-item').forEach(item => {
        const cidr = item.dataset?.cidr || item.querySelector('.sidebar-net-cidr')?.textContent?.trim();
        if (target === 'all' || target === cidr) {
            const statusEl = item.querySelector('.sidebar-net-status');
            if (statusEl) {
                statusEl.className = 'sidebar-net-status scanning';
                statusEl.removeAttribute('title');
                statusEl.innerHTML = `${spinnerSvg} Scanning...`;
            }
        }
    });

    document.querySelectorAll('.scan-ticker-chip').forEach(chip => {
        const cidr = chip.dataset?.cidr;
        if (target === 'all' || target === cidr) {
            chip.classList.add('scanning');
            const timeEl = chip.querySelector('.ticker-net-time');
            if (timeEl) timeEl.textContent = 'scanning...';
            const btn = chip.querySelector('.btn-ticker-scan');
            if (btn) {
                btn.disabled = true;
                btn.innerHTML = '<svg class="spinner-svg" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="2" x2="12" y2="6"/><line x1="12" y1="18" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="7.76" y2="7.76"/><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="6" y2="12"/><line x1="18" y1="12" x2="22" y2="12"/><line x1="4.93" y1="19.07" x2="7.76" y2="16.24"/><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"/></svg>';
            }
        }
    });
}

async function runScan(target, mode = 'quick') {
    setNetworkScanningUI(target);
    try {
        await api(`scan/start?network=${encodeURIComponent(target)}&mode=${encodeURIComponent(mode)}`, {}, 'POST');
        await refreshInPlace();
        scanCoordinator.start();
        if (typeof refreshScansData === 'function') {
            refreshScansData();
        }
    } catch (e) {
        await refreshInPlace();
        const isRateLimit = e.message.toLowerCase().includes('rate limit');
        showToast(isRateLimit ? e.message : 'Scan failed: ' + e.message, isRateLimit ? 'warning' : 'error');
    }
}

// Picks up a scan that was started before this page was loaded, for instance
// when the user starts a scan and then moves to the settings page. Without
// this, the scan carries on invisibly and the page never notices it finish.
async function resumeScanIfRunning() {
    try {
        const progress = (await api('scan/progress')).data;
        if (progress && progress.status === 'running' && !progress.automatic) {
            scanCoordinator.activeProgress = progress;
            activeScanProgress = progress;
            scanCoordinator.notifyListeners(progress);
            scanCoordinator.start();
        }
    } catch (e) {
        // No scan has ever run, or this page cannot ask. Nothing to show.
    }
}

resumeScanIfRunning();

async function scanNetwork(cidr) {
    await runScan(cidr, 'quick');
}

async function scanAllNetworks() {
    await runScan('all', 'quick');
}

async function startScan(target, mode = 'quick') {
    await runScan(target, mode);
}

async function startSelectedScan(button) {
    const mode = button.parentElement?.querySelector('.scan-mode-select')?.value
        || document.querySelector('.section-actions .scan-mode-select')?.value
        || 'quick';
    await startScan(button.dataset.network || 'all', mode);
}

// Device filtering
// Filter set by clicking a summary chip ("flagged" / "moved"), or null.
let statChipFilter = null;
let activeNetworkFilters = [];

// Toggle the chip filter: a second click on the same chip clears it.
function applyStatChipFilter(kind) {
    statChipFilter = statChipFilter === kind ? null : kind;
    filterDevices();
    if (statChipFilter) {
        document.querySelector('.table-container')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
}

function toggleNetworkDropdownFilter(val) {
    const allCheckbox = document.getElementById('network-filter-all');
    const checkboxes = document.querySelectorAll('.network-filter-checkbox');
    const btn = document.getElementById('network-filter-btn');

    if (!allCheckbox || !btn) return;

    if (val === 'all') {
        if (allCheckbox.checked) {
            checkboxes.forEach(cb => cb.checked = false);
            activeNetworkFilters = [];
            btn.textContent = 'All Networks';
        } else {
            // Force 'All' to stay checked if clicked while already checked or if nothing else is selected
            allCheckbox.checked = true;
        }
    } else {
        allCheckbox.checked = false;
        activeNetworkFilters = [];
        checkboxes.forEach(cb => {
            if (cb.checked) {
                activeNetworkFilters.push(cb.value);
            }
        });

        if (activeNetworkFilters.length === 0) {
            allCheckbox.checked = true;
            btn.textContent = 'All Networks';
        } else {
            // Collect selected friendly names
            const friendlyNames = Array.from(checkboxes)
                .filter(cb => cb.checked)
                .map(cb => cb.nextElementSibling.textContent);

            if (friendlyNames.length <= 2) {
                btn.textContent = friendlyNames.join(', ');
            } else {
                btn.textContent = `${friendlyNames.length} Networks`;
            }
        }
    }

    filterDevices();
}

function filterDevices() {
    // Reflect the active chip filter on the chips, which an auto-refresh may
    // have just swapped out from under us.
    document.querySelectorAll('.stat-chip-filter').forEach(chip =>
        chip.classList.toggle('active', !!statChipFilter && chip.dataset.filter === statChipFilter));

    // Restore active states on network filter checkboxes after an auto-refresh
    const allCheckbox = document.getElementById('network-filter-all');
    const checkboxes = document.querySelectorAll('.network-filter-checkbox');
    const btn = document.getElementById('network-filter-btn');

    if (allCheckbox && btn) {
        if (activeNetworkFilters.length === 0) {
            allCheckbox.checked = true;
            checkboxes.forEach(cb => cb.checked = false);
            btn.textContent = 'All Networks';
        } else {
            allCheckbox.checked = false;
            const friendlyNames = [];
            checkboxes.forEach(cb => {
                const isActive = activeNetworkFilters.includes(cb.value);
                cb.checked = isActive;
                if (isActive) {
                    friendlyNames.push(cb.nextElementSibling.textContent);
                }
            });

            if (friendlyNames.length <= 2) {
                btn.textContent = friendlyNames.join(', ');
            } else {
                btn.textContent = `${friendlyNames.length} Networks`;
            }
        }
    }

    const search = (document.getElementById('device-search')?.value || '').toLowerCase();
    const statusFilter = document.getElementById('device-filter')?.value || 'all';
    const groupFilter = document.getElementById('group-filter')?.value || 'all';

    let visible = 0;
    document.querySelectorAll('.device-row').forEach(row => {
        const text = [row.dataset.ip, row.dataset.ips || '', row.dataset.hostname, row.dataset.customHostname || '', row.dataset.customWebUrl || '', row.dataset.mac, row.dataset.vendor, row.dataset.label, row.dataset.type, row.dataset.network || '', row.dataset.networks || '', row.dataset.assignment || '', row.dataset.ssid || '', row.dataset.unifiName || '', row.dataset.os || '', row.dataset.osVersion || '', row.dataset.customOs || ''].join(' ').toLowerCase();
        const status = row.dataset.status;
        const group = row.dataset.group || '';
        const rowNetworks = (row.dataset.networks ? row.dataset.networks.split(',') : [row.dataset.network || '']).map(s => s.trim().toLowerCase());

        const matchSearch = !search || text.includes(search);
        const matchStatus = statusFilter === 'all' ||
            (statusFilter === 'online' && (status === 'online' || status === 'recent')) ||
            (statusFilter === 'offline' && status === 'offline');
        const matchGroup = groupFilter === 'all' || group === groupFilter;
        const matchChip = !statChipFilter ||
            (statChipFilter === 'moved' && row.dataset.moved === '1') ||
            (statChipFilter === 'flagged' && row.dataset.flagged === '1');
        const matchNetwork = activeNetworkFilters.length === 0 || activeNetworkFilters.some(net => rowNetworks.includes(net));

        const show = matchSearch && matchStatus && matchGroup && matchChip && matchNetwork;
        row.style.display = show ? '' : 'none';
        const subrow = document.querySelector(`.device-subrow[data-ip="${CSS.escape(row.dataset.ip)}"]`);
        if (subrow) subrow.style.display = show ? '' : 'none';
        if (show) visible++;

        updateRowMultiIPPresentation(row, activeNetworkFilters);
    });

    const countEl = document.getElementById('device-count');
    if (countEl) countEl.textContent = `Showing ${visible} device${visible === 1 ? '' : 's'}`;

    applyCurrentSort();
}

function updateRowMultiIPPresentation(row, activeNetworkFilters) {
    if (!row.dataset.ipsJson) return;
    const multiIpCell = row.querySelector('.multi-ip-cell');
    const multiNetCell = row.querySelector('.multi-network-cell');
    if (!multiIpCell || !multiNetCell) return;

    const ordered = (typeof deviceOperationState !== 'undefined' && deviceOperationState.getOrderedAttachments)
        ? deviceOperationState.getOrderedAttachments(row.dataset, activeNetworkFilters)
        : null;
    if (!ordered || ordered.length <= 1) return;

    multiIpCell.innerHTML = ordered.map(att => `<div class="ip-row">${escapeHtml(att.ip)}</div>`).join('');
    multiNetCell.innerHTML = ordered.map(att => {
        const net = att.network_name || att.networkName || '';
        const colorKey = (typeof deviceOperationState !== 'undefined' && deviceOperationState.getNetworkColorKey)
            ? deviceOperationState.getNetworkColorKey(net)
            : 'blue';
        return `<span class="network-badge net-${colorKey}">${escapeHtml(net)}</span>`;
    }).join('');

    const ipCell = row.querySelector('.col-ip.ip-cell');
    if (ipCell) {
        ipCell.dataset.copy = ordered[0].ip;
    }
}

// Device editing
async function editDevice(ip) {
    const modal = document.getElementById('edit-modal');
    if (!modal) return;

    let deviceData = null;
    const row = document.querySelector(`.device-row[data-ip="${CSS.escape(ip)}"]`);

    if (row) {
        // Use preloaded row attributes to avoid API roundtrip
        deviceData = {
            ip: ip,
            mac: row.dataset.macOriginal || row.dataset.mac || '',
            vendor: row.dataset.vendorOriginal || 'Unknown',
            firstSeen: row.dataset.firstseen,
            lastSeen: row.dataset.lastseenDisplay,
            responseTime: row.dataset.responsetime || 'N/A',
            label: row.dataset.labelOriginal || '',
            customHostname: row.dataset.customHostnameOriginal || '',
            customWebURL: row.dataset.customWebUrlOriginal || '',
            customType: row.dataset.customTypeOriginal || '',
            customOS: row.dataset.customOsOriginal || row.dataset.customOs || '',
            customOSVersion: row.dataset.customOsVersionOriginal || row.dataset.customOsVersion || '',
            customOSFamily: row.dataset.customOsFamilyOriginal || row.dataset.customOsFamily || '',
            scanMode: row.dataset.scanMode || '',
            os: row.dataset.osDisplay || row.dataset.os || '',
            osVersion: row.dataset.osVersion || '',
            osFamily: row.dataset.osFamily || '',
            notes: row.dataset.notes || '',
            linkedMAC: row.dataset.linkedMac || '',
            notifyOnSeen: row.dataset.notifyOnSeen === '1',
            ansibleManaged: row.dataset.ansibleManaged === 'true' || row.dataset.ansibleManaged === '1',
			sshOverride: row.dataset.sshOverride || '',
			sshOverridePort: parseInt(row.dataset.sshOverridePort, 10) || 0,
			detectedSshPort: parseInt(row.dataset.detectedSshPort, 10) || 0,
            linkedChildren: row.dataset.linkedChildren ? row.dataset.linkedChildren.split(', ') : []
        };
    } else {
        // Fetch from API
        try {
            const res = await fetch(`/api/device?ip=${encodeURIComponent(ip)}`);
            if (!res.ok) {
                // If device not found in database (e.g. deleted but has presence logs),
                // construct a stub from the event context or show an empty customization form.
                    deviceData = {
                        ip: ip,
                        mac: '',
                        vendor: 'Unknown',
                        firstSeen: 'N/A',
                        lastSeen: 'N/A',
                        responseTime: 'N/A',
                        label: '',
                        customHostname: '',
                        customWebURL: '',
                        customType: '',
                        customOS: '',
                        customOSVersion: '',
                        customOSFamily: '',
                        scanMode: '',
                        notes: '',
                        linkedMAC: '',
                        notifyOnSeen: false,
                        ansibleManaged: false,
                        linkedChildren: []
                    };
                } else {
                    const result = await res.json();
                    if (result.success && result.data) {
                        const dev = result.data;
                        deviceData = {
                            ip: dev.ip,
                            mac: dev.mac,
                            vendor: dev.vendor || 'Unknown',
                            firstSeen: dev.first_seen,
                            lastSeen: dev.last_seen,
                            responseTime: dev.response_time ? `${dev.response_time} ms` : 'N/A',
                            label: dev.label || '',
                            customHostname: dev.custom_hostname || '',
                            customWebURL: dev.custom_web_url || '',
                            customType: dev.custom_type || '',
                            customOS: dev.custom_os || '',
                            customOSVersion: dev.custom_os_version || '',
                            customOSFamily: dev.custom_os_family || '',
                            scanMode: dev.scan_mode || '',
                            os: dev.os || '',
                            osVersion: dev.os_version || '',
                            osFamily: dev.os_family || '',
                            notes: dev.notes || '',
                            linkedMAC: dev.linked_mac || '',
                            notifyOnSeen: !!dev.notify_on_seen,
                            ansibleManaged: !!dev.ansible_managed,
							sshOverride: dev.ssh_override || '',
							sshOverridePort: dev.ssh_override_port || 0,
							detectedSshPort: dev.detected_ssh_port || 0,
                            linkedChildren: dev.linked_children || []
                        };
                    }
                }
        } catch (e) {
            console.error('Failed to fetch device details', e);
            return;
        }
    }

    if (!deviceData) return;

    // 1. Populate General Read-Only Stats (Left Panel)
    const ipDisplay = document.getElementById('detail-ip');
    if (ipDisplay) ipDisplay.textContent = deviceData.ip;

    const macDisplay = document.getElementById('detail-mac');
    if (macDisplay) {
        macDisplay.textContent = (deviceData.mac || '-').toUpperCase();
    }

    const vendorDisplay = document.getElementById('detail-vendor');
    if (vendorDisplay) vendorDisplay.textContent = deviceData.vendor;

    const firstSeenDisplay = document.getElementById('detail-firstseen');
    if (firstSeenDisplay) {
        const dateVal = new Date(deviceData.firstSeen);
        firstSeenDisplay.textContent = isNaN(dateVal.getTime()) ? deviceData.firstSeen : dateVal.toLocaleString();
    }

    const lastSeenDisplay = document.getElementById('detail-lastseen');
    if (lastSeenDisplay) {
        const dateVal = new Date(deviceData.lastSeen);
        lastSeenDisplay.textContent = isNaN(dateVal.getTime()) ? deviceData.lastSeen : dateVal.toLocaleString();
    }

    const responseTimeDisplay = document.getElementById('detail-responsetime');
    if (responseTimeDisplay) responseTimeDisplay.textContent = deviceData.responseTime;

    const osDisplay = document.getElementById('detail-os');
    if (osDisplay) {
        if (typeof formatOSName === 'function') {
            osDisplay.innerHTML = formatOSName(deviceData).html;
        } else if (typeof formatOSDisplay === 'function') {
            osDisplay.innerHTML = formatOSDisplay(deviceData).html;
        } else {
            osDisplay.textContent = deviceData.customOS || deviceData.os || '—';
        }
    }

    const osVersionDisplay = document.getElementById('detail-os-version');
    if (osVersionDisplay) {
        if (typeof formatOSVersion === 'function') {
            osVersionDisplay.textContent = formatOSVersion(deviceData);
        } else {
            osVersionDisplay.textContent = deviceData.osVersion || deviceData.os_version || '—';
        }
    }

    // 2. Populate Edit Form Fields (Right Panel)
    document.getElementById('edit-ip').value = deviceData.ip;
    const ipDispInput = document.getElementById('edit-ip-display');
    if (ipDispInput) ipDispInput.value = deviceData.ip;
    document.getElementById('edit-label').value = deviceData.label;
    document.getElementById('edit-custom-hostname').value = deviceData.customHostname;
    document.getElementById('edit-custom-web-url').value = deviceData.customWebURL;
    document.getElementById('edit-custom-type').value = deviceData.customType;
    const editCustomOS = document.getElementById('edit-custom-os');
    if (editCustomOS) editCustomOS.value = deviceData.customOS || '';
    const editScanMode = document.getElementById('edit-scan-mode');
    if (editScanMode) editScanMode.value = deviceData.scanMode || '';
    document.getElementById('edit-notes').value = deviceData.notes;
    const notifyOnSeenBox = document.getElementById('edit-notify-on-seen');
    if (notifyOnSeenBox) {
        notifyOnSeenBox.checked = !!deviceData.notifyOnSeen;
    }
    const ansibleManagedBox = document.getElementById('edit-ansible-managed');
    if (ansibleManagedBox) {
        ansibleManagedBox.checked = !!deviceData.ansibleManaged;
    }

    // Populate searchable parent device options
    const datalist = document.getElementById('parent-devices-list');
    const searchInput = document.getElementById('edit-linked-mac-search');
    const hiddenInput = document.getElementById('edit-linked-mac');
    const badge = document.getElementById('linked-parent-badge');

    if (datalist && searchInput) {
        datalist.innerHTML = '';
        searchInput.value = '';
        if (hiddenInput) hiddenInput.value = '';
        if (badge) {
            badge.style.display = 'none';
            badge.textContent = '';
        }

        try {
            const devicesRes = await fetch('/api/devices');
            const devicesDataResult = await devicesRes.json();
            if (devicesDataResult.success && devicesDataResult.data) {
                // Populate options
                const devicesArray = Object.values(devicesDataResult.data);
                const otherDevices = devicesArray.filter(dev => dev.ip !== ip && dev.mac && dev.mac.toLowerCase() !== deviceData.mac.toLowerCase());
                datalist.innerHTML = otherDevices.map(dev => htmlUtils.renderParentDeviceOptionHtml(dev)).join('');

                // If currently linked, resolve search text value
                if (deviceData.linkedMAC) {
                    const linkedMacLower = deviceData.linkedMAC.toLowerCase();
                    const parentDev = otherDevices.find(dev => dev.mac.toLowerCase() === linkedMacLower);
                    if (parentDev) {
                        const name = parentDev.label || parentDev.custom_hostname || parentDev.hostname || parentDev.mac;
                        searchInput.value = `${name} [${parentDev.mac.toUpperCase()}]`;
                        if (hiddenInput) hiddenInput.value = parentDev.mac;
                        if (badge) {
                            badge.textContent = `🔗 Linked to parent MAC: ${parentDev.mac.toUpperCase()}`;
                            badge.style.display = 'block';
                        }
                        const unlinkBtn = document.getElementById('btn-unlink-device');
                        if (unlinkBtn) {
                            unlinkBtn.style.display = 'block';
                        }
                    }
                }
            }
        } catch (e) {
            console.error('Failed to populate parent devices list', e);
        }
    }

    // Populate read-only linked children list if present
    const childrenGroup = document.getElementById('detail-linked-children-group');
    const childrenList = document.getElementById('detail-linked-children-list');
    if (childrenGroup && childrenList) {
        if (deviceData.linkedChildren && deviceData.linkedChildren.length > 0) {
            childrenList.innerHTML = deviceData.linkedChildren
                .map(child => htmlUtils.renderLinkedChildRowHtml(child, deviceData.ip))
                .join('');
            childrenGroup.style.display = 'block';
        } else {
            childrenGroup.style.display = 'none';
            childrenList.innerHTML = '';
        }
    }

    // 3. Fetch and Render Device Presence Events (Left Panel Timeline and Graph)
    const timelineEl = document.getElementById('detail-timeline');
    const chartEl = document.getElementById('detail-chart');
    if (chartEl) chartEl.innerHTML = '';

    if (timelineEl) {
        timelineEl.innerHTML = '<div class="timeline-loading">Loading activity history...</div>';
        try {
            const res = await fetch(`/api/scans/events?ip=${encodeURIComponent(deviceData.ip)}&mac=${encodeURIComponent(deviceData.mac)}`);
            const result = await res.json();
            if (result.success && result.data && result.data.length > 0) {
                const events = result.data;

                // A. Render the compact sessions graph inside `#detail-chart` if element is present
                if (chartEl) {
                    const isOnlineNow = events[0].event === 'return' || events[0].event === 'join';
                    const sessions = [];
                    const now = new Date();

                    events.forEach(evt => {
                        if (evt.event === 'leave') {
                            const endTime = new Date(evt.created_at);
                            const durationMs = evt.duration * 1000;
                            const startTime = new Date(endTime.getTime() - durationMs);
                            sessions.push({
                                start: startTime,
                                end: endTime,
                                duration: durationMs,
                                isCurrent: false,
                                ip: evt.ip,
                                networkName: evt.network_name || ''
                            });
                        }
                    });

                    if (isOnlineNow) {
                        const activeEvent = events.find(evt => evt.event === 'return' || evt.event === 'join');
                        const startTime = activeEvent ? new Date(activeEvent.created_at) : new Date(now.getTime() - (5 * 60 * 1000));
                        sessions.push({
                            start: startTime,
                            end: now,
                            duration: now.getTime() - startTime.getTime(),
                            isCurrent: true,
                            ip: activeEvent ? activeEvent.ip : deviceData.ip,
                            networkName: (activeEvent && activeEvent.network_name) ? activeEvent.network_name : ''
                        });
                    }

                    sessions.sort((a, b) => a.start - b.start);

                    let timelineEnd = now.getTime();
                    let timelineStart = now.getTime() - (24 * 60 * 60 * 1000); // 24h default

                    if (sessions.length > 0) {
                        const oldestStart = sessions[0].start.getTime();
                        const thirtyDaysAgo = now.getTime() - (30 * 24 * 60 * 60 * 1000);
                        if (oldestStart < timelineStart) {
                            timelineStart = Math.max(oldestStart, thirtyDaysAgo);
                        }
                    }
                    const totalDuration = timelineEnd - timelineStart;

                    let sessionBarsHTML = '';
                    sessions.forEach(session => {
                        let sStart = Math.max(session.start.getTime(), timelineStart);
                        let sEnd = Math.min(session.end.getTime(), timelineEnd);
                        if (sEnd > sStart) {
                            const left = ((sStart - timelineStart) / totalDuration) * 100;
                            const width = ((sEnd - sStart) / totalDuration) * 100;
                            const durText = formatEventDuration((sEnd - sStart) / 1000);
                            
                            sessionBarsHTML += `
                                <div class="presence-session-bar" style="left: ${left}%; width: ${width}%;">
                                    ${htmlUtils.renderPresenceTooltipHtml(session, durText, d => d.toLocaleTimeString([], {hour: '2-digit', minute:'2-digit'}), { fontSize: '0.75rem', titleSize: '0.8rem', includeIP: false, currentEndLabel: 'Present' })}
                                </div>
                            `;
                        }
                    });

                    const startLabel = new Date(timelineStart).toLocaleDateString([], { month: 'short', day: 'numeric' }) + ' ' + new Date(timelineStart).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
                    const timespanDays = (totalDuration / (1000 * 60 * 60 * 24)).toFixed(1);

                    chartEl.innerHTML = `
                        <div class="presence-chart-container" style="padding: 0.75rem; margin-top: 1.25rem; margin-bottom: 0; border-radius: 6px;">
                            <div style="display: flex; justify-content: space-between; font-size: 0.75rem; color: var(--text-muted); margin-bottom: 0.5rem;">
                                <span>Activity Timeline Graph</span>
                                <span>Span: ${timespanDays}d</span>
                            </div>
                            <div class="presence-chart-track" style="height: 24px; border-radius: 12px; margin-bottom: 0.4rem;">
                                ${sessionBarsHTML}
                            </div>
                            <div style="display: flex; justify-content: space-between; font-size: 0.7rem; color: var(--text-muted);">
                                <span>${startLabel}</span>
                                <span>Present</span>
                            </div>
                        </div>
                    `;
                }

                // B. Render text logs in `#detail-timeline`
                timelineEl.innerHTML = result.data.map(event => {
                    const dateVal = new Date(event.created_at);
                    const ago = relativeTime(Math.floor(dateVal.getTime() / 1000));
                    return htmlUtils.renderTimelineEventItemHtml(event, ago, formatSeconds);
                }).join('');
            } else {
                timelineEl.innerHTML = '<div class="timeline-empty" style="padding:16px; color:var(--text-muted); font-size:0.85rem; text-align:center;">No logged activity events for this device.</div>';
                if (chartEl) chartEl.innerHTML = '';
            }
        } catch (e) {
            timelineEl.innerHTML = '<div class="timeline-error" style="padding:16px; color:#ef4444; font-size:0.85rem; text-align:center;">Failed to load activity logs.</div>';
            if (chartEl) chartEl.innerHTML = '';
        }
    }

    modal.style.display = 'flex';
}

function closeModal(modalEl) {
    if (modalEl && typeof modalEl === 'object' && modalEl.style) {
        modalEl.style.display = 'none';
        return;
    }
    document.querySelectorAll('.modal').forEach(modal => {
        modal.style.display = 'none';
    });
}

async function saveDevice() {
    const ip = document.getElementById('edit-ip').value;
    const label = document.getElementById('edit-label').value;
    const custom_hostname = document.getElementById('edit-custom-hostname').value;
    const custom_web_url = document.getElementById('edit-custom-web-url').value;
    const custom_type = document.getElementById('edit-custom-type').value;
    const custom_os = document.getElementById('edit-custom-os')?.value ?? '';
    const scan_mode = document.getElementById('edit-scan-mode')?.value ?? '';
    const group = document.getElementById('edit-group').value;
    const notes = document.getElementById('edit-notes').value;
    const linked_mac = document.getElementById('edit-linked-mac')?.value || '';
    const notify_on_seen = document.getElementById('edit-notify-on-seen')?.checked || false;
    const ansible_managed = document.getElementById('edit-ansible-managed')?.checked || false;
    try {
        const result = await api('device', { ip, label, custom_hostname, custom_web_url, custom_type, custom_os, scan_mode, group, notes, linked_mac, notify_on_seen, ansible_managed }, 'POST');
        if (result.success) {
            showToast('Device updated', 'success');
            closeModal();
            // Keep the user where they were; editing a device halfway down a
            // long list should not jump back to the top.
            if (!(await refreshInPlace())) location.reload();
        } else {
            showToast(result.error || 'Failed to update device', 'error');
        }
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

async function toggleNotifyOnSeenMain(ip) {
    const row = document.querySelector(`.device-row[data-ip="${CSS.escape(ip)}"]`);
    if (!row) return;

    const currentVal = row.dataset.notifyOnSeen === '1';
    const newVal = !currentVal;

    try {
        const result = await api('device', { ip, notify_on_seen: newVal }, 'POST');
        if (result.success) {
            showToast(newVal ? 'Presence notifications enabled' : 'Presence notifications disabled', 'success');
            row.dataset.notifyOnSeen = newVal ? '1' : '0';
            const sbNotify = document.getElementById('sb-notify-btn');
            const sbIp = document.getElementById('sb-edit-ip')?.value;
            if (sbNotify && sbIp === ip) {
                sbNotify.classList.toggle('active', newVal);
                sbNotify.innerHTML = newVal ? '🔔 Notifying' : '🔕 Notify';
                sbNotify.title = newVal ? 'Presence notifications enabled (click to disable)' : 'Presence notifications disabled (click to enable)';
            }
            if (!(await refreshInPlace())) location.reload();
        } else {
            showToast(result.error || 'Failed to toggle notifications', 'error');
        }
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

async function toggleAnsibleManagedMain(ip) {
    const row = document.querySelector(`.device-row[data-ip="${CSS.escape(ip)}"]`);
    if (!row) return;

    const currentVal = row.dataset.ansibleManaged === 'true' || row.dataset.ansibleManaged === '1';
    const newVal = !currentVal;

    try {
        const result = await api('device', { ip, ansible_managed: newVal }, 'POST');
        if (result.success) {
            showToast(newVal ? 'Ansible automation enabled' : 'Ansible automation disabled', 'success');
            row.dataset.ansibleManaged = newVal ? 'true' : 'false';
            const sbAnsible = document.getElementById('sb-ansible-btn');
            const sbIp = document.getElementById('sb-edit-ip')?.value;
            if (sbAnsible && sbIp === ip) {
                sbAnsible.classList.toggle('active', newVal);
                sbAnsible.innerHTML = newVal ? '🅰️ Ansible: On' : '🅰️ Ansible: Off';
                sbAnsible.title = newVal ? 'Ansible automation enabled (click to disable)' : 'Ansible automation disabled (click to enable)';
            }
            const editCheckbox = document.getElementById('sb-edit-ansible-managed');
            if (editCheckbox && sbIp === ip) {
                editCheckbox.checked = newVal;
            }
            if (!(await refreshInPlace())) location.reload();
        } else {
            showToast(result.error || 'Failed to toggle Ansible setting', 'error');
        }
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

async function deleteDevice(ip) {
    if (!confirm(`Delete device ${ip}?`)) return;
    try {
        const response = await fetch(`/api/device?ip=${encodeURIComponent(ip)}`, {
            method: 'DELETE',
            headers: {
                'Content-Type': 'application/json',
                'X-Requested-With': 'XMLHttpRequest'
            }
        });
        const result = await response.json();
        if (result.success) {
            showToast('Device deleted', 'success');
            document.querySelector(`.device-row[data-ip="${CSS.escape(ip)}"]`)?.remove();
            document.querySelector(`.device-subrow[data-ip="${CSS.escape(ip)}"]`)?.remove();
            const sbIp = document.getElementById('sb-edit-ip')?.value;
            if (sbIp === ip || lastSidebarDeviceIp === ip) {
                closeDeviceSidebar({ clearHistory: true });
            }
            filterDevices(); // Update count
        } else {
            showToast(result.error || 'Failed to delete', 'error');
        }
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

async function updateDeviceGroup(select) {
    const ip = select.dataset.ip;
    const group = select.value;
    try {
        const result = await api('device', { ip, group }, 'POST');
        if (result.success) {
            showToast('Group updated', 'success');
            // Update data attribute, then re-apply the current filters so a row
            // moved out of the active group filter stops showing (and the
            // "Showing N devices" count stays honest) without waiting for the
            // next refresh.
            const row = select.closest('.device-row');
            if (row) row.dataset.group = group;
            filterDevices();
        } else {
            showToast(result.error || 'Failed to update', 'error');
        }
    } catch (e) {
        showToast('Failed to update group', 'error');
    }
}

// Device Details Sidebar Drawer & Inline Editing

function getDeviceTypeIcon(type) {
    if (!type) return '💻';
    const t = type.toLowerCase();
    if (t.includes('phone') || t.includes('mobile')) return '📱';
    if (t.includes('printer')) return '🖨️';
    if (t.includes('tv')) return '📺';
    if (t.includes('media')) return '🎬';
    if (t.includes('router') || t.includes('gateway') || t.includes('ap') || t.includes('access point')) return '📡';
    if (t.includes('server') || t.includes('nas')) return '🖥️';
    if (t.includes('iot') || t.includes('sensor') || t.includes('smart')) return '💡';
    if (t.includes('game') || t.includes('console')) return '🎮';
    return '💻';
}

function formatPhyRate(rate) {
    if (!rate || isNaN(rate) || parseInt(rate, 10) <= 0) return '—';
    return parseInt(rate, 10) + ' Mbps';
}

function formatBytes(bytes) {
    if (bytes === undefined || bytes === null || bytes === '' || isNaN(bytes)) return '—';
    const b = parseInt(bytes, 10);
    if (b <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(b) / Math.log(1024));
    if (i === 0) return `${b} B`;
    return `${(b / Math.pow(1024, i)).toFixed(1)} ${units[i]}`;
}

function formatUptime(seconds) {
    if (!seconds || isNaN(seconds) || parseInt(seconds, 10) <= 0) return '—';
    let s = parseInt(seconds, 10);
    const days = Math.floor(s / 86400);
    s %= 86400;
    const hours = Math.floor(s / 3600);
    s %= 3600;
    const minutes = Math.floor(s / 60);
    const secs = s % 60;
    if (days > 0) return `${days}d ${hours}h`;
    if (hours > 0) return `${hours}h ${minutes}m`;
    if (minutes > 0) return `${minutes}m ${secs}s`;
    return `${secs}s`;
}

function formatScanModeLabel(mode) {
    switch (mode) {
        case 'skip_deep':
            return 'Skip Deep Scan';
        case 'skip_quick':
            return 'Skip Quick Scan';
        case 'skip_all':
            return 'Exclude from All Scans';
        default:
            return 'Normal';
    }
}

function getScanExclusionBadgeHtml(mode) {
    switch (mode) {
        case 'skip_deep':
            return '<span class="badge badge-scan-exclusion badge-scan-skip-deep" data-tip="Excluded from deep scan sweeps">No Deep Scan</span>';
        case 'skip_all':
            return '<span class="badge badge-scan-exclusion badge-scan-excluded" data-tip="Excluded from all scan sweeps">Excluded</span>';
        case 'skip_quick':
            return '<span class="badge badge-scan-exclusion badge-scan-skip-quick" data-tip="Excluded from quick scan sweeps">No Quick Scan</span>';
        default:
            return '';
    }
}

function safeHttpUrl(url) {
    if (typeof sanitizeHttpUrl === 'function') return sanitizeHttpUrl(url);
    if (!url || typeof url !== 'string') return '';
    const trimmed = url.trim();
    return /^https?:\/\//i.test(trimmed) ? trimmed : '';
}

function selectDeviceRow(target, options = {}) {
    const row = deviceOperationState.resolveDeviceRow(target, document);
    if (!row) return;

    const toggle = options.toggle !== false;
    const sidebar = document.getElementById('device-sidebar');
    const isSidebarOpen = sidebar && !sidebar.classList.contains('hidden');
    if (toggle && isSidebarOpen && row.classList.contains('selected-row')) {
        closeDeviceSidebar();
        return;
    }

    document.querySelectorAll('.device-row.selected-row, .device-subrow.selected-row').forEach(r => r.classList.remove('selected-row'));
    row.classList.add('selected-row');
    const subrow = deviceOperationState.findSubrowForDeviceRow(row, document);
    if (subrow) subrow.classList.add('selected-row');
    openDeviceSidebar(row);
}

function isTargetedDeepScanActive(ip) {
    const progress = scanCoordinator.activeProgress || activeScanProgress;
    return !!(progress && progress.status === 'running' && progress.targeted_deep_scan && progress.targeted_device_ip === ip);
}

function syncDeviceSidebarTelemetry(data) {
    // 1. Header
    const effectiveType = data.customTypeOriginal || data.typeDisplay || data.type || '';
    const iconEl = document.getElementById('sb-icon');
    if (iconEl) iconEl.textContent = getDeviceTypeIcon(effectiveType);

    const titleEl = document.getElementById('sb-title');
    if (titleEl) {
        titleEl.textContent = data.labelOriginal || data.customHostnameOriginal || data.hostnameDisplay || data.hostname || data.unifiName || data.ip || 'Device Details';
    }

    const macEl = document.getElementById('sb-mac');
    if (macEl) {
        macEl.textContent = data.macOriginal || (data.mac ? data.mac.toUpperCase() : '') || '--:--:--:--:--:--';
    }

    const vendorEl = document.getElementById('sb-vendor');
    if (vendorEl) {
        vendorEl.textContent = data.vendorOriginal || data.vendor || 'Unknown';
    }

    // 2. Quick Actions
    const webBtn = document.getElementById('sb-webui-btn');
    if (webBtn) {
        const webUrl = safeHttpUrl(data.customWebUrlOriginal || data.webUrl || data.customWebUrl || '');
        if (webUrl) {
            webBtn.href = webUrl;
            webBtn.style.display = '';
        } else {
            webBtn.removeAttribute('href');
            webBtn.style.display = 'none';
        }
    }

    const notifyBtn = document.getElementById('sb-notify-btn');
    if (notifyBtn) {
        const isNotify = data.notifyOnSeen === '1' || data.notifyOnSeen === 'true' || data.notifyOnSeen === true;
        notifyBtn.classList.toggle('active', isNotify);
        notifyBtn.innerHTML = isNotify ? '🔔 Notifying' : '🔕 Notify';
        notifyBtn.title = isNotify ? 'Presence notifications enabled (click to disable)' : 'Presence notifications disabled (click to enable)';
        notifyBtn.onclick = function (e) {
            e.stopPropagation();
            if (data.ip) toggleNotifyOnSeenMain(data.ip);
        };
    }

    const ansibleBtn = document.getElementById('sb-ansible-btn');
    if (ansibleBtn) {
        const isAnsible = data.ansibleManaged === 'true' || data.ansibleManaged === '1' || data.ansibleManaged === true;
        ansibleBtn.classList.toggle('active', isAnsible);
        ansibleBtn.innerHTML = isAnsible ? '🅰️ Ansible: On' : '🅰️ Ansible: Off';
        ansibleBtn.title = isAnsible ? 'Ansible automation enabled (click to disable)' : 'Ansible automation disabled (click to enable)';
        ansibleBtn.onclick = function (e) {
            e.stopPropagation();
            if (data.ip) toggleAnsibleManagedMain(data.ip);
        };
    }

    const deleteBtn = document.getElementById('sb-delete-btn');
    if (deleteBtn) {
        deleteBtn.onclick = function (e) {
            e.stopPropagation();
            if (data.ip) {
                deleteDevice(data.ip);
            }
        };
    }

    // 3. UniFi Wireless Card
    const wirelessCard = document.getElementById('sb-wireless-card');
    if (wirelessCard) {
        const hasUniFi = typeof shouldDisplayUniFiCard === 'function'
            ? shouldDisplayUniFiCard(data)
            : !!((data.ssid || '').trim() || (data.unifiName || '').trim() || (data.apName || '').trim());
        if (hasUniFi) {
            wirelessCard.style.display = '';
            wirelessCard.classList.remove('hidden');

            const unifiNameEl = document.getElementById('sb-unifi-name');
            if (unifiNameEl) {
                unifiNameEl.textContent = typeof formatUniFiName === 'function'
                    ? formatUniFiName(data)
                    : ((data.unifiName || '').trim() || '—');
            }

            const ssid = (data.ssid || '').trim();
            const ssidEl = document.getElementById('sb-ssid');
            if (ssidEl) ssidEl.textContent = ssid || '—';

            const apEl = document.getElementById('sb-ap-name');
            if (apEl) apEl.textContent = data.apName || '—';

            const chanEl = document.getElementById('sb-channel');
            if (chanEl) {
                if (data.radioBand && data.channel) {
                    chanEl.textContent = `${data.radioBand} (Ch ${data.channel})`;
                } else if (data.radioBand) {
                    chanEl.textContent = data.radioBand;
                } else if (data.channel) {
                    chanEl.textContent = `Ch ${data.channel}`;
                } else {
                    chanEl.textContent = '—';
                }
            }

            ['sb-standard', 'sb-wifi-standard'].forEach(id => {
                const el = document.getElementById(id);
                if (el) el.textContent = data.wifiStandard || '—';
            });

            // Signal
            const signalDbm = parseInt(data.signal, 10);
            const hasSignal = !isNaN(signalDbm) && signalDbm !== 0;
            const qualityVal = parseInt(data.signalQuality, 10);
            let qualityPercent = 0;
            let signalText = '—';

            if (hasSignal) {
                if (!isNaN(qualityVal) && qualityVal > 0) {
                    qualityPercent = Math.min(100, Math.max(0, qualityVal));
                } else {
                    qualityPercent = Math.min(100, Math.max(0, Math.round(2 * (signalDbm + 100))));
                }
                signalText = `${signalDbm} dBm (${qualityPercent}%)`;
            } else if (!isNaN(qualityVal) && qualityVal > 0) {
                qualityPercent = qualityVal;
                signalText = `${qualityPercent}%`;
            }

            ['sb-signal', 'sb-signal-val'].forEach(id => {
                const el = document.getElementById(id);
                if (el) el.textContent = signalText;
            });

            const sigBar = document.getElementById('sb-signal-bar');
            if (sigBar) {
                sigBar.style.width = `${qualityPercent}%`;
                sigBar.classList.remove('warning', 'danger');
                if (hasSignal) {
                    if (signalDbm > -65) {
                        // Green (> -65 dBm)
                    } else if (signalDbm >= -75) {
                        sigBar.classList.add('warning'); // Yellow (-65 to -75 dBm)
                    } else {
                        sigBar.classList.add('danger'); // Red (< -75 dBm)
                    }
                }
            }

            // PHY rates
            const txRateStr = formatPhyRate(data.txRate);
            const rxRateStr = formatPhyRate(data.rxRate);
            const ratesText = (txRateStr === '—' && rxRateStr === '—') ? '—' : `Tx: ${txRateStr} / Rx: ${rxRateStr}`;
            ['sb-phy-rates', 'sb-rates'].forEach(id => {
                const el = document.getElementById(id);
                if (el) el.textContent = ratesText;
            });

            // Total Bytes
            const txBytesStr = formatBytes(data.txBytes);
            const rxBytesStr = formatBytes(data.rxBytes);
            const bytesText = (txBytesStr === '—' && rxBytesStr === '—') ? '—' : `Tx: ${txBytesStr} / Rx: ${rxBytesStr}`;
            ['sb-total-bytes', 'sb-traffic'].forEach(id => {
                const el = document.getElementById(id);
                if (el) el.textContent = bytesText;
            });

            // Uptime
            const uptimeEl = document.getElementById('sb-uptime');
            if (uptimeEl) {
                uptimeEl.textContent = formatUptime(data.associationUptime);
            }
        } else {
            wirelessCard.style.display = 'none';
            wirelessCard.classList.add('hidden');
        }
    }

    // 3.5 Local Link Bandwidth Card
    const trafficCard = document.getElementById('sb-traffic-card');
    const bwFn = typeof formatBandwidth === 'function' ? formatBandwidth : formatBytes;
    const tbFn = typeof formatTrafficBytes === 'function' ? formatTrafficBytes : formatBytes;

    const rxRate = Number(data.rxRateBps) || 0;
    const txRate = Number(data.txRateBps) || 0;
    const rxBytes = Number(data.rxBytes) || 0;
    const txBytes = Number(data.txBytes) || 0;
    const linkSource = (data.trafficSource && data.trafficSource !== 'opnsense' && data.trafficSource !== 'openwrt') ? data.trafficSource : (data.ssid ? 'unifi' : (data.switchPort ? 'switch' : ''));

    const hasLinkTraffic = rxRate > 0 || txRate > 0 || rxBytes > 0 || txBytes > 0 || linkSource !== '';
    if (trafficCard) {
        if (hasLinkTraffic) {
            trafficCard.style.display = '';
            trafficCard.classList.remove('hidden');

            const ratesEl = document.getElementById('sb-traffic-rates');
            if (ratesEl) {
                if (rxRate > 0 || txRate > 0) {
                    ratesEl.innerHTML = `<span style="color:#10b981;">↓ ${bwFn(rxRate)}</span> &nbsp; <span style="color:#3b82f6;">↑ ${bwFn(txRate)}</span>`;
                } else {
                    ratesEl.textContent = 'Idle (0 B/s)';
                }
            }

            const totalEl = document.getElementById('sb-traffic-total');
            if (totalEl) {
                totalEl.textContent = `Rx: ${tbFn(rxBytes)} / Tx: ${tbFn(txBytes)}`;
            }

            const badgeEl = document.getElementById('sb-traffic-source-badge');
            if (badgeEl) {
                if (linkSource) {
                    badgeEl.textContent = linkSource;
                    badgeEl.style.display = '';
                } else {
                    badgeEl.style.display = 'none';
                }
            }
        } else {
            trafficCard.style.display = 'none';
            trafficCard.classList.add('hidden');
        }
    }

    // 3.6 Firewall & NetFlow (WAN) Card
    const netflowCard = document.getElementById('sb-netflow-card');
    if (netflowCard) {
        const wanRxRate = Number(data.wanRxRateBps) || 0;
        const wanTxRate = Number(data.wanTxRateBps) || 0;
        const wanRxBytes = Number(data.wanRxBytes) || 0;
        const wanTxBytes = Number(data.wanTxBytes) || 0;
        const hasWanTraffic = wanRxRate > 0 || wanTxRate > 0 || wanRxBytes > 0 || wanTxBytes > 0 || data.trafficSource === 'opnsense' || data.trafficSource === 'openwrt';

        if (hasWanTraffic) {
            netflowCard.style.display = '';
            netflowCard.classList.remove('hidden');

            const wanRatesEl = document.getElementById('sb-netflow-rates');
            if (wanRatesEl) {
                if (wanRxRate > 0 || wanTxRate > 0) {
                    wanRatesEl.innerHTML = `<span style="color:#10b981;">↓ ${bwFn(wanRxRate)}</span> &nbsp; <span style="color:#3b82f6;">↑ ${bwFn(wanTxRate)}</span>`;
                } else {
                    wanRatesEl.textContent = 'Idle (0 B/s)';
                }
            }

            const wanTotalEl = document.getElementById('sb-netflow-total');
            if (wanTotalEl) {
                wanTotalEl.textContent = `Rx: ${tbFn(wanRxBytes)} / Tx: ${tbFn(wanTxBytes)}`;
            }
        } else {
            netflowCard.style.display = 'none';
            netflowCard.classList.add('hidden');
        }
    }

    // 4. Switch Connection Card
    const switchCard = document.getElementById('sb-switch-card');
    if (switchCard) {
        const switchPresentation = switchConnectionPresentation(data);
        const switchUpdated = document.getElementById('sb-switch-updated');
        if (switchPresentation.visible) {
            const switchTitle = document.getElementById('sb-switch-title');
            if (switchTitle) switchTitle.textContent = switchPresentation.title;

            const switchPortLabel = document.getElementById('sb-switch-port-label');
            if (switchPortLabel) switchPortLabel.textContent = switchPresentation.interfaceLabel;

            const switchName = document.getElementById('sb-switch-name');
            if (switchName) switchName.textContent = data.switchName || data.switchHost || '—';

            const switchPortEl = document.getElementById('sb-switch-port');
            if (switchPortEl) switchPortEl.textContent = switchPresentation.connectionText;

            const switchVLANRow = document.getElementById('sb-switch-vlan-row');
            const switchVLAN = document.getElementById('sb-switch-vlan');
            const vlan = parseInt(data.switchVlan, 10);
            if (switchVLANRow) switchVLANRow.style.display = switchPresentation.showVLAN && !isNaN(vlan) && vlan > 0 ? '' : 'none';
            if (switchVLAN) switchVLAN.textContent = !isNaN(vlan) && vlan > 0 ? vlan : '—';

            const switchLinkRow = document.getElementById('sb-switch-link-row');
            const switchLink = document.getElementById('sb-switch-link');
            const linkParts = [];
            if (data.switchLinkState) linkParts.push(data.switchLinkState.charAt(0).toUpperCase() + data.switchLinkState.slice(1));
            const speed = parseInt(data.switchLinkSpeed, 10);
            if (!isNaN(speed) && speed > 0) linkParts.push(speed >= 1000 ? `${speed / 1000} Gbps` : `${speed} Mbps`);
            if (data.switchDuplex) linkParts.push(`${data.switchDuplex.charAt(0).toUpperCase() + data.switchDuplex.slice(1)} duplex`);
            if (switchLinkRow) switchLinkRow.style.display = switchPresentation.showLink && linkParts.length ? '' : 'none';
            if (switchLink) switchLink.textContent = linkParts.join(' · ') || '—';

            const switchPoERow = document.getElementById('sb-switch-poe-row');
            const switchPoE = document.getElementById('sb-switch-poe');
            const poeWatts = Number(data.switchPoeWatts);
            if (switchPoERow) switchPoERow.style.display = switchPresentation.showPoE ? '' : 'none';
            if (switchPoE) switchPoE.textContent = switchPresentation.showPoE ? `${poeWatts} W` : '—';

            const updated = new Date(data.switchUpdatedAt);
            if (switchUpdated) {
                const updatedAt = !isNaN(updated.getTime()) ? Math.floor(updated.getTime() / 1000) : null;
                switchUpdated.dataset.relativeTime = updatedAt === null ? '' : updatedAt;
                switchUpdated.textContent = updatedAt === null ? '—' : relativeTime(updatedAt);
            }

            switchCard.style.display = '';
            switchCard.classList.remove('hidden');
        } else {
            switchCard.style.display = 'none';
            switchCard.classList.add('hidden');
            if (switchUpdated) {
                switchUpdated.dataset.relativeTime = '';
                switchUpdated.textContent = '—';
            }
        }
    }

    // 5. Router & IPAM Card
    const routerCard = document.getElementById('sb-router-card');
    if (routerCard) {
        const ipEl = document.getElementById('sb-ip');
        if (ipEl) {
            let res;
            if (typeof deviceOperationState !== 'undefined' && typeof deviceOperationState.formatSidebarIPDisplay === 'function') {
                res = deviceOperationState.formatSidebarIPDisplay(data);
            } else {
                let ips = [];
                if (Array.isArray(data.ips)) {
                    ips = data.ips;
                } else if (data.ipsJson && typeof data.ipsJson === 'string') {
                    try { ips = JSON.parse(data.ipsJson); } catch (_) {}
                }
                if (Array.isArray(ips) && ips.length > 1) {
                    res = {
                        isHTML: true,
                        html: ips.map(att => {
                            const net = att.network_name || att.networkName || data.network || 'LAN';
                            const colorKey = (typeof deviceOperationState !== 'undefined' && deviceOperationState.getNetworkColorKey)
                                ? deviceOperationState.getNetworkColorKey(net)
                                : 'blue';
                            return `<div style="font-family: var(--font-mono);">${escapeHtml(att.ip)} <span class="network-badge net-${colorKey}" style="margin-left:4px; font-size:0.7rem;">${escapeHtml(net)}</span></div>`;
                        }).join('')
                    };
                } else {
                    res = { isHTML: false, text: data.ip || '—' };
                }
            }

            if (res.isHTML) {
                ipEl.innerHTML = res.html;
            } else if (data.ip) {
                const net = data.network || 'LAN';
                const colorKey = (typeof deviceOperationState !== 'undefined' && deviceOperationState.getNetworkColorKey)
                    ? deviceOperationState.getNetworkColorKey(net)
                    : 'blue';
                ipEl.innerHTML = `
                    <div class="sb-ip-list" style="display: flex; flex-direction: column; gap: 4px; width: 100%;">
                        <div class="sb-ip-row" data-ip="${escapeHtml(data.ip)}" style="display: flex; align-items: center; justify-content: space-between; gap: 6px; padding: 2px 0;">
                            <div class="sb-ip-main" style="display: flex; align-items: center; gap: 4px; min-width: 0; overflow: hidden;">
                                <code class="sb-ip-text" style="font-family: var(--font-mono); font-size: 0.85rem;">${escapeHtml(data.ip)}</code>
                                <span class="network-badge net-${colorKey}" style="font-size: 0.7rem;">${escapeHtml(net)}</span>
                                <span class="badge sb-ip-badge-primary" style="font-size: 0.65rem; padding: 1px 4px; background: rgba(47, 127, 212, 0.15); color: #2f7fd4; border: 1px solid rgba(47, 127, 212, 0.3);">Primary</span>
                            </div>
                            <div class="sb-ip-actions" style="display: flex; align-items: center; gap: 2px;">
                                <button type="button" class="btn-action-icon btn-action-danger js-remove-ip" data-ip="${escapeHtml(data.ip)}" title="Remove IP and purge history" aria-label="Remove IP and purge history" style="background: none; border: none; cursor: pointer; color: var(--danger, #ef4444); font-size: 1rem; line-height: 1; padding: 1px 4px;">×</button>
                            </div>
                        </div>
                    </div>
                    <div class="sb-ip-add-container" style="margin-top: 6px; width: 100%;">
                        <button type="button" class="btn btn-sm btn-secondary js-toggle-add-ip" style="padding: 2px 8px; font-size: 0.75rem;">+ Add IP</button>
                        <div class="sb-ip-add-form" style="display: none; margin-top: 0.4rem; gap: 0.4rem; align-items: center;">
                            <input type="text" class="input input-sm js-new-ip-input" placeholder="e.g. 192.168.1.100" style="padding: 2px 6px; font-size: 0.78rem; font-family: var(--font-mono); width: 140px;">
                            <button type="button" class="btn btn-sm btn-primary js-save-new-ip" style="padding: 2px 8px; font-size: 0.75rem;">Save</button>
                            <button type="button" class="btn btn-sm btn-secondary js-cancel-new-ip" style="padding: 2px 6px; font-size: 0.75rem;">Cancel</button>
                        </div>
                    </div>
                `;
            } else {
                ipEl.textContent = res.text;
            }
        }

        ['sb-subnet', 'sb-network'].forEach(id => {
            const el = document.getElementById(id);
            if (el) {
                if (data.network) {
                    const colorKey = (typeof deviceOperationState !== 'undefined' && deviceOperationState.getNetworkColorKey)
                        ? deviceOperationState.getNetworkColorKey(data.network)
                        : 'blue';
                    el.innerHTML = `<span class="network-badge net-${colorKey}">${escapeHtml(data.network)}</span>`;
                } else {
                    el.textContent = '—';
                }
            }
        });

        const assignEl = document.getElementById('sb-assignment');
        if (assignEl) assignEl.textContent = data.assignment || '—';

        const sourceEl = document.getElementById('sb-router-source');
        if (sourceEl) sourceEl.textContent = data.routerSource || '—';

        const ifaceEl = document.getElementById('sb-router-interface');
        if (ifaceEl) ifaceEl.textContent = data.routerInterface || '—';

        const leaseEl = document.getElementById('sb-lease-expires');
        if (leaseEl) {
            let leaseText = '—';
            if (data.leaseExpires) {
                const expDate = new Date(data.leaseExpires);
                if (!isNaN(expDate.getTime())) {
                    const diffMs = expDate.getTime() - Date.now();
                    if (diffMs > 0) {
                        leaseText = `${formatUptime(Math.floor(diffMs / 1000))} remaining`;
                    } else {
                        leaseText = 'Expired';
                    }
                }
            } else if (data.leaseLifetime && parseInt(data.leaseLifetime, 10) > 0) {
                leaseText = `${formatUptime(parseInt(data.leaseLifetime, 10))} lifetime`;
            } else if (data.assignment === 'Static' || data.assignment === 'Static DHCP') {
                leaseText = 'Permanent';
            }
            leaseEl.textContent = leaseText;
        }

        const notesEl = document.getElementById('sb-router-notes');
        if (notesEl) notesEl.textContent = data.routerNotes || '—';
    }

    // 6. Hardware & Security Card
    const hwCard = document.getElementById('sb-hardware-card');
    if (hwCard) {
        const vendorVal = data.vendorOriginal || data.vendor || 'Unknown';
        const hwVendorEl = document.getElementById('sb-hw-vendor');
        if (hwVendorEl) hwVendorEl.textContent = vendorVal;
		const macEl = document.getElementById('sb-mac-address');
		if (macEl) macEl.textContent = data.mac || '—';

		const osEl = document.getElementById('sb-os');
		if (osEl) {
			const osPayload = {
				os: data.osDisplay || data.os || '',
				os_version: data.osVersion || '',
				os_family: data.osFamily || '',
				custom_os: data.customOsOriginal || data.customOs || '',
				custom_os_version: data.customOsVersionOriginal || data.customOsVersion || '',
				custom_os_family: data.customOsFamilyOriginal || data.customOsFamily || ''
			};
			const osDisp = typeof formatOSName === 'function' ? formatOSName(osPayload)
				: (typeof formatOSDisplay === 'function' ? formatOSDisplay(osPayload) : { html: data.customOsOriginal || data.os || '—' });
			osEl.innerHTML = osDisp.html;
		}

		const osVerEl = document.getElementById('sb-os-version');
		if (osVerEl) {
			const verDisp = typeof formatOSVersion === 'function' ? formatOSVersion({
				os_version: data.osVersion || '',
				custom_os_version: data.customOsVersionOriginal || data.customOsVersion || ''
			}) : (data.customOsVersionOriginal || data.customOsVersion || data.osVersion || '—');
			osVerEl.textContent = verDisp;
		}

        const unifiModelEl = document.getElementById('sb-unifi-model');
        if (unifiModelEl) unifiModelEl.textContent = data.unifiModel || '—';

        const portsEl = document.getElementById('sb-open-ports');
        if (portsEl) portsEl.textContent = data.openPorts || 'None detected';

		const servicesSummary = document.getElementById('sb-open-services-summary');
		const servicesButton = document.getElementById('sb-services-btn');
		if (servicesSummary) {
			let services = [];
			try { services = JSON.parse(data.openServices || '[]'); } catch (_) {}
			servicesSummary.textContent = services.length ? `${services.length} detected` : data.openPorts ? `${data.openPorts.split(',').length} detected` : 'Not scanned yet';
			if (servicesButton) servicesButton.style.display = services.length || data.openPorts ? '' : 'none';
		}

		const isScanningThisDevice = isTargetedDeepScanActive(data.ip);
		const lastDeepScan = document.getElementById('sb-last-deep-scan');
		const button = document.getElementById('sb-deep-rescan-btn');
		if (button) button.disabled = isScanningThisDevice;

		if (lastDeepScan && !isScanningThisDevice) {
			delete lastDeepScan.dataset.relativeTime;
			const res = window.deviceOperationState?.formatLastDeepScan
				? window.deviceOperationState.formatLastDeepScan(data.lastDeepScanAt, false)
				: { html: 'Never' };
			lastDeepScan.innerHTML = res.html;
		}

		const sshEl = document.getElementById('sb-ssh');
		if (sshEl) {
			const override = data.sshOverride || '';
			const port = override === 'available' ? Number(data.sshOverridePort) : Number(data.detectedSshPort);
			sshEl.textContent = override === 'unavailable' ? 'Unavailable (manual)' : port > 0 ? `Available on port ${port}${override === 'available' ? ' (manual)' : ' (detected)'}` : 'Not detected';
		}

		const scanModeEl = document.getElementById('sb-scan-mode');
		if (scanModeEl) scanModeEl.textContent = formatScanModeLabel(data.scanMode || '');

        const firstSeenEl = document.getElementById('sb-first-seen');
        if (firstSeenEl) firstSeenEl.textContent = data.firstseen || '—';

        const lastSeenEl = document.getElementById('sb-last-seen');
        if (lastSeenEl) lastSeenEl.textContent = data.lastseenDisplay || data.lastseen || '—';

        const histBtn = document.getElementById('sb-history-btn');
        if (histBtn) histBtn.onclick = () => viewSidebarPresenceHistory();
    }
}

function populateSidebarEditForm(data) {
    const editIp = document.getElementById('sb-edit-ip');
    if (editIp) editIp.value = data.ip || '';

    const editLabel = document.getElementById('sb-edit-label');
    if (editLabel) editLabel.value = data.labelOriginal || '';

    const editCustomHostname = document.getElementById('sb-edit-custom-hostname');
    if (editCustomHostname) editCustomHostname.value = data.customHostnameOriginal || '';

    const editCustomWebUrl = document.getElementById('sb-edit-custom-web-url');
    if (editCustomWebUrl) editCustomWebUrl.value = data.customWebUrlOriginal || '';

    const editCustomType = document.getElementById('sb-edit-custom-type');
    if (editCustomType) editCustomType.value = data.customTypeOriginal || '';

    const editCustomOS = document.getElementById('sb-edit-custom-os');
    if (editCustomOS) editCustomOS.value = data.customOsOriginal || data.customOs || '';

    const editScanMode = document.getElementById('sb-edit-scan-mode');
    if (editScanMode) editScanMode.value = data.scanMode || '';

    const editNotes = document.getElementById('sb-edit-notes');
    if (editNotes) editNotes.value = data.notes || '';

    const editAnsible = document.getElementById('sb-edit-ansible-managed');
    if (editAnsible) editAnsible.checked = data.ansibleManaged === 'true' || data.ansibleManaged === '1' || data.ansibleManaged === true;

	const editSSHOverride = document.getElementById('sb-edit-ssh-override');
	if (editSSHOverride) editSSHOverride.value = data.sshOverride || '';
	const editSSHPort = document.getElementById('sb-edit-ssh-port');
	if (editSSHPort) editSSHPort.value = data.sshOverridePort || '';
	updateSSHPortControl();
}

let lastSidebarDeviceIp = '';
let lastSidebarDeviceLabel = '';

function updateSidebarReopenTab() {
    const tab = document.getElementById('sidebar-reopen-tab');
    const labelEl = document.getElementById('sidebar-reopen-label');
    const sidebar = document.getElementById('device-sidebar');
    const isSidebarOpen = sidebar && !sidebar.classList.contains('hidden');

    if (!tab) return;
    if (isSidebarOpen || !lastSidebarDeviceIp) {
        tab.classList.add('hidden');
        tab.setAttribute('aria-expanded', isSidebarOpen ? 'true' : 'false');
        return;
    }

    const rowExists = document.querySelector(`.device-row[data-ip="${CSS.escape(lastSidebarDeviceIp)}"]`);
    if (!rowExists) {
        lastSidebarDeviceIp = '';
        lastSidebarDeviceLabel = '';
        tab.classList.add('hidden');
        tab.setAttribute('aria-expanded', 'false');
        return;
    }

    const label = lastSidebarDeviceLabel || lastSidebarDeviceIp;
    if (labelEl) labelEl.textContent = label;
    tab.title = `Re-open ${label}`;
    tab.setAttribute('aria-label', `Re-open ${label} details`);
    tab.setAttribute('aria-expanded', 'false');
    tab.classList.remove('hidden');
}

function reopenDeviceSidebar() {
    if (!lastSidebarDeviceIp) {
        updateSidebarReopenTab();
        return;
    }
    const row = document.querySelector(`.device-row[data-ip="${CSS.escape(lastSidebarDeviceIp)}"]`);
    if (row) {
        selectDeviceRow(row, { toggle: false });
    } else {
        closeDeviceSidebar({ clearHistory: true });
    }
}

function openDeviceSidebar(target) {
    let row = null;
    let data = null;
    if (typeof HTMLElement !== 'undefined' && target instanceof HTMLElement) {
        row = target;
        data = target.dataset;
    } else if (typeof target === 'string') {
        row = document.querySelector(`.device-row[data-ip="${CSS.escape(target)}"]`);
        data = row ? row.dataset : {};
    } else if (target && target.ip) {
        row = document.querySelector(`.device-row[data-ip="${CSS.escape(target.ip)}"]`);
        data = row ? row.dataset : target;
    } else {
        data = target || {};
    }

    const deviceIp = data.ip || row?.dataset?.ip || '';
    if (deviceIp) {
        lastSidebarDeviceIp = deviceIp;
        lastSidebarDeviceLabel = data.customHostnameOriginal || data.labelOriginal || data.hostnameDisplay || data.unifiName || data.hostname || deviceIp;
    }

    syncDeviceSidebarTelemetry(data);
    populateSidebarEditForm(data);

    // Show sidebar
    const sidebar = document.getElementById('device-sidebar');
    if (sidebar) sidebar.classList.remove('hidden');
    updateSidebarReopenTab();
    initializeSidebarSaveState();
}

function openServiceDetails() {
	const row = document.querySelector('.device-row.selected-row');
	if (!row) return;
	let services = [];
	try { services = JSON.parse(row.dataset.openServices || '[]'); } catch (_) {}
	const ports = row.dataset.openPorts ? row.dataset.openPorts.split(',').map(port => port.trim()).filter(Boolean) : [];
	const title = row.dataset.customHostnameOriginal || row.dataset.hostnameDisplay || row.dataset.hostname || row.dataset.ip;
	document.getElementById('service-details-title').textContent = 'Open Services';
	document.getElementById('service-details-subtitle').textContent = `${title} · ${row.dataset.ip}`;
	const body = document.getElementById('service-details-body');
	body.replaceChildren();
	if (!ports.length) {
		body.textContent = 'No deep scan results are available for this device.';
	} else {
		const table = document.createElement('table');
		table.className = 'service-details-table';
		table.innerHTML = '<thead><tr><th>Port</th><th>Service</th><th>Version / Details</th></tr></thead>';
		const tbody = document.createElement('tbody');
		const byPort = new Map(services.map(service => [String(service.port), service]));
		ports.forEach(port => {
			const service = byPort.get(port) || {};
			const tr = document.createElement('tr');
			[port, service.name || 'Unknown', service.version || 'No version information'].forEach(value => {
				const td = document.createElement('td'); td.textContent = value; tr.append(td);
			});
			tbody.append(tr);
		});
		table.append(tbody); body.append(table);
	}
	document.getElementById('service-details-modal').style.display = 'flex';
}

function closeServiceDetails() {
	document.getElementById('service-details-modal').style.display = 'none';
}

function updateSidebarDeepScanState(ip, isRunning, error = null) {
	const currentIp = document.getElementById('sb-edit-ip')?.value;
	if (currentIp !== ip) return;

	const lastDeepScan = document.getElementById('sb-last-deep-scan');
	const button = document.getElementById('sb-deep-rescan-btn');
	if (button) button.disabled = isRunning;
	if (!lastDeepScan) return;

	delete lastDeepScan.dataset.relativeTime;
	if (isRunning) {
		const res = window.deviceOperationState?.formatLastDeepScan
			? window.deviceOperationState.formatLastDeepScan(null, true)
			: { html: '<span class="deep-scan-progress">Scanning services...</span>' };
		lastDeepScan.innerHTML = res.html;
	} else if (error) {
		const failSpan = document.createElement('span');
		failSpan.style.color = 'var(--danger, #d9483f)';
		failSpan.style.cursor = 'pointer';
		failSpan.style.fontWeight = '600';
		failSpan.title = String(error);
		failSpan.textContent = '⚠ Scan Failed';
		failSpan.addEventListener('click', () => {
			openErrorDetailsModal({
				title: `Service Rescan Failed (${ip})`,
				target: ip,
				error: String(error)
			});
		});
		lastDeepScan.replaceChildren(failSpan);
	} else {
		const row = document.querySelector(`.device-row[data-ip="${CSS.escape(ip)}"]`);
		const res = window.deviceOperationState?.formatLastDeepScan
			? window.deviceOperationState.formatLastDeepScan(row?.dataset.lastDeepScanAt, false)
			: { html: 'Never' };
		lastDeepScan.innerHTML = res.html;
		updateRelativeTimes();
	}
}

scanCoordinator.addListener(progress => {
	if (progress?.targeted_deep_scan && progress?.targeted_device_ip) {
		const isRunning = progress.status === 'running';
		const error = !isRunning ? progress.last_port_scan_host?.error : null;
		updateSidebarDeepScanState(progress.targeted_device_ip, isRunning, error);
	}
});

async function rescanSidebarDeviceDeepServices() {
	const ip = document.getElementById('sb-edit-ip')?.value;
	if (!ip) return;
	updateSidebarDeepScanState(ip, true);
	try {
		const started = await api(`devices/${encodeURIComponent(ip)}/deep-scan`, {}, 'POST');
		if (started?.data) {
			scanCoordinator.activeProgress = started.data;
			activeScanProgress = started.data;
			scanCoordinator.notifyListeners(started.data);
		}
		scanCoordinator.start();
	} catch (e) {
		updateSidebarDeepScanState(ip, false);
		showToast('Could not start deep service rescan: ' + e.message, 'error');
	}
}

function closeDeviceSidebar(options = {}) {
    const sidebar = document.getElementById('device-sidebar');
    if (sidebar) sidebar.classList.add('hidden');
    document.querySelectorAll('.device-row.selected-row, .device-subrow.selected-row').forEach(r => r.classList.remove('selected-row'));
    if (options && options.clearHistory) {
        lastSidebarDeviceIp = '';
        lastSidebarDeviceLabel = '';
    }
    resetSidebarSaveState();
    updateSidebarReopenTab();
}

let sidebarSaveBaseline = '';
let sidebarInlineSaveVisible = false;
let sidebarSaveObserver;

function elementIsInViewport(element) {
	const rect = element.getBoundingClientRect();
	return rect.top >= 0 && rect.bottom <= window.innerHeight;
}

function sidebarFormState() {
	const form = document.getElementById('sb-edit-form');
	if (!form) return '';
	return Array.from(new FormData(form).entries()).map(([name, value]) => `${name}=${value}`).join('&');
}

function sidebarHasUnsavedChanges() {
	return sidebarSaveBaseline !== '' && sidebarFormState() !== sidebarSaveBaseline;
}

function updateSidebarSaveBar() {
	const bar = document.getElementById('sb-save-bar');
	if (!bar) return;
	const inlineSave = document.getElementById('sb-inline-save');
	const inlineSaveVisible = sidebarInlineSaveVisible && inlineSave && elementIsInViewport(inlineSave);
	bar.classList.toggle('hidden', !sidebarHasUnsavedChanges() || inlineSaveVisible);
	syncSidebarSaveBarPosition();
	syncScanFooterOffset();
}

function syncSidebarSaveBarPosition() {
	const sidebar = document.getElementById('device-sidebar');
	const bar = document.getElementById('sb-save-bar');
	if (!sidebar || !bar || window.matchMedia('(max-width: 768px)').matches) return;
	const sidebarRect = sidebar.getBoundingClientRect();
	bar.style.setProperty('--sidebar-save-right', `${window.innerWidth - sidebarRect.right + 18}px`);
	bar.style.setProperty('--sidebar-save-width', `${sidebarRect.width - 36}px`);
}

function resetSidebarSaveState() {
	sidebarSaveBaseline = '';
	sidebarInlineSaveVisible = false;
	sidebarSaveObserver?.disconnect();
	sidebarSaveObserver = undefined;
	updateSidebarSaveBar();
}

function initializeSidebarSaveState() {
	resetSidebarSaveState();
	sidebarSaveBaseline = sidebarFormState();
	const form = document.getElementById('sb-edit-form');
	if (form) {
		form.oninput = updateSidebarSaveBar;
		form.onchange = updateSidebarSaveBar;
	}
	const inlineSave = document.getElementById('sb-inline-save');
	const scrollRoot = document.querySelector('.sidebar-scrollable-body');
	if (inlineSave && scrollRoot) {
		sidebarSaveObserver = new IntersectionObserver(([entry]) => {
			sidebarInlineSaveVisible = entry.isIntersecting;
			updateSidebarSaveBar();
		}, { root: scrollRoot, threshold: 0.95 });
		sidebarSaveObserver.observe(inlineSave);
	}
	updateSidebarSaveBar();
}

window.addEventListener('resize', syncSidebarSaveBarPosition);
window.addEventListener('scroll', updateSidebarSaveBar, { passive: true });

function updateSSHPortControl() {
	const override = document.getElementById('sb-edit-ssh-override')?.value;
	const group = document.getElementById('sb-edit-ssh-port-group');
	if (group) group.style.display = override === 'available' ? '' : 'none';
}

function viewSidebarPresenceHistory() {
    const ip = document.getElementById('sb-edit-ip')?.value || document.getElementById('sb-ip')?.textContent;
    const macEl = document.getElementById('sb-mac');
    const mac = macEl && macEl.textContent !== '--:--:--:--:--:--' ? macEl.textContent : '';
    if (ip) {
        viewHistory(ip, mac);
    }
}

function openTrafficModalForCurrentDevice() {
    const ip = document.getElementById('sb-edit-ip')?.value || document.getElementById('sb-ip')?.textContent;
    const macEl = document.getElementById('sb-mac');
    const mac = macEl && macEl.textContent !== '--:--:--:--:--:--' ? macEl.textContent : '';
    openTrafficModal(mac || ip);
}

let activeTrafficTarget = '';
let activeTrafficRange = '24h';

async function openTrafficModal(identifier, defaultRange = '24h') {
    if (!identifier) return;
    activeTrafficTarget = identifier;
    activeTrafficRange = defaultRange;

    const modal = document.getElementById('traffic-modal');
    if (!modal) return;
    modal.style.display = 'flex';

    document.querySelectorAll('.traffic-range-btn').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.range === activeTrafficRange);
    });

    await fetchAndRenderTrafficChart();
}

function closeTrafficModal() {
    const modal = document.getElementById('traffic-modal');
    if (modal) modal.style.display = 'none';
}

async function setTrafficModalRange(range) {
    activeTrafficRange = range;
    document.querySelectorAll('.traffic-range-btn').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.range === range);
    });
    await fetchAndRenderTrafficChart();
}

async function fetchAndRenderTrafficChart() {
    const container = document.getElementById('traffic-chart-container');
    const titleEl = document.getElementById('traffic-modal-title');
    const sourceEl = document.getElementById('traffic-modal-source');
    if (!container || !activeTrafficTarget) return;

    container.innerHTML = `<div style="color:var(--text-muted); font-size: 0.9rem;">Loading traffic data...</div>`;

    try {
        const res = await fetch(`/api/devices/${encodeURIComponent(activeTrafficTarget)}/traffic?range=${encodeURIComponent(activeTrafficRange)}`);
        const json = await res.json();
        if (!json.success || !json.data) {
            container.innerHTML = `<div style="color:var(--text-muted); font-size: 0.9rem;">No traffic data available</div>`;
            return;
        }

        const data = json.data;
        if (titleEl) {
            const devName = data.hostname || data.ip || data.mac;
            titleEl.textContent = `Traffic History — ${devName}`;
        }
        if (sourceEl) {
            sourceEl.textContent = data.source || 'telemetry';
        }

        const stats = typeof calculateTrafficStats === 'function' ? calculateTrafficStats(data.series) : { peakRx: 0, peakTx: 0, avgRx: 0, avgTx: 0 };
        const bwFn = typeof formatBandwidth === 'function' ? formatBandwidth : formatBytes;

        const peakDownEl = document.getElementById('traffic-peak-down');
        const peakUpEl = document.getElementById('traffic-peak-up');
        const avgDownEl = document.getElementById('traffic-avg-down');
        const avgUpEl = document.getElementById('traffic-avg-up');

        if (peakDownEl) peakDownEl.textContent = bwFn(stats.peakRx);
        if (peakUpEl) peakUpEl.textContent = bwFn(stats.peakTx);
        if (avgDownEl) avgDownEl.textContent = bwFn(stats.avgRx);
        if (avgUpEl) avgUpEl.textContent = bwFn(stats.avgTx);

        if (typeof renderTrafficChartSVG === 'function') {
            container.innerHTML = renderTrafficChartSVG(data.series);
        } else {
            container.innerHTML = `<div style="color:var(--text-muted); font-size: 0.9rem;">Chart renderer unavailable</div>`;
        }
    } catch (err) {
        container.innerHTML = `<div style="color:var(--danger, #ef4444); font-size: 0.9rem;">Failed to load traffic data: ${escapeHtml(err.message)}</div>`;
    }
}

async function saveSidebarDevice() {
    const ip = document.getElementById('sb-edit-ip')?.value;
    if (!ip) return;

    const label = document.getElementById('sb-edit-label')?.value ?? '';
    const custom_hostname = document.getElementById('sb-edit-custom-hostname')?.value ?? '';
    const custom_web_url = document.getElementById('sb-edit-custom-web-url')?.value ?? '';
    const custom_type = document.getElementById('sb-edit-custom-type')?.value ?? '';
    const custom_os = document.getElementById('sb-edit-custom-os')?.value ?? '';
    const scan_mode = document.getElementById('sb-edit-scan-mode')?.value ?? '';
    const notes = document.getElementById('sb-edit-notes')?.value ?? '';
    const ansible_managed = document.getElementById('sb-edit-ansible-managed')?.checked || false;
	const ssh_override = document.getElementById('sb-edit-ssh-override')?.value ?? '';
	const sshPortInput = document.getElementById('sb-edit-ssh-port');
	const ssh_override_port = ssh_override === 'available' ? Number(sshPortInput?.value) : 0;
	if (ssh_override === 'available' && (!Number.isInteger(ssh_override_port) || ssh_override_port < 1 || ssh_override_port > 65535)) {
		showToast('SSH port must be between 1 and 65535', 'warning');
		sshPortInput?.focus();
		return;
	}

    const saveButtons = Array.from(document.querySelectorAll('#sb-inline-save, #sb-floating-save'));
    const originalBtnText = 'Save Changes';

    try {
        saveButtons.forEach(button => { button.disabled = true; button.textContent = 'Saving...'; });

        const payload = {
            ip,
            label,
            custom_hostname,
            custom_web_url,
            custom_type,
            custom_os,
            scan_mode,
            notes,
			ansible_managed,
			ssh_override,
			ssh_override_port
        };

        // Call PUT /api/devices/{ip}
        let res = await fetch(`/api/devices/${encodeURIComponent(ip)}`, {
            method: 'PUT',
            headers: {
                'Content-Type': 'application/json',
                'X-Requested-With': 'XMLHttpRequest'
            },
            body: JSON.stringify(payload)
        });

        // Fallback to /api/device if needed
        if (res.status === 404 || res.status === 405) {
            res = await fetch('/api/device', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Requested-With': 'XMLHttpRequest'
                },
                body: JSON.stringify(payload)
            });
        }

        if (!res.ok) {
            let errorMsg = `HTTP ${res.status}`;
            try {
                const errData = await res.json();
                if (errData && errData.error) errorMsg = errData.error;
            } catch (_) {}
            throw new Error(errorMsg);
        }

        const json = await res.json();
        if (!json.success && json.error) {
            throw new Error(json.error);
        }

        // In-place update of the table row
        const row = document.querySelector(`.device-row[data-ip="${CSS.escape(ip)}"]`);
        if (row) {
            row.dataset.label = label.toLowerCase();
            row.dataset.labelOriginal = label;
            row.dataset.customHostname = custom_hostname.toLowerCase();
            row.dataset.customHostnameOriginal = custom_hostname;
            row.dataset.customWebUrl = custom_web_url.toLowerCase();
            row.dataset.customWebUrlOriginal = custom_web_url;
            row.dataset.customType = custom_type.toLowerCase();
            row.dataset.customTypeOriginal = custom_type;
            row.dataset.customOs = custom_os.toLowerCase();
            row.dataset.customOsOriginal = custom_os;
            row.dataset.notes = notes;
            row.dataset.ansibleManaged = ansible_managed ? 'true' : 'false';
            row.dataset.scanMode = scan_mode;
			row.dataset.sshOverride = ssh_override;
			row.dataset.sshOverridePort = String(ssh_override_port);

            const osCell = row.querySelector('.os-cell');
            const osPayload = {
                custom_os: custom_os,
                custom_os_version: row.dataset.customOsVersionOriginal || row.dataset.customOsVersion || '',
                custom_os_family: row.dataset.customOsFamilyOriginal || row.dataset.customOsFamily || '',
                os: row.dataset.osDisplay || row.dataset.os || '',
                os_version: row.dataset.osVersion || '',
                os_family: row.dataset.osFamily || ''
            };
            if (osCell && typeof formatOSDisplay === 'function') {
                osCell.innerHTML = formatOSDisplay(osPayload).html;
            }

            const sbOS = document.getElementById('sb-os');
            if (sbOS && typeof formatOSName === 'function') {
                sbOS.innerHTML = formatOSName(osPayload).html;
            } else if (sbOS && typeof formatOSDisplay === 'function') {
                sbOS.innerHTML = formatOSDisplay(osPayload).html;
            }

            const sbOSVersion = document.getElementById('sb-os-version');
            if (sbOSVersion && typeof formatOSVersion === 'function') {
                sbOSVersion.textContent = formatOSVersion({
                    os_version: row.dataset.osVersion || '',
                    custom_os_version: row.dataset.customOsVersionOriginal || row.dataset.customOsVersion || ''
                });
            }

            const sbAnsible = document.getElementById('sb-ansible-btn');
            if (sbAnsible) {
                sbAnsible.classList.toggle('active', ansible_managed);
                sbAnsible.innerHTML = ansible_managed ? '🅰️ Ansible: On' : '🅰️ Ansible: Off';
                sbAnsible.title = ansible_managed ? 'Ansible automation enabled (click to disable)' : 'Ansible automation disabled (click to enable)';
            }

            const sbScanMode = document.getElementById('sb-scan-mode');
            if (sbScanMode) {
                sbScanMode.textContent = formatScanModeLabel(scan_mode);
            }

            // Update Scan Policy badge in subrow connection strip
            const subrow = deviceOperationState?.findSubrowForDeviceRow
                ? deviceOperationState.findSubrowForDeviceRow(row, document)
                : (row.nextElementSibling?.classList.contains('device-subrow') ? row.nextElementSibling : document.querySelector(`.device-subrow[data-ip="${CSS.escape(ip)}"]`));
            if (subrow) {
                const stripLeft = subrow.querySelector('.connection-strip-left');
                if (stripLeft) {
                    const existingBadge = stripLeft.querySelector('.badge-scan-exclusion');
                    const badgeHtml = getScanExclusionBadgeHtml(scan_mode);
                    if (existingBadge) {
                        if (badgeHtml) {
                            existingBadge.outerHTML = badgeHtml;
                        } else {
                            existingBadge.remove();
                        }
                    } else if (badgeHtml) {
                        const temp = document.createElement('div');
                        temp.innerHTML = badgeHtml;
                        const badgeEl = temp.firstElementChild;
                        if (badgeEl) stripLeft.prepend(badgeEl);
                    }
                    const noneEl = stripLeft.querySelector('.connection-none');
                    const hasItems = stripLeft.querySelectorAll('.badge-scan-exclusion, .ssh-indicator, .ansible-indicator, .ssid-badge, .switch-badge').length > 0;
                    if (!hasItems) {
                        if (noneEl) {
                            noneEl.style.display = '';
                        } else {
                            stripLeft.insertAdjacentHTML('beforeend', '<span class="connection-none" style="color: var(--text-muted); font-size: 0.75rem;">—</span>');
                        }
                    } else if (noneEl) {
                        noneEl.style.display = 'none';
                    }
                }
            }

            // Update Hostname cell DOM
            const hostnameCell = row.querySelector('.hostname-cell');
            if (hostnameCell) {
                const originalHostname = row.dataset.hostnameDisplay || row.dataset.hostname || '';
                const fallbackName = originalHostname || row.dataset.unifiName || '';
                let cellHtml = '';
                if (custom_hostname) {
                    cellHtml = `
                        <span class="custom-hostname-wrapper" data-tip="Hostname overridden (originally: ${escapeHtml(fallbackName || 'none')})">
                            ${escapeHtml(custom_hostname)}
                            <span class="override-indicator"><svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg></span>
                        </span>
                    `;
                } else if (fallbackName) {
                    cellHtml = escapeHtml(fallbackName);
                } else {
                    cellHtml = '<span style="color:var(--text-muted)">-</span>';
                }

                // Preserve linked children badge if present
                const childrenBadge = hostnameCell.querySelector('.linked-children-badge');
                if (childrenBadge) {
                    cellHtml += childrenBadge.outerHTML;
                }

                hostnameCell.innerHTML = cellHtml;
                hostnameCell.setAttribute('data-copy', custom_hostname || fallbackName);
            }

            const indicators = row.querySelector('.device-indicators');
            if (indicators) {
                const sshIndicator = indicators.querySelector('.ssh-indicator')?.outerHTML || '';
                indicators.innerHTML = sshIndicator + (notes ? `
                    <span class="notes-indicator" data-tip="${escapeHtml(notes)}"><svg class="icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2 2V8Z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h5"/></svg></span>
                ` : '');
                if (ansible_managed) {
                    indicators.innerHTML += `<span class="ansible-indicator" data-tip="Ansible Managed" title="Ansible Managed"><svg class="icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m8 16 4-8 4 8"/><path d="M9.5 13h5"/></svg></span>`;
                }
            }

            // Update Actions Web UI button if needed
            const effectiveWebUrl = safeHttpUrl(custom_web_url || row.dataset.webUrl || '');
            const actionsCell = row.querySelector('.actions-cell');
            if (actionsCell) {
                let webLink = actionsCell.querySelector('a.btn-icon');
                let placeholder = actionsCell.querySelector('button.btn-icon.placeholder');
                if (effectiveWebUrl) {
                    if (webLink) {
                        webLink.href = effectiveWebUrl;
                        webLink.setAttribute('data-tip', `Open Web UI: ${effectiveWebUrl}`);
                    } else if (placeholder) {
                        const a = document.createElement('a');
                        a.href = effectiveWebUrl;
                        a.target = '_blank';
                        a.className = 'btn-icon';
                        a.setAttribute('data-tip', `Open Web UI: ${effectiveWebUrl}`);
                        a.setAttribute('aria-label', 'Open Web UI');
                        a.innerHTML = '<svg class="icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>';
                        placeholder.replaceWith(a);
                    }
                } else {
                    if (webLink) {
                        webLink.outerHTML = `
                            <button class="btn-icon placeholder" style="visibility: hidden; pointer-events: none;" disabled>
                                <svg class="icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>
                            </button>
                        `;
                    }
                }
            }

            // Sync sidebar header & webui button
            const effectiveType = custom_type || row.dataset.typeDisplay || row.dataset.type || '';
            const iconEl = document.getElementById('sb-icon');
            if (iconEl) iconEl.textContent = getDeviceTypeIcon(effectiveType);

            const titleEl = document.getElementById('sb-title');
            if (titleEl) titleEl.textContent = label || custom_hostname || row.dataset.hostnameDisplay || row.dataset.hostname || ip;

            const sbWebUi = document.getElementById('sb-webui-btn');
            if (sbWebUi) {
                if (effectiveWebUrl) {
                    sbWebUi.href = effectiveWebUrl;
                    sbWebUi.style.display = '';
                } else {
                    sbWebUi.removeAttribute('href');
                    sbWebUi.style.display = 'none';
                }
            }

            // Refresh table search filter in case hostname/label matches active query
            filterDevices();
        }

        // Brief "Saved!" badge on the button
        sidebarSaveBaseline = sidebarFormState();
        updateSidebarSaveBar();
        saveButtons.forEach(button => { button.textContent = 'Saved! ✓'; });
        setTimeout(() => saveButtons.forEach(button => { button.textContent = originalBtnText; button.disabled = false; }), 1500);

        showToast('Device updated', 'success');
    } catch (err) {
        console.error('Failed to save device:', err);
        showToast('Failed to save changes: ' + err.message, 'error');
        saveButtons.forEach(button => { button.textContent = originalBtnText; button.disabled = false; });
    }
}

// Global exports
window.selectDeviceRow = selectDeviceRow;
window.openDeviceSidebar = openDeviceSidebar;
window.closeDeviceSidebar = closeDeviceSidebar;
window.reopenDeviceSidebar = reopenDeviceSidebar;
window.saveSidebarDevice = saveSidebarDevice;
window.viewSidebarPresenceHistory = viewSidebarPresenceHistory;
window.openTrafficModal = openTrafficModal;
window.closeTrafficModal = closeTrafficModal;
window.setTrafficModalRange = setTrafficModalRange;
window.openTrafficModalForCurrentDevice = openTrafficModalForCurrentDevice;
window.formatScanModeLabel = formatScanModeLabel;
window.getScanExclusionBadgeHtml = getScanExclusionBadgeHtml;

// Copy to clipboard.
//
// The async Clipboard API (navigator.clipboard) is only exposed in a secure
// context: HTTPS, or localhost. On a phone opening the dashboard over plain
// http on the LAN (http://<pi-ip>:291) it is not available, so we fall back to
// the legacy execCommand path. That is how most people reach a self-hosted
// instance, so the fallback is the common case, not an edge one.
function copyToClipboard(text, event) {
    const ok = () => showCopied(event);
    const fail = () => showToast('Failed to copy', 'error');
    if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(ok).catch(() => {
            if (legacyCopy(text)) ok(); else fail();
        });
    } else if (legacyCopy(text)) {
        ok();
    } else {
        fail();
    }
}

// The floating "Copied!" note at the tap/cursor point.
function showCopied(event) {
    const feedback = document.createElement('div');
    feedback.className = 'copy-feedback';
    feedback.textContent = 'Copied!';
    document.body.appendChild(feedback);
    // .copy-feedback is position: fixed, so it is placed in viewport
    // coordinates (clientX/clientY). pageX/pageY include the scroll offset,
    // which pushed the note far below the viewport once the page was scrolled
    // down (e.g. the IPv6 rows), so it never showed there. A synthetic event
    // may lack coordinates, so fall back to the centre of the screen.
    //
    // Centre the note on the tap, then clamp it inside the viewport keeping a
    // comfortable margin from every edge. On a phone the values are right
    // aligned in their cards, so the tap lands near the right edge; without a
    // real margin the note sits flush against (or off) the screen edge, which
    // is what looked wrong. Measured after append for its real size.
    const pad = 16;
    const w = feedback.offsetWidth;
    const x = event && event.clientX ? event.clientX : window.innerWidth / 2;
    const y = event && event.clientY ? event.clientY : 40;
    const left = Math.max(pad, Math.min(x - w / 2, window.innerWidth - w - pad));
    const top = Math.max(pad, y - 30);
    feedback.style.left = left + 'px';
    feedback.style.top = top + 'px';
    setTimeout(() => feedback.remove(), 800);
}

// Legacy clipboard copy for non-secure contexts (plain-http LAN access from a
// phone). Uses a hidden, selectable field and document.execCommand('copy'),
// which is deprecated but is the only clipboard path available without HTTPS
// and still works across current mobile and desktop browsers. The Range-based
// selection is what makes it work on iOS Safari, where textarea.select() alone
// does not. Returns whether the copy succeeded, and restores any prior page
// selection so the user's own text selection is left untouched.
function legacyCopy(text) {
    let ok = false;
    const field = document.createElement('textarea');
    field.value = text;
    field.contentEditable = 'true';
    field.readOnly = false;
    field.style.position = 'fixed';
    field.style.top = '-1000px';
    field.style.opacity = '0';
    document.body.appendChild(field);
    const selection = window.getSelection();
    const previous = selection && selection.rangeCount > 0 ? selection.getRangeAt(0) : null;
    try {
        const range = document.createRange();
        range.selectNodeContents(field);
        selection.removeAllRanges();
        selection.addRange(range);
        field.setSelectionRange(0, text.length);
        ok = document.execCommand('copy');
    } catch (e) {
        ok = false;
    }
    document.body.removeChild(field);
    if (selection) {
        selection.removeAllRanges();
        if (previous) selection.addRange(previous);
    }
    return ok;
}

// Export devices
function exportDevices(format) {
    const rows = document.querySelectorAll('.device-row');
    const devices = [];

    rows.forEach(row => {
        if (row.style.display !== 'none') {
            devices.push({
                ip: row.dataset.ip,
                hostname: row.querySelector('.hostname-cell')?.textContent?.trim() || '',
                mac: row.dataset.mac?.toUpperCase() || '',
                vendor: row.querySelector('.vendor-cell')?.textContent?.trim() || '',
                label: row.dataset.labelOriginal || '',
                group: row.dataset.group || '',
                status: row.dataset.status || ''
            });
        }
    });

    let content, filename, type;

    if (format === 'csv') {
        const headers = ['IP', 'Hostname', 'MAC', 'Vendor', 'Label', 'Group', 'Status'];
        const csvRows = [headers.join(',')];
        devices.forEach(d => {
            csvRows.push([d.ip, d.hostname, d.mac, d.vendor, d.label, d.group, d.status]
                .map(v => `"${(v || '').replace(/"/g, '""')}"`)
                .join(','));
        });
        content = csvRows.join('\n');
        filename = 'devices.csv';
        type = 'text/csv';
    } else {
        content = JSON.stringify(devices, null, 2);
        filename = 'devices.json';
        type = 'application/json';
    }

    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);

    toggleDropdown('export-menu');
    showToast(`Exported ${devices.length} devices`, 'success');
}

// Clear discovered devices
async function clearDiscoveredDevices() {
    const select = document.getElementById('clear-network-select');
    if (!select) return;

    const network = select.value;
    const networkName = select.options[select.selectedIndex].text;

    const confirmMsg = network === 'all'
        ? 'Are you absolutely sure you want to permanently delete ALL discovered device records?'
        : `Are you absolutely sure you want to permanently delete discovered device records for the "${networkName}"?`;

    if (!confirm(confirmMsg)) {
        return;
    }

    try {
        const result = await api('devices/clear', { network }, 'POST');
        if (result.success) {
            showToast(`Cleared ${result.affected} devices`, 'success');
            setTimeout(() => {
                location.reload();
            }, 1000);
        } else {
            showToast(result.error || 'Failed to clear devices', 'error');
        }
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

// Dropdown toggle
const dropdownCloseHandlers = new Map();

function closeDropdownMenu(menu) {
    if (!menu) return;
    menu.classList.remove('show');
    const handler = dropdownCloseHandlers.get(menu);
    if (handler) {
        document.removeEventListener('click', handler);
        dropdownCloseHandlers.delete(menu);
    }
}

function toggleDropdown(id) {
    const menu = document.getElementById(id);
    if (!menu) return;

    const willShow = !menu.classList.contains('show');
    document.querySelectorAll('.dropdown-menu.show').forEach(openMenu => {
        if (openMenu !== menu) closeDropdownMenu(openMenu);
    });

    if (!willShow) {
        closeDropdownMenu(menu);
        return;
    }

    closeDropdownMenu(menu);
    menu.classList.add('show');

    const closeDropdown = function (e) {
        const wrapper = typeof menu.closest === 'function' ? menu.closest('.dropdown') : null;
        if (menu.contains(e.target) || (wrapper && wrapper.contains(e.target))) {
            return;
        }
        closeDropdownMenu(menu);
    };
    dropdownCloseHandlers.set(menu, closeDropdown);
    setTimeout(() => {
        if (menu.classList.contains('show') && dropdownCloseHandlers.get(menu) === closeDropdown) {
            document.addEventListener('click', closeDropdown);
        } else if (dropdownCloseHandlers.get(menu) === closeDropdown) {
            dropdownCloseHandlers.delete(menu);
        }
    }, 0);
}

// Table sorting
let sortColumn = null;
let sortAsc = true;
let defaultDeviceOrder = [];

function captureDefaultDeviceOrder() {
    defaultDeviceOrder = Array.from(document.querySelectorAll('#devices-tbody .device-row')).map(row => row.dataset.ip);
}

function restoreDefaultDeviceOrder() {
    const tbody = document.getElementById('devices-tbody');
    if (!tbody) return;
    const rows = new Map(Array.from(tbody.querySelectorAll('.device-row')).map(row => [row.dataset.ip, row]));
    defaultDeviceOrder.forEach(ip => {
        const row = rows.get(ip);
        if (row) {
            tbody.appendChild(row);
            const subrow = tbody.querySelector(`.device-subrow[data-ip="${CSS.escape(ip)}"]`);
            if (subrow) tbody.appendChild(subrow);
        }
    });
    rows.forEach((row, ip) => {
        if (!defaultDeviceOrder.includes(ip)) {
            tbody.appendChild(row);
            const subrow = tbody.querySelector(`.device-subrow[data-ip="${CSS.escape(ip)}"]`);
            if (subrow) tbody.appendChild(subrow);
        }
    });
}

// compareRows orders two device rows by the active column and direction. Split
// out so the sort can be re-applied after an auto-refresh without re-toggling
// the direction.
function compareRows(a, b, column) {
    let valA, valB;

    switch (column) {
        case 'ip':
            // Sort IP addresses numerically, using effective IP for active network filters if any
            const ipA = (typeof deviceOperationState !== 'undefined' && deviceOperationState.getEffectiveRowIP)
                ? deviceOperationState.getEffectiveRowIP(a.dataset, activeNetworkFilters)
                : a.dataset.ip;
            const ipB = (typeof deviceOperationState !== 'undefined' && deviceOperationState.getEffectiveRowIP)
                ? deviceOperationState.getEffectiveRowIP(b.dataset, activeNetworkFilters)
                : b.dataset.ip;
            valA = (typeof deviceOperationState !== 'undefined' && deviceOperationState.ipToComparable)
                ? deviceOperationState.ipToComparable(ipA)
                : ipA.split('.').map(n => n.padStart(3, '0')).join('.');
            valB = (typeof deviceOperationState !== 'undefined' && deviceOperationState.ipToComparable)
                ? deviceOperationState.ipToComparable(ipB)
                : ipB.split('.').map(n => n.padStart(3, '0')).join('.');
            break;
        case 'hostname':
            valA = a.dataset.hostname || 'zzz';
            valB = b.dataset.hostname || 'zzz';
            break;
        case 'mac':
            valA = a.dataset.mac || 'zzz';
            valB = b.dataset.mac || 'zzz';
            break;
        case 'vendor':
            valA = a.dataset.vendor || 'zzz';
            valB = b.dataset.vendor || 'zzz';
            break;
        case 'os':
            valA = (a.dataset.customOs || a.dataset.os || '').toLowerCase() || 'zzz';
            valB = (b.dataset.customOs || b.dataset.os || '').toLowerCase() || 'zzz';
            break;
        case 'ssid':
            valA = (a.dataset.ssid || '').toLowerCase() || 'zzz';
            valB = (b.dataset.ssid || '').toLowerCase() || 'zzz';
            break;
        case 'status':
            const order = { online: 0, recent: 1, offline: 2 };
            valA = order[a.dataset.status] ?? 3;
            valB = order[b.dataset.status] ?? 3;
            break;
        case 'lastseen':
            valA = parseInt(a.dataset.lastseen) || 0;
            valB = parseInt(b.dataset.lastseen) || 0;
            break;
        default:
            valA = a.dataset[column] || '';
            valB = b.dataset[column] || '';
    }

    if (valA < valB) return sortAsc ? -1 : 1;
    if (valA > valB) return sortAsc ? 1 : -1;
    return 0;
}

// applyCurrentSort reorders the rows in the DOM to match the active sort. It
// does nothing when no column is sorted, unless a network filter is active in
// which case it orders rows by their effective IP in that network.
function applyCurrentSort() {
    const tbody = document.getElementById('devices-tbody');
    if (!tbody) return;

    if (!sortColumn) {
        if (activeNetworkFilters && activeNetworkFilters.length > 0) {
            const rows = Array.from(tbody.querySelectorAll('.device-row'));
            rows.sort((a, b) => compareRows(a, b, 'ip'));
            rows.forEach(row => {
                tbody.appendChild(row);
                const subrow = tbody.querySelector(`.device-subrow[data-ip="${CSS.escape(row.dataset.ip)}"]`);
                if (subrow) tbody.appendChild(subrow);
            });
        } else {
            restoreDefaultDeviceOrder();
        }
        return;
    }

    const rows = Array.from(tbody.querySelectorAll('.device-row'));
    rows.sort((a, b) => compareRows(a, b, sortColumn));
    rows.forEach(row => {
        tbody.appendChild(row);
        const subrow = tbody.querySelector(`.device-subrow[data-ip="${CSS.escape(row.dataset.ip)}"]`);
        if (subrow) tbody.appendChild(subrow);
    });
}

// updateSortIndicator shows which column is sorted and in which direction. The
// arrow flips between ascending and descending; every other column shows the
// neutral glyph. The header row is not replaced on refresh, so this only needs
// to run when the sort itself changes.
function updateSortIndicator() {
    document.querySelectorAll('.table th[data-sort]').forEach(th => {
        const icon = th.querySelector('.sort-icon');
        if (th.dataset.sort === sortColumn) {
            th.classList.add('sorted');
            if (icon) icon.textContent = sortAsc ? '↑' : '↓';
        } else {
            th.classList.remove('sorted');
            if (icon) icon.textContent = '↕';
        }
    });
    document.getElementById('reset-device-sort')?.classList.toggle('hidden', !sortColumn);
}

function sortTable(column) {
    if (sortColumn === column) {
        sortAsc = !sortAsc;
    } else {
        sortColumn = column;
        sortAsc = true;
    }
    applyCurrentSort();
    updateSortIndicator();
}

function resetDeviceSort() {
    sortColumn = null;
    sortAsc = true;
    if (activeNetworkFilters && activeNetworkFilters.length > 0) {
        applyCurrentSort();
    } else {
        restoreDefaultDeviceOrder();
    }
    updateSortIndicator();
}

captureDefaultDeviceOrder();

// Auto-refresh
//
// Refreshing must never disturb what the user is doing. Reloading the page
// would reset the scroll position, empty the search box, drop the status and
// group filters and undo any sorting, every thirty seconds. Instead the page is
// fetched in the background and only the parts that carry data are swapped in.
const AUTO_REFRESH_MS = 30000;
let autoRefreshInterval = null;
let lastPageRefreshTime = Date.now();
let isPageRefreshInFlight = false;
let refreshCountdownTicker = null;

function updateRefreshCountdown() {
    const now = Date.now();
    const nextRefreshTime = lastPageRefreshTime + AUTO_REFRESH_MS;
    const secondsRemaining = Math.max(0, Math.ceil((nextRefreshTime - now) / 1000));

    const countdownText = window.scanRefresh?.formatRefreshCountdown
        ? window.scanRefresh.formatRefreshCountdown({
            continuousScan,
            isRefreshing: isPageRefreshInFlight,
            secondsRemaining
        })
        : (isPageRefreshInFlight ? 'refreshing...' : (continuousScan ? `refresh in ${secondsRemaining}s` : 'refresh paused'));

    document.querySelectorAll('.refresh-countdown').forEach(el => {
        el.textContent = countdownText;
    });

    document.querySelectorAll('.stat-scan, #scan-time-top, .table-footer-label').forEach(container => {
        const lastScanUnix = parseInt(container.dataset.lastScanUnix, 10) || 0;
        const nextScanUnix = parseInt(container.dataset.nextScanUnix, 10) || 0;
        const isScanRunning = container.dataset.scanRunning === 'true';

        if (window.scanRefresh?.formatRefreshTooltip) {
            const tipText = window.scanRefresh.formatRefreshTooltip({
                continuousScan,
                isScanRunning,
                lastScanUnix,
                nextScanUnix,
                lastRefreshTimeMs: lastPageRefreshTime,
                nextRefreshTimeMs: nextRefreshTime,
                nowMs: now
            });
            container.setAttribute('data-tip', tipText);
            container.title = tipText;
            container.querySelectorAll('.refresh-countdown').forEach(rc => rc.setAttribute('data-tip', tipText));
            if (typeof window.refreshHintTipIfActive === 'function') {
                window.refreshHintTipIfActive(container);
            }
        }
    });
}

function startRefreshCountdownTicker() {
    if (refreshCountdownTicker) return;
    refreshCountdownTicker = setInterval(updateRefreshCountdown, 1000);
}

// refreshInPlace replaces the device table, the summary cards and the scan
// footer with fresh copies from the server.
//
// The markup comes from the server rather than being rebuilt here, so there is
// only ever one definition of how a device row looks.
//
// Returns false if the refresh could not be applied, which usually means the
// session has ended and the response was the login page.
async function refreshInPlace() {
    isPageRefreshInFlight = true;
    updateRefreshCountdown();
    let doc;
    try {
        const response = await fetch(location.href, { credentials: 'same-origin' });
        if (!response.ok) return false;
        doc = new DOMParser().parseFromString(await response.text(), 'text/html');
    } catch (e) {
        return false;
    } finally {
        isPageRefreshInFlight = false;
        updateRefreshCountdown();
    }

    const freshRows = doc.getElementById('devices-tbody');
    if (!freshRows) {
        if (typeof refreshConfiguredNetworksInPlace === 'function') {
            await refreshConfiguredNetworksInPlace();
        }
        return false;
    }

    // Preserve selected row across refresh
    const selectedRowEl = document.querySelector('.device-row.selected-row');
    const selectedIp = selectedRowEl?.dataset?.ip;
    const selectedMac = selectedRowEl?.dataset?.mac;

    document.getElementById('devices-tbody')?.replaceWith(freshRows);
    captureDefaultDeviceOrder();

    for (const selector of ['.stat-strip', '.table-footer', '#device-count', '#scan-time-top', '.scan-control-compact', '.btn-scan-all', '#scan-status-footer', '#configured-networks-section']) {
        const current = document.querySelector(selector);
        const replacement = doc.querySelector(selector);
        if (current && replacement) current.replaceWith(replacement);
    }
    const refreshedFooter = document.getElementById('scan-status-footer');
    if (refreshedFooter) {
        try {
            if (localStorage.getItem('scan-footer-minimized') === 'true') {
                refreshedFooter.classList.add('minimized');
            }
        } catch (_) {}
    }
    lastPageRefreshTime = Date.now();
    updateRefreshCountdown();

    if (selectedIp || selectedMac) {
        let rowToSelect = selectedIp ? document.querySelector(`.device-row[data-ip="${CSS.escape(selectedIp)}"]`) : null;
        if (!rowToSelect && selectedMac) {
            rowToSelect = document.querySelector(`.device-row[data-mac="${CSS.escape(selectedMac)}"]`);
        }
        if (rowToSelect) {
            rowToSelect.classList.add('selected-row');
            const subrowToSelect = deviceOperationState.findSubrowForDeviceRow(rowToSelect, document);
            if (subrowToSelect) subrowToSelect.classList.add('selected-row');
            const sidebar = document.getElementById('device-sidebar');
            if (sidebar && !sidebar.classList.contains('hidden')) {
                syncDeviceSidebarTelemetry(rowToSelect.dataset);
                const isFormActive = document.activeElement && document.getElementById('sb-edit-form')?.contains(document.activeElement);
                const hasUnsaved = sidebarHasUnsavedChanges();
                const canSyncForm = window.deviceOperationState?.shouldSyncSidebarForm
                    ? window.deviceOperationState.shouldSyncSidebarForm({ hasUnsavedChanges: hasUnsaved, isFormFocused: !!isFormActive })
                    : (!hasUnsaved && !isFormActive);

                if (canSyncForm) {
                    populateSidebarEditForm(rowToSelect.dataset);
                    initializeSidebarSaveState();
                }
            }
        } else {
            const sidebar = document.getElementById('device-sidebar');
            if (sidebar && !sidebar.classList.contains('hidden')) {
                closeDeviceSidebar({ clearHistory: true });
            }
        }
    }
    updateSidebarReopenTab();

    // The search box, filter dropdowns and column sort are deliberately left
    // alone, so re-apply what they currently say to the rows that just arrived.
    // Without re-sorting, a live-refreshing table would jump back to server
    // order every interval, quietly undoing the user's chosen sort.
    updateRelativeTimes();
    filterDevices();
    applyCurrentSort();
    // Let the scroll-dock re-measure in case the new strip is a different height.
    window.dispatchEvent(new Event('devices-refreshed'));
    return true;
}

function startAutoRefresh() {
    if (autoRefreshInterval) return;
    autoRefreshInterval = setInterval(async () => {
        // While a scan job is running, avoid polling/replacing the table midway through to prevent
        // partial-scan flicker and premature device separation.
        if (scanCoordinator?.activeProgress?.status === 'running') {
            return;
        }

        // If the refresh could not be applied the session has probably ended.
        // Reload so the user is taken to the login page rather than left
        // looking at a table that has quietly stopped updating.
        if (!(await refreshInPlace())) location.reload();
    }, AUTO_REFRESH_MS);
}

// Continuous scan is the single control for "live vs snapshot". When on, the
// server keeps scanning AND the browser auto-refreshes to show it AND the "Live"
// cue appears; when off, everything is a static snapshot. Binding the view to
// this one setting removes the confusing "scanning but frozen" combination.
// The initial state is rendered into the toggle by the server.
let continuousScan = !!(document.getElementById('continuous-scan-toggle') &&
    document.getElementById('continuous-scan-toggle').classList.contains('active'));

function stopAutoRefresh() {
    if (autoRefreshInterval) {
        clearInterval(autoRefreshInterval);
        autoRefreshInterval = null;
    }
}

// Bring the view (auto-refresh polling and the "Live" cue) in line with the
// current continuous-scan state.
function applyContinuousScanState() {
    document.documentElement.classList.toggle('live-view', continuousScan);
    if (continuousScan) startAutoRefresh();
    else stopAutoRefresh();
    updateRefreshCountdown();
}

// toggleContinuousScan switches the server's background scanner on or off at
// runtime. The choice is persisted server-side, so it survives a restart and
// lets a user scan once and sit on the snapshot.
async function toggleContinuousScan() {
    const toggle = document.getElementById('continuous-scan-toggle');
    if (!toggle) return;
    const next = !continuousScan;
    try {
        const res = await api('scan/continuous', { enabled: next }, 'POST');
        if (!res || !res.success) throw new Error((res && res.error) || 'request failed');
    } catch (e) {
        showToast('Could not change continuous scan: ' + e.message, 'error');
        return;
    }
    continuousScan = next;
    toggle.classList.toggle('active', next);
    toggle.setAttribute('aria-checked', next ? 'true' : 'false');
    applyContinuousScanState();
    showToast(next
        ? 'Continuous scan on: the server keeps scanning your networks and the view updates automatically.'
        : 'Continuous scan off: showing a static snapshot. Click Scan All whenever you want a fresh one.',
        'info', 5000);
}

// Start the view in whatever state the server reports (dashboard only).
if (document.getElementById('devices-tbody') || document.getElementById('continuous-scan-toggle')) {
    applyContinuousScanState();
    startRefreshCountdownTicker();
}

// Keyboard support for the toolbar switch (role="switch" tabindex="0").
document.addEventListener('keydown', e => {
    const sw = e.target.closest && e.target.closest('.toggle-switch[role="switch"]');
    if (sw && (e.key === 'Enter' || e.key === ' ')) {
        e.preventDefault();
        sw.click();
    }
});

// Keyboard shortcuts
document.addEventListener('keydown', e => {
    // Ignore if typing in input
    if (e.target.matches('input, textarea, select')) return;

    switch (e.key.toLowerCase()) {
        case '/':
            e.preventDefault();
            document.getElementById('device-search')?.focus();
            break;
        case 'r':
            refreshAfterScan();
            break;
        case 't':
            toggleTheme();
            break;
        // Escape is handled by a dedicated listener below so it also works
        // while focus is inside a modal input, where this handler bails out.
    }
});

// Close modal on backdrop click
document.addEventListener('click', e => {
    if (e.target && e.target.classList && e.target.classList.contains('modal')) {
        closeModal(e.target);
    }
});

// Close modal on Escape
document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
        const hasOpenModal = Array.from(document.querySelectorAll('.modal')).some(
            m => m.style.display && m.style.display !== 'none'
        );
        if (hasOpenModal) {
            e.stopImmediatePropagation?.();
            closeModal();
        }
    }
});

// --- Relative times ---------------------------------------------------
//
// "3 min ago" is rendered once by the server. Left alone it freezes, so a page
// open for an hour still claims three minutes, which is exactly the false
// impression these timestamps exist to prevent. Anything carrying a
// data-relative-time attribute (a unix timestamp) is rewritten periodically.

function relativeTime(unixSeconds) {
    const diff = Math.floor(Date.now() / 1000) - unixSeconds;

    if (diff < 0) return 'just now';
    if (diff < 60) return 'just now';

    const minutes = Math.floor(diff / 60);
    if (minutes < 60) return minutes === 1 ? '1 min ago' : `${minutes} min ago`;

    const hours = Math.floor(diff / 3600);
    if (hours < 24) return hours === 1 ? '1 hr ago' : `${hours} hr ago`;

    const days = Math.floor(diff / 86400);
    if (days < 7) return days === 1 ? '1 day ago' : `${days} days ago`;

    // Older than a week, show the date instead, matching the server format.
    return new Date(unixSeconds * 1000).toLocaleDateString('en-US', {
        month: 'short', day: 'numeric', year: 'numeric'
    });
}

function updateRelativeTimes() {
    document.querySelectorAll('[data-relative-time]').forEach(el => {
        if (window.deviceOperationState?.isElementProtectedFromTimeUpdate && window.deviceOperationState.isElementProtectedFromTimeUpdate(el)) {
            return;
        }
        const ts = parseInt(el.dataset.relativeTime, 10);
        if (!isNaN(ts) && ts > 0) {
            el.textContent = relativeTime(ts);
        }
    });
}

updateRelativeTimes();
setInterval(updateRelativeTimes, 30000);

// --- Tailscale control ------------------------------------------------

// connectTailscale brings the machine up on its tailnet.
//
// If the machine still needs to sign in, the server returns a login URL
// instead of connecting, which is shown as a link rather than trying to
// automate the browser sign-in.
async function connectTailscale() {
    const msg = document.getElementById('tailscale-message');
    if (msg) msg.textContent = 'Connecting...';
    try {
        const result = await api('tailscale/connect', {}, 'POST');
        const data = result.data || {};

        if (data.login_url) {
            if (msg) {
                // Build the link with the DOM rather than innerHTML so the URL
                // cannot inject markup.
                msg.textContent = 'Tailscale needs you to sign in: ';
                const a = document.createElement('a');
                a.href = data.login_url;
                a.target = '_blank';
                a.rel = 'noopener';
                a.textContent = 'open sign in';
                msg.appendChild(a);
                msg.appendChild(document.createTextNode('. Finish it, then refresh this page.'));
            }
            return;
        }

        showToast('Tailscale connected', 'success');
        setTimeout(() => location.reload(), 1000);
    } catch (e) {
        if (msg) msg.textContent = '';
        showToast('Could not connect: ' + e.message, 'error');
    }
}

// disconnectTailscale takes the machine off its tailnet, after warning that
// this can cut the connection the user is reaching the dashboard through.
async function disconnectTailscale() {
    const warning =
        'Disconnect Tailscale?\n\n' +
        'If you are reaching this dashboard over Tailscale, disconnecting will ' +
        'cut your connection and you will need local access to reconnect.';
    if (!confirm(warning)) return;

    try {
        await api('tailscale/disconnect', {}, 'POST');
        showToast('Tailscale disconnected', 'warning');
        setTimeout(() => location.reload(), 1000);
    } catch (e) {
        showToast('Could not disconnect: ' + e.message, 'error');
    }
}

// Summary strip scroll-dock: as the page scrolls and the strip's top reaches
// the header, add .strip-docked to <body>. CSS then lifts the strip to
// position: fixed in the header band (transparent + light). It snaps in the
// instant it touches, so the glass bar is never painted over the header.
//
// The whole thing is driven by a class on <body> and matched by CSS selector;
// the strip is never moved or held in a variable, so an auto-refresh that swaps
// the strip element out cannot break it. The holder reserves the strip's height
// (via --strip-h) so the page never jumps. No-ops on narrow screens and reduced
// motion.
(function initStatDock() {
    const holder = document.querySelector('.stat-strip-holder');
    const header = document.querySelector('.header');
    if (!holder || !header) return;

    const wide = window.matchMedia('(min-width: 1100px)');
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)');
    const brand = header.querySelector('.header-brand');
    const nav = header.querySelector('.header-nav');
    let touchAt = Infinity;

    // Bound the docked strip to the space between the logo and the nav, so it
    // can never slide under either. The nav widens when a "Sign out" link is
    // present (auth enabled) and shifts with the monitor width, so measure it
    // live rather than assuming a fixed layout.
    function measureDockBounds() {
        if (!brand || !nav) return;
        const gap = 20;
        const left = Math.round(brand.getBoundingClientRect().right + gap);
        const right = Math.round(window.innerWidth - nav.getBoundingClientRect().left + gap);
        document.documentElement.style.setProperty('--dock-left', Math.max(0, left) + 'px');
        document.documentElement.style.setProperty('--dock-right', Math.max(0, right) + 'px');
    }

    function measure() {
        // Reserve exactly the strip's height, and find the scroll offset at
        // which the holder's top reaches the header's bottom (the touch point).
        // Re-query the strip so a refreshed one is always measured.
        const strip = holder.querySelector('.stat-strip');
        if (strip) holder.style.setProperty('--strip-h', strip.offsetHeight + 'px');
        touchAt = Math.max(0, holder.getBoundingClientRect().top + window.scrollY - header.offsetHeight);
        measureDockBounds();
    }

    // Drop the least-critical pieces from the docked strip only as far as
    // needed to keep it on one line inside its band: the scanned/Live line
    // first, then the chips. Driven by the real overflow (scrollWidth beyond
    // the band's clientWidth), so it adapts to any monitor width and nav size
    // instead of guessing a breakpoint.
    function fitDock() {
        const strip = holder.querySelector('.stat-strip');
        if (!strip) return;
        document.body.classList.remove('dock-hide-scan', 'dock-hide-meta');
        if (strip.scrollWidth > strip.clientWidth + 1) document.body.classList.add('dock-hide-scan');
        if (strip.scrollWidth > strip.clientWidth + 1) document.body.classList.add('dock-hide-meta');
    }

    let wasDocked = false;
    function onScroll() {
        const docked = wide.matches && !reduce.matches && window.scrollY >= touchAt;
        document.body.classList.toggle('strip-docked', docked);
        if (docked && !wasDocked) fitDock();
        if (!docked) document.body.classList.remove('dock-hide-scan', 'dock-hide-meta');
        wasDocked = docked;
    }

    function remeasure() {
        // Only re-measure the reserve while undocked; a docked holder is a fixed
        // reserve. The dock bounds, though, must track the header at any width.
        if (!document.body.classList.contains('strip-docked')) measure();
        else measureDockBounds();
        onScroll();
        if (document.body.classList.contains('strip-docked')) fitDock();
    }

    measure();
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', remeasure);
    // An auto-refresh can swap in a strip of a different height (e.g. a flagged
    // chip appears), so re-measure the reserve and touch point after each one.
    window.addEventListener('devices-refreshed', remeasure);
})();

function syncScanFooterOffset() {
    const footer = document.getElementById('scan-status-footer');
    let footerH = 0;
    if (footer) {
        if (footer.offsetHeight > 0) {
            footerH = footer.offsetHeight;
        } else {
            footerH = footer.classList.contains('minimized') ? 26 : 38;
        }
    }
    document.documentElement.style.setProperty('--scan-footer-h', footerH + 'px');

    const scrollTopBtn = document.getElementById('scroll-top');
    if (scrollTopBtn) {
        const saveBar = document.getElementById('sb-save-bar');
        const saveBarVisible = saveBar && !saveBar.classList.contains('hidden');
        const saveBarH = saveBarVisible ? ((saveBar.offsetHeight > 0 ? saveBar.offsetHeight : 48) + 12) : 0;
        scrollTopBtn.style.bottom = (16 + footerH + saveBarH) + 'px';
    }
}

// Back-to-top button: a floating orangutan that appears once the page is
// scrolled past a threshold and smoothly returns to the top when clicked.
(function initScrollTop() {
    const btn = document.getElementById('scroll-top');
    if (!btn) return;

    const THRESHOLD = 300;
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)');

    // Sit the button in the bottom-right corner, always clear of the vertical
    // scrollbar. That scrollbar has real width on Linux/Windows (~15px) and
    // zero width on overlay-scrollbar systems like macOS, so measure it
    // (innerWidth includes it, clientWidth does not) and add it to the inset.
    // This keeps the button off the scrollbar on every platform and view.
    function place() {
        const scrollbar = Math.max(0, window.innerWidth - document.documentElement.clientWidth);
        btn.style.left = 'auto';
        btn.style.right = (18 + scrollbar) + 'px';
        syncScanFooterOffset();
    }

    function onScroll() {
        btn.classList.toggle('visible', window.scrollY > THRESHOLD);
    }

    place();
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', place);
    window.addEventListener('devices-refreshed', place);

    btn.addEventListener('click', () => {
        window.scrollTo({ top: 0, behavior: reduce.matches ? 'auto' : 'smooth' });
    });
})();

// Sticky header & table column headers dynamic offset measurement
(function initStickyHeader() {
    function measureOffsets() {
        const header = document.querySelector('.header');
        const secHeader = document.querySelector('.section-header');
        const toolbar = document.querySelector('.table-toolbar');
        const headerH = header ? header.offsetHeight : 64;
        const secHeaderH = secHeader ? secHeader.offsetHeight : 54;
        const toolbarH = toolbar ? toolbar.offsetHeight : 38;

        document.documentElement.style.setProperty('--header-h', headerH + 'px');
        document.documentElement.style.setProperty('--section-header-h', secHeaderH + 'px');
        document.documentElement.style.setProperty('--table-toolbar-h', toolbarH + 'px');
        document.documentElement.style.setProperty('--table-thead-top', (headerH + secHeaderH + toolbarH) + 'px');
        syncScanFooterOffset();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', measureOffsets);
    } else {
        measureOffsets();
    }
    window.addEventListener('resize', measureOffsets);
    window.addEventListener('devices-refreshed', measureOffsets);
})();

function updateScanStatusFooter(progress) {
    const footer = document.getElementById('scan-status-footer');
    if (!footer) return;

    const dot = footer.querySelector('.scan-status-dot');
    const label = document.getElementById('scan-status-label');
    const detail = document.getElementById('scan-status-detail');

    const isScanning = progress && progress.status === 'running';
    if (dot) dot.classList.toggle('active', Boolean(isScanning));

    if (label) {
        if (isScanning) {
            const current = progress.stage === 'deep'
                ? `Services: ${progress.current_network || 'all hosts'}`
                : `Scanning: ${progress.current_network_name || progress.current_network || 'networks'}`;
            label.textContent = current;
        } else {
            label.textContent = 'All networks idle';
        }
    }

    if (detail) {
        if (isScanning) {
            const pct = progress.percent >= 0 ? `${progress.percent}%` : '';
            detail.textContent = pct ? `(${pct})` : '';
        } else if (progress && progress.last_scan_ago) {
            detail.textContent = `scanned ${progress.last_scan_ago}`;
        }
    }

    if (progress && Array.isArray(progress.networks)) {
        progress.networks.forEach(n => {
            const chip = footer.querySelector(`.scan-ticker-chip[data-cidr="${CSS.escape(n.network)}"]`);
            if (chip) {
                const isNetScanning = isScanning && (n.status === 'scanning' || progress.current_network === n.network);
                chip.classList.toggle('scanning', isNetScanning);
                const timeEl = chip.querySelector('.ticker-net-time');
                if (timeEl) {
                    if (isNetScanning) {
                        timeEl.textContent = 'scanning...';
                    } else if (n.last_scan_ago) {
                        timeEl.textContent = n.last_scan_ago;
                    }
                }
                const btn = chip.querySelector('.btn-ticker-scan');
                if (btn) {
                    btn.disabled = isScanning;
                    if (isNetScanning) {
                        btn.innerHTML = '<svg class="spinner-svg" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="2" x2="12" y2="6"/><line x1="12" y1="18" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="7.76" y2="7.76"/><line x1="16.24" y1="16.24" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="6" y2="12"/><line x1="18" y1="12" x2="22" y2="12"/><line x1="4.93" y1="19.07" x2="7.76" y2="16.24"/><line x1="16.24" y1="7.76" x2="19.07" y2="4.93"/></svg>';
                    } else {
                        btn.innerHTML = '<svg width="9" height="9" viewBox="0 0 24 24" fill="currentColor" stroke="none"><polygon points="5 3 19 12 5 21 5 3"></polygon></svg>';
                    }
                }
            }
        });
    } else if (!isScanning) {
        footer.querySelectorAll('.scan-ticker-chip.scanning').forEach(chip => {
            chip.classList.remove('scanning');
            const btn = chip.querySelector('.btn-ticker-scan');
            if (btn) {
                btn.disabled = false;
                btn.innerHTML = '<svg width="9" height="9" viewBox="0 0 24 24" fill="currentColor" stroke="none"><polygon points="5 3 19 12 5 21 5 3"></polygon></svg>';
            }
        });
    }
}

function toggleScanFooter() {
    const footer = document.getElementById('scan-status-footer');
    if (!footer) return;
    if (window.scanRefresh && window.scanRefresh.toggleScanFooterMinimized) {
        window.scanRefresh.toggleScanFooterMinimized(footer);
    } else {
        footer.classList.toggle('minimized');
    }
    syncScanFooterOffset();
}

(function initScanFooter() {
    const footer = document.getElementById('scan-status-footer');
    if (!footer) {
        syncScanFooterOffset();
        return;
    }
    try {
        if (localStorage.getItem('scan-footer-minimized') === 'true') {
            footer.classList.add('minimized');
        }
    } catch (_) {}
    syncScanFooterOffset();
    if (typeof scanCoordinator !== 'undefined') {
        scanCoordinator.addListener(updateScanStatusFooter);
    }
})();

// Instant tooltips for truncated table cells (hostname, vendor, label). The
// native `title` attribute waits ~1s before showing (and resets to that delay
// when "cold"), so those cells use this instead: one shared element at the body
// level, shown the moment the pointer enters a cell whose text is actually
// clipped. Positioned in fixed coordinates so the cell's overflow never clips it.
(function initCellTips() {
    const table = document.getElementById('devices-table');
    if (!table) return;

    const tip = document.createElement('div');
    tip.id = 'cell-tip';
    tip.setAttribute('role', 'tooltip');
    document.body.appendChild(tip);

    const SELECTOR = '.hostname-cell, .vendor-cell, .label-cell, .ip-cell, .mac-cell';

    function isClipped(cell) {
        return cell.scrollWidth > cell.clientWidth + 1;
    }

    function show(cell) {
        const text = (cell.textContent || '').trim();
        if (!text || !isClipped(cell)) return;

        // Match the cell's own text exactly so the reveal reads as the same text
        // un-truncating in place rather than a separate label.
        const cs = getComputedStyle(cell);
        const c = cell.getBoundingClientRect();
        tip.textContent = text;
        tip.style.fontFamily = cs.fontFamily;
        tip.style.fontSize = cs.fontSize;
        tip.style.fontWeight = cs.fontWeight;
        tip.style.fontStyle = cs.fontStyle;
        tip.style.letterSpacing = cs.letterSpacing;
        tip.style.color = cs.color;
        tip.style.paddingLeft = cs.paddingLeft;
        tip.style.paddingRight = cs.paddingRight;
        tip.style.height = Math.round(c.height) + 'px';
        tip.classList.add('show');

        // Overlay the cell and grow to the right; nudge left only if the full
        // value would run off the right edge of the window.
        const t = tip.getBoundingClientRect();
        let left = c.left;
        if (left + t.width > window.innerWidth - 6) {
            left = Math.max(6, window.innerWidth - t.width - 6);
        }
        tip.style.left = Math.round(left) + 'px';
        tip.style.top = Math.round(c.top) + 'px';
    }

    function hide() {
        tip.classList.remove('show');
    }

    // Delegated hover. mouseover/mouseout bubble, so they cover cells added by
    // an auto-refresh too. Only hide when the pointer truly leaves the cell.
    table.addEventListener('mouseover', function (e) {
        const cell = e.target.closest(SELECTOR);
        if (cell) show(cell);
    });
    table.addEventListener('mouseout', function (e) {
        const cell = e.target.closest(SELECTOR);
        if (cell && !cell.contains(e.relatedTarget)) hide();
    });
    // A stale tooltip must not linger over new content.
    window.addEventListener('scroll', hide, { passive: true });
})();

// Row click selection for device rows. Clicking any row (outside action buttons, links,
// form inputs, copy elements, or active text selection) selects the row and opens the
// interactive sidebar drawer.
(function initDeviceRowSelection() {
    const networkMenu = document.getElementById('network-filter-menu');
    if (networkMenu) {
        networkMenu.addEventListener('change', function (e) {
            const cb = e.target.closest('input[type="checkbox"]');
            if (!cb) return;
            toggleNetworkDropdownFilter(cb.dataset.network || cb.value);
        });
    }

    const linkedChildrenList = document.getElementById('detail-linked-children-list');
    if (linkedChildrenList) {
        linkedChildrenList.addEventListener('click', function (e) {
            const btn = e.target.closest('.js-unlink-child');
            if (!btn) return;
            unlinkChildFromParent(btn.dataset.childIp || '', btn.dataset.parentIp || '');
        });
    }

    const scanHistoryBody = document.getElementById('scan-history-tbody');
    if (scanHistoryBody) {
        scanHistoryBody.addEventListener('click', function (e) {
            const tr = e.target.closest('.scan-history-row');
            if (!tr) return;
            const scanId = Number(tr.dataset.scanId);
            if (Number.isFinite(scanId)) {
                openScanDetailModal(scanId);
            }
        });
    }

    const presenceTimeline = document.getElementById('presence-timeline');
    if (presenceTimeline) {
        presenceTimeline.addEventListener('click', function (e) {
            const item = e.target.closest('.timeline-stream-item');
            if (!item || !item.dataset.ip) return;
            editDevice(item.dataset.ip);
        });
    }

    const liveProgressCard = document.getElementById('live-progress-card');
    if (liveProgressCard) {
        liveProgressCard.addEventListener('click', function (e) {
            const btn = e.target.closest('.js-start-selected-scan');
            if (btn) startSelectedScan(btn);
        });
    }

    const table = document.getElementById('devices-table');
    if (!table) return;
    table.addEventListener('click', function (e) {
        const notifyBtn = e.target.closest('.js-toggle-notify');
        if (notifyBtn) {
            e.stopPropagation();
            if (notifyBtn.dataset.ip) toggleNotifyOnSeenMain(notifyBtn.dataset.ip);
            return;
        }

        const deleteBtn = e.target.closest('.js-delete-device');
        if (deleteBtn) {
            e.stopPropagation();
            if (deleteBtn.dataset.ip) deleteDevice(deleteBtn.dataset.ip);
            return;
        }

        const trafficBadge = e.target.closest('.js-open-traffic');
        if (trafficBadge) {
            e.stopPropagation();
            if (trafficBadge.dataset.mac) openTrafficModal(trafficBadge.dataset.mac);
            return;
        }

        // Prevent trigger if they click an action button, a link, or custom form control inside the table
        if (e.target.closest('.actions-cell') ||
            e.target.closest('a') ||
            e.target.closest('button') ||
            e.target.closest('input') ||
            e.target.closest('select') ||
            e.target.closest('.copy-icon') ||
            e.target.closest('.copy-btn')) {
            return;
        }

        // If the user has highlighted/selected text (for copy-pasting), abort
        if (window.getSelection() && window.getSelection().toString().trim()) {
            return;
        }

        const row = deviceOperationState.resolveDeviceRow(e.target, document);
        if (row) {
            selectDeviceRow(row);
        }
    });

    // Synchronize hover state across the paired device-row and device-subrow
    table.addEventListener('mouseover', function (e) {
        const tr = e.target.closest('.device-row, .device-subrow');
        if (!tr) return;
        const main = tr.classList.contains('device-row') ? tr : tr.previousElementSibling;
        const sub = tr.classList.contains('device-subrow') ? tr : tr.nextElementSibling;
        if (main && main.classList.contains('device-row')) main.classList.add('row-hover');
        if (sub && sub.classList.contains('device-subrow')) sub.classList.add('row-hover');
    });
    table.addEventListener('mouseout', function (e) {
        const tr = e.target.closest('.device-row, .device-subrow');
        if (!tr) return;
        const main = tr.classList.contains('device-row') ? tr : tr.previousElementSibling;
        const sub = tr.classList.contains('device-subrow') ? tr : tr.nextElementSibling;
        if (main && main.classList.contains('device-row')) main.classList.remove('row-hover');
        if (sub && sub.classList.contains('device-subrow')) sub.classList.remove('row-hover');
    });
})();

// Keyboard navigation: Escape closes sidebar, ArrowUp/ArrowDown moves selection across visible rows
(function initKeyboardNav() {
    document.addEventListener('keydown', function (e) {
        const sidebar = document.getElementById('device-sidebar');
        const isSidebarOpen = sidebar && !sidebar.classList.contains('hidden');

        // Check if an input or form control is focused
        const isInputFocused = ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName);

        if (e.key === 'Escape') {
            if (isSidebarOpen) {
                e.preventDefault();
                if (isInputFocused) {
                    document.activeElement.blur();
                }
                closeDeviceSidebar();
            }
            return;
        }

        if (isInputFocused) {
            return;
        }

        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            const visibleRows = Array.from(document.querySelectorAll('.device-row')).filter(
                r => r.style.display !== 'none' && r.offsetParent !== null
            );
            if (visibleRows.length === 0) return;

            e.preventDefault();

            const currentRow = document.querySelector('.device-row.selected-row');
            let nextIndex = 0;

            if (currentRow) {
                const currentIndex = visibleRows.indexOf(currentRow);
                if (e.key === 'ArrowDown') {
                    nextIndex = (currentIndex >= 0 && currentIndex < visibleRows.length - 1) ? currentIndex + 1 : currentIndex;
                } else {
                    nextIndex = currentIndex > 0 ? currentIndex - 1 : 0;
                }
            } else {
                nextIndex = e.key === 'ArrowDown' ? 0 : visibleRows.length - 1;
            }

            const targetRow = visibleRows[nextIndex];
            if (targetRow) {
                selectDeviceRow(targetRow, { toggle: false });
                targetRow.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
            }
        }
    });
})();

// Clickable summary chips: clicking "N flagged" or "N moved" filters the device
// list to just those devices (and a second click clears it). Delegated on the
// document so it keeps working after an auto-refresh swaps the strip, and while
// the strip is docked in the header.
(function initStatChipFilters() {
    document.addEventListener('click', function (e) {
        const chip = e.target.closest && e.target.closest('.stat-chip-filter[data-filter]');
        if (chip) applyStatChipFilter(chip.dataset.filter);
    });
    document.addEventListener('keydown', function (e) {
        if (e.key !== 'Enter' && e.key !== ' ') return;
        const chip = e.target.closest && e.target.closest('.stat-chip-filter[data-filter]');
        if (chip) { e.preventDefault(); applyStatChipFilter(chip.dataset.filter); }
    });
})();

// Instant tooltips for small indicators carrying a data-tip attribute (moved,
// risk, web-interface, notes). One shared bubble at the body level shown the
// moment the pointer enters the element, so there is no native `title` delay.
// Delegated on the document, so it also covers rows added by an auto-refresh.
(function initHintTips() {
    let tip = null;
    let activeEl = null;
    function ensure() {
        if (!tip) {
            tip = document.createElement('div');
            tip.id = 'hint-tip';
            tip.setAttribute('role', 'tooltip');
            document.body.appendChild(tip);
        }
        return tip;
    }
    function show(el) {
        activeEl = el;
        const text = el.getAttribute('data-tip');
        if (!text) return;
        const t = ensure();
        t.textContent = text;
        t.classList.add('show');
        const r = el.getBoundingClientRect();
        const tr = t.getBoundingClientRect();
        let left = r.left + r.width / 2 - tr.width / 2;
        left = Math.max(6, Math.min(left, window.innerWidth - tr.width - 6));
        let top = r.top - tr.height - 8;      // above the icon by default
        if (top < 6) top = r.bottom + 8;       // drop below when no room above
        t.style.left = Math.round(left) + 'px';
        t.style.top = Math.round(top) + 'px';
    }
    function hide() {
        activeEl = null;
        if (tip) tip.classList.remove('show');
    }
    window.refreshHintTipIfActive = function (el) {
        if (tip && tip.classList.contains('show') && activeEl && (activeEl === el || activeEl.contains(el) || el.contains(activeEl))) {
            const text = activeEl.getAttribute('data-tip');
            if (text) tip.textContent = text;
        }
    };
    document.addEventListener('mouseover', function (e) {
        const el = e.target.closest && e.target.closest('[data-tip]');
        if (el) show(el);
    });
    document.addEventListener('mouseout', function (e) {
        const el = e.target.closest && e.target.closest('[data-tip]');
        if (el && !el.contains(e.relatedTarget)) hide();
    });
    window.addEventListener('scroll', hide, { passive: true });
})();

(function initResizableColumns() {
    const table = document.getElementById('devices-table');
    if (!table) return;

    const storageKey = 'lan-orangutan-col-widths';

    // Apply saved widths
    function applySavedWidths() {
        try {
            const saved = localStorage.getItem(storageKey);
            if (!saved) return;
            const widths = JSON.parse(saved);
            // If table schema changed (e.g. col-ssid moved to subrow, col-mac added, col-status removed), clear stale widths
            if (widths['col-ssid'] || !widths['col-mac'] || widths['col-status']) {
                localStorage.removeItem(storageKey);
                return;
            }
            Object.keys(widths).forEach(className => {
                if (className === 'col-actions') return;
                const elements = table.querySelectorAll('.' + className);
                elements.forEach(el => {
                    el.style.width = widths[className];
                });
            });
        } catch (e) {
            console.error('Failed to apply column widths', e);
        }
    }

    // Initialize drag handles
    function initHandles() {
        const headers = table.querySelectorAll('thead th');
        headers.forEach((th, i) => {
            // No resize handle on the action column
            if (th.classList.contains('col-actions')) return;

            // Remove existing handle if any
            const existing = th.querySelector('.col-resize-handle');
            if (existing) existing.remove();

            const handle = document.createElement('div');
            handle.className = 'col-resize-handle';
            th.appendChild(handle);

            let startX, startWidth;

            handle.addEventListener('mousedown', function (e) {
                e.preventDefault();
                startX = e.pageX;
                startWidth = th.offsetWidth;
                handle.classList.add('resizing');

                function onMouseMove(e) {
                    const width = startWidth + (e.pageX - startX);
                    // Minimum width constraint
                    const minWidth = 40;
                    const finalWidth = Math.max(minWidth, width) + 'px';

                    // Apply the width to all cells in this column (by matching class name)
                    const colClass = Array.from(th.classList).find(c => c.startsWith('col-'));
                    if (colClass) {
                        const cells = table.querySelectorAll('.' + colClass);
                        cells.forEach(cell => {
                            cell.style.width = finalWidth;
                        });
                    }
                }

                function onMouseUp() {
                    handle.classList.remove('resizing');
                    document.removeEventListener('mousemove', onMouseMove);
                    document.removeEventListener('mouseup', onMouseUp);

                    // Save new widths of all columns
                    const widths = {};
                    table.querySelectorAll('thead th').forEach(h => {
                        const colClass = Array.from(h.classList).find(c => c.startsWith('col-'));
                        if (colClass && colClass !== 'col-actions' && h.style.width) {
                            widths[colClass] = h.style.width;
                        }
                    });
                    localStorage.setItem(storageKey, JSON.stringify(widths));
                }

                document.addEventListener('mousemove', onMouseMove);
                document.addEventListener('mouseup', onMouseUp);
            });
        });
    }

    // Run on boot
    applySavedWidths();
    initHandles();

    // Re-apply widths and recreate handles after in-place auto refreshes
    window.addEventListener('devices-refreshed', function() {
        applySavedWidths();
        initHandles();
    });
})();

let scansPagePollInterval = null;

// Scans Page Live Updates & Timeline Rendering
async function initScansPage() {
    let lastScanStatus = null;
    scanCoordinator.addListener(progress => {
        if (progress) {
            renderLiveProgressCard(progress);
            if (lastScanStatus === 'running' && progress.status !== 'running') {
                refreshScansData();
            }
            lastScanStatus = progress.status;
        }
    });
    scanCoordinator.start();
    await refreshScansData();
    if (scansPagePollInterval) clearInterval(scansPagePollInterval);
    // Poll every 15 seconds when idle (scanCoordinator actively polls progress when running)
    scansPagePollInterval = setInterval(refreshScansData, 15000);

    const cleanupScansPage = () => {
        if (scansPagePollInterval) {
            clearInterval(scansPagePollInterval);
            scansPagePollInterval = null;
        }
        if (typeof scanCoordinator !== 'undefined' && scanCoordinator.stop) {
            scanCoordinator.stop();
        }
    };
    window.addEventListener('beforeunload', cleanupScansPage, { once: true });
    window.addEventListener('pagehide', cleanupScansPage, { once: true });

    document.querySelectorAll('.header-nav a, .header-brand').forEach(link => {
        link.addEventListener('click', cleanupScansPage, { capture: true });
    });
}

async function refreshScansData() {
    try {
        const historyRes = await fetch('/api/scans/history');
        const historyData = await historyRes.json();
        if (historyData.success) {
            renderScanHistory(historyData.data);
        }

        const q = (document.getElementById('timeline-search')?.value || '').trim();
        const url = q ? `/api/scans/events?q=${encodeURIComponent(q)}` : '/api/scans/events';
        const eventsRes = await fetch(url);
        const eventsData = await eventsRes.json();
        if (eventsData.success) {
            renderPresenceTimeline(eventsData.data);
        }

        // Also update live progress if visible
        const progressRes = await fetch('/api/scan/progress');
        const progressData = await progressRes.json();
        if (progressData.success) {
            renderLiveProgressCard(progressData.data);
        }
    } catch (e) {
        console.error('Failed to refresh scans page data', e);
    }
}

async function refreshConfiguredNetworksInPlace() {
    const section = document.getElementById('configured-networks-section');
    if (!section) return;
    try {
        const pageRes = await fetch(location.href, { credentials: 'same-origin' });
        if (!pageRes.ok) return;
        const doc = new DOMParser().parseFromString(await pageRes.text(), 'text/html');
        const freshList = doc.querySelector('#configured-networks-section .network-list');
        const currentList = section.querySelector('.network-list');
        if (currentList && freshList) {
            currentList.innerHTML = freshList.innerHTML;
        }
        const freshScanAll = doc.querySelector('#configured-networks-section .btn-scan-all');
        const currentScanAll = section.querySelector('.btn-scan-all');
        if (currentScanAll && freshScanAll) {
            currentScanAll.replaceWith(freshScanAll);
        }
    } catch (_) {}
}

function renderLiveProgressCard(progress) {
    const card = document.getElementById('live-progress-card');
    if (!card) return;

    card.innerHTML = htmlUtils.renderLiveProgressCardHtml(progress, { formatSeconds });
    if (progress && progress.status === 'running') {
        card.style.display = 'block';
        startProgressClock();
    } else {
        stopProgressClock();
    }
}

let progressClock = null;

function stopProgressClock() {
    if (progressClock) {
        clearInterval(progressClock);
        progressClock = null;
    }
}

function startProgressClock() {
    stopProgressClock();
    const updatedAt = Date.now();
    const elapsedEl = document.getElementById('scan-elapsed-live');
    const etaEl = document.getElementById('scan-eta-live');
    const elapsedBase = Number(elapsedEl?.dataset.seconds);
    const etaBase = Number(etaEl?.dataset.seconds);
    progressClock = setInterval(() => {
        const elapsedSinceUpdate = (Date.now() - updatedAt) / 1000;
        if (elapsedEl && Number.isFinite(elapsedBase)) elapsedEl.textContent = formatSeconds(elapsedBase + elapsedSinceUpdate);
        if (etaEl && Number.isFinite(etaBase)) etaEl.textContent = formatSeconds(Math.max(0, etaBase - elapsedSinceUpdate));
    }, 1000);
}

let currentScanHistory = [];
let currentScanModalDevices = [];
let rawScanHistory = [];
let historySelectedDay = new Date();
let historyShowAll = false;

function handleScanHistoryFilter() {
    renderScanHistory(rawScanHistory);
}

function changeHistoryDay(offset) {
    if (!historySelectedDay) {
        historySelectedDay = new Date();
    }
    historyShowAll = false;
    const d = new Date(historySelectedDay);
    d.setDate(d.getDate() + offset);
    const today = new Date();
    today.setHours(23, 59, 59, 999);
    if (d > today) return;
    historySelectedDay = d;
    renderScanHistory(rawScanHistory);
}

function jumpHistoryToday() {
    historyShowAll = false;
    historySelectedDay = new Date();
    renderScanHistory(rawScanHistory);
}

function handleHistoryDatePicker(val) {
    if (!val) return;
    historyShowAll = false;
    const parts = val.split('-');
    if (parts.length === 3) {
        historySelectedDay = new Date(parseInt(parts[0], 10), parseInt(parts[1], 10) - 1, parseInt(parts[2], 10));
        renderScanHistory(rawScanHistory);
    }
}

function toggleHistoryAllDays() {
    historyShowAll = !historyShowAll;
    renderScanHistory(rawScanHistory);
}

let lastRenderedScanHistoryKey = '';

function renderScanHistory(history) {
    const tbody = document.getElementById('scan-history-tbody');
    if (!tbody) return;

    if (history) {
        rawScanHistory = history;
    }
    const all = rawScanHistory || [];

    const searchInput = document.getElementById('scan-history-search');
    const typeSelect = document.getElementById('scan-history-type');
    const q = (searchInput?.value || '').toLowerCase().trim();
    const typeFilter = typeSelect?.value || 'all';

    // Update Day Toolbar UI
    const dayLabelEl = document.getElementById('history-current-day-label');
    const nextBtn = document.getElementById('history-next-day-btn');
    const datePicker = document.getElementById('history-date-picker');
    const showAllBtn = document.getElementById('history-show-all-btn');

    const now = new Date();
    const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const yesterday = new Date(today);
    yesterday.setDate(yesterday.getDate() - 1);

    if (showAllBtn) {
        showAllBtn.textContent = historyShowAll ? "Day View" : "Show All";
        showAllBtn.style.color = historyShowAll ? "var(--accent)" : "inherit";
    }

    if (historyShowAll) {
        if (dayLabelEl) dayLabelEl.textContent = "All Days";
        if (nextBtn) nextBtn.disabled = true;
    } else {
        if (datePicker && historySelectedDay) {
            const y = historySelectedDay.getFullYear();
            const m = String(historySelectedDay.getMonth() + 1).padStart(2, '0');
            const d = String(historySelectedDay.getDate()).padStart(2, '0');
            datePicker.value = `${y}-${m}-${d}`;
        }
        if (isSameDay(historySelectedDay, today)) {
            if (dayLabelEl) dayLabelEl.textContent = "Today";
            if (nextBtn) nextBtn.disabled = true;
        } else if (isSameDay(historySelectedDay, yesterday)) {
            if (dayLabelEl) dayLabelEl.textContent = "Yesterday";
            if (nextBtn) nextBtn.disabled = false;
        } else if (historySelectedDay) {
            if (dayLabelEl) dayLabelEl.textContent = historySelectedDay.toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' });
            if (nextBtn) nextBtn.disabled = false;
        }
    }

    // Filter by day, type, and search query
    let filtered = filterScanHistoryRows(all, { selectedDay: historySelectedDay, showAll: historyShowAll, typeFilter, query: q });

    currentScanHistory = filtered;

    const renderKey = `${filtered.length}-${filtered.map(r => `${r.id}:${r.status || r.success}:${r.duration}`).join(',')}`;
    if (renderKey === lastRenderedScanHistoryKey) {
        return;
    }
    lastRenderedScanHistoryKey = renderKey;

    if (filtered.length === 0) {
        const emptyMsg = q ? "No scan history matches your search" : historyShowAll ? "No scan history recorded yet" : "No scans recorded on this day";
        tbody.innerHTML = `<tr><td colspan="9" style="text-align: center; color: var(--text-muted); padding: 1.5rem;">${emptyMsg}</td></tr>`;
        return;
    }

    tbody.innerHTML = filtered.map(row => {
        const date = new Date(row.timestamp);
        const timeStr = typeof formatScanTimestamp === 'function'
            ? formatScanTimestamp(date)
            : date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        const relativeTime = typeof formatRelativeTime === 'function' ? formatRelativeTime(date) : '';
        const isDeep = row.scan_type === 'deep';
        const typeBadge = isDeep 
            ? `<span class="scan-type-badge scan-type-deep">Deep</span>`
            : `<span class="scan-type-badge scan-type-sweep">Sweep</span>`;

        let statusBadge = '';
        if (row.status === 'failed' || (!row.success && !row.status)) {
            statusBadge = `<span class="badge badge-failed" style="background: rgba(239, 68, 68, 0.15); color: #ef4444; padding: 0.2rem 0.5rem; border-radius: 4px; font-weight: bold; font-size: 0.8rem;" title="${escapeHtml(row.error || '')}">✗ Failed</span>`;
        } else if (row.status === 'warning') {
            statusBadge = `<span class="badge badge-warning" style="background: rgba(224, 132, 44, 0.15); color: #e0842c; padding: 0.2rem 0.5rem; border-radius: 4px; font-weight: bold; font-size: 0.8rem;" title="${escapeHtml(row.error || '')}">⚠ Warning</span>`;
        } else {
            statusBadge = `<span class="badge badge-success" style="background: rgba(44, 158, 107, 0.15); color: #2c9e6b; padding: 0.2rem 0.5rem; border-radius: 4px; font-weight: bold; font-size: 0.8rem;">✓ Success</span>`;
        }

        const fullTooltip = `${date.toLocaleString()}${relativeTime ? ` (${relativeTime})` : ''}`;

        return `
            <tr class="scan-history-row" data-scan-id="${Number(row.id)}" title="Click to view scan details">
                <td style="padding: 0.7rem; border-bottom: 1px solid var(--border); font-variant-numeric: tabular-nums;" title="${escapeHtml(fullTooltip)}">${escapeHtml(timeStr)}</td>
                <td style="padding: 0.7rem; border-bottom: 1px solid var(--border);"><strong>${escapeHtml(row.network)}</strong></td>
                <td style="padding: 0.7rem; border-bottom: 1px solid var(--border);">${typeBadge}</td>
                <td style="padding: 0.7rem; border-bottom: 1px solid var(--border);">${statusBadge}</td>
                <td style="padding: 0.7rem; border-bottom: 1px solid var(--border);"><span style="color: var(--accent); font-weight: bold;">${row.devices_online}</span></td>
                <td style="padding: 0.7rem; border-bottom: 1px solid var(--border);"><span style="color: #2c9e6b; font-weight: bold;">+${row.devices_joined}</span></td>
                <td style="padding: 0.7rem; border-bottom: 1px solid var(--border);"><span style="color: #2f7fd4; font-weight: bold;">+${row.devices_returned}</span></td>
                <td style="padding: 0.7rem; border-bottom: 1px solid var(--border);"><span style="color: #e0842c; font-weight: bold;">-${row.devices_left}</span></td>
                <td style="padding: 0.7rem; border-bottom: 1px solid var(--border); font-variant-numeric: tabular-nums;">${row.duration.toFixed(1)}s</td>
            </tr>
        `;
    }).join('');
}

async function openScanDetailModal(scanId) {
    const row = currentScanHistory.find(r => r.id === scanId);
    if (!row) return;

    const modal = document.getElementById('scan-detail-modal');
    if (!modal) return;

    const titleEl = document.getElementById('scan-modal-title');
    const metaEl = document.getElementById('scan-modal-meta');
    const errorEl = document.getElementById('scan-modal-error');
    const devSection = document.getElementById('scan-modal-devices-section');
    const searchInput = document.getElementById('scan-modal-search');

    const dateStr = new Date(row.timestamp).toLocaleString();
    if (titleEl) titleEl.textContent = `Scan Details: ${row.network}`;
    if (metaEl) {
        const badge = row.success ? '✓ Success' : '⚠ Failed';
        metaEl.textContent = `${dateStr} · Duration: ${row.duration.toFixed(1)}s · ${badge}`;
    }

    if (!row.success && row.error) {
        if (errorEl) {
            errorEl.innerHTML = `<strong>Scan Error:</strong> ${escapeHtml(row.error)}`;
            errorEl.style.display = 'block';
        }
    } else if (errorEl) {
        errorEl.style.display = 'none';
        errorEl.textContent = '';
    }

    if (searchInput) searchInput.value = '';

    // If devices_found was not loaded in summary, load on-demand
    if ((!row.devices_found || row.devices_found.length === 0) && row.devices_online > 0) {
        try {
            const res = await fetch(`/api/scans/history/${scanId}`);
            const data = await res.json();
            if (data && data.success && data.data && data.data.devices_found) {
                row.devices_found = data.data.devices_found;
            }
        } catch (_) {}
    }

    currentScanModalDevices = row.devices_found || [];

    if (devSection) devSection.style.display = 'block';
    renderScanModalDevices(currentScanModalDevices);

    modal.style.display = 'flex';
}

function closeScanDetailModal() {
    const modal = document.getElementById('scan-detail-modal');
    if (modal) modal.style.display = 'none';
}

function filterScanModalDevices() {
    const q = (document.getElementById('scan-modal-search')?.value || '').toLowerCase().trim();
    if (!q) {
        renderScanModalDevices(currentScanModalDevices);
        return;
    }
    const filtered = currentScanModalDevices.filter(d => {
        return (d.ip && d.ip.toLowerCase().includes(q)) ||
               (d.hostname && d.hostname.toLowerCase().includes(q)) ||
               (d.mac && d.mac.toLowerCase().includes(q)) ||
               (d.vendor && d.vendor.toLowerCase().includes(q));
    });
    renderScanModalDevices(filtered);
}

function renderScanModalDevices(devices) {
    const tbody = document.getElementById('scan-modal-tbody');
    const countEl = document.getElementById('scan-modal-count');
    if (countEl) countEl.textContent = devices ? devices.length : 0;
    if (!tbody) return;

    if (!devices || devices.length === 0) {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: var(--text-muted); padding: 1.5rem;">No devices discovered</td></tr>`;
        return;
    }

    tbody.innerHTML = devices.map(d => {
        const ping = d.response_time != null ? `${d.response_time.toFixed(1)}ms` : '-';
        const ports = d.open_ports && d.open_ports.length > 0 ? d.open_ports.join(', ') : '-';
        const vendorText = d.vendor ? `<div style="font-size: 0.75rem; color: var(--text-muted);">${escapeHtml(d.vendor)}</div>` : '';
        const macText = d.mac ? `<code>${escapeHtml(d.mac)}</code>` : '<span style="color: var(--text-muted);">-</span>';
        
        return `
            <tr>
                <td style="padding: 0.6rem 0.8rem; border-bottom: 1px solid var(--border);"><strong>${escapeHtml(d.ip)}</strong></td>
                <td style="padding: 0.6rem 0.8rem; border-bottom: 1px solid var(--border);">${escapeHtml(d.hostname || '-')}</td>
                <td style="padding: 0.6rem 0.8rem; border-bottom: 1px solid var(--border);">${macText}${vendorText}</td>
                <td style="padding: 0.6rem 0.8rem; border-bottom: 1px solid var(--border);">${escapeHtml(ping)}</td>
                <td style="padding: 0.6rem 0.8rem; border-bottom: 1px solid var(--border);">${escapeHtml(ports)}</td>
            </tr>
        `;
    }).join('');
}

let lastRenderedTimelineKey = '';

function renderPresenceTimeline(events) {
    const container = document.getElementById('presence-timeline');
    if (!container) return;

    if (!events || events.length === 0) {
        if (lastRenderedTimelineKey !== 'empty') {
            lastRenderedTimelineKey = 'empty';
            container.innerHTML = `<div style="text-align: center; color: var(--text-muted); padding: 2rem 0;">No presence changes recorded yet</div>`;
        }
        return;
    }

    const firstEvt = events[0];
    const timelineKey = `${events.length}-${firstEvt?.id ?? ''}-${firstEvt?.created_at ?? ''}`;
    if (timelineKey === lastRenderedTimelineKey) {
        return;
    }
    lastRenderedTimelineKey = timelineKey;

    const now = new Date();
    const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const yesterday = new Date(today);
    yesterday.setDate(yesterday.getDate() - 1);

    let currentDayHeader = null;
    let html = `<div class="timeline-stream">`;

    events.forEach(evt => {
        const date = new Date(evt.created_at);
        const eventDay = new Date(date.getFullYear(), date.getMonth(), date.getDate());
        let dayTitle = '';
        if (isSameDay(eventDay, today)) {
            dayTitle = 'Today';
        } else if (isSameDay(eventDay, yesterday)) {
            dayTitle = 'Yesterday';
        } else {
            dayTitle = date.toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' });
        }

        if (dayTitle !== currentDayHeader) {
            currentDayHeader = dayTitle;
            html += `<div class="timeline-day-divider">${escapeHtml(dayTitle)}</div>`;
        }

        const timeStr = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        const relativeTime = formatRelativeTime(date);
        let durPill = '';

        if (evt.event === 'return' && evt.duration > 0) {
            durPill = `<span style="background: var(--bg-card-hover); padding: 1px 4px; border-radius: 3px; font-size: 0.72rem;">away ${escapeHtml(formatEventDuration(evt.duration))}</span>`;
        } else if (evt.event === 'leave' && evt.duration > 0) {
            durPill = `<span style="background: var(--bg-card-hover); padding: 1px 4px; border-radius: 3px; font-size: 0.72rem;">online ${escapeHtml(formatEventDuration(evt.duration))}</span>`;
        }

        html += htmlUtils.renderPresenceStreamItemHtml(evt, {
            dayTitle,
            timeStr,
            relativeTime,
            fullTimeStr: date.toLocaleString(),
            durPill
        });
    });

    html += `</div>`;
    container.innerHTML = html;
}

function formatEventDuration(seconds) {
    if (seconds < 60) return `${seconds.toFixed(0)}s`;
    const minutes = seconds / 60;
    if (minutes < 60) return `${minutes.toFixed(0)}m`;
    const hours = minutes / 60;
    if (hours < 24) return `${hours.toFixed(1)}h`;
    const days = hours / 24;
    return `${days.toFixed(1)}d`;
}

// Device Presence History Modal Actions
async function viewHistory(ip, mac) {
    const modal = document.getElementById('history-modal');
    const body = document.getElementById('history-modal-body');
    const title = document.getElementById('history-modal-title');
    if (!modal || !body) return;

    // Use IP/MAC details to name the title nicely
    title.textContent = `Presence History - ${ip || mac || 'Device'}`;
    body.innerHTML = '<div class="timeline-loading" style="padding: 2rem 0; text-align: center; color: var(--text-muted);">Loading activity history...</div>';
    modal.style.display = 'flex';

    try {
        const queryParams = [];
        if (ip) queryParams.push(`ip=${encodeURIComponent(ip)}`);
        if (mac) queryParams.push(`mac=${encodeURIComponent(mac)}`);
        const url = `/api/scans/events?${queryParams.join('&')}`;

        const res = await fetch(url);
        const result = await res.json();

        if (result.success && result.data && result.data.length > 0) {
            const events = result.data;

            // 1. Determine current online status from the newest event
            const isOnlineNow = events[0].event === 'return' || events[0].event === 'join';

            // 2. Reconstruct Sessions
            const sessions = [];
            const now = new Date();

            events.forEach(evt => {
                if (evt.event === 'leave') {
                    const endTime = new Date(evt.created_at);
                    const durationMs = evt.duration * 1000;
                    const startTime = new Date(endTime.getTime() - durationMs);
                    sessions.push({
                        start: startTime,
                        end: endTime,
                        duration: durationMs,
                        isCurrent: false,
                        ip: evt.ip,
                        networkName: evt.network_name || ''
                    });
                }
            });

            if (isOnlineNow) {
                const activeEvent = events.find(evt => evt.event === 'return' || evt.event === 'join');
                const startTime = activeEvent ? new Date(activeEvent.created_at) : new Date(now.getTime() - (5 * 60 * 1000));
                sessions.push({
                    start: startTime,
                    end: now,
                    duration: now.getTime() - startTime.getTime(),
                    isCurrent: true,
                    ip: activeEvent ? activeEvent.ip : ip,
                    networkName: (activeEvent && activeEvent.network_name) ? activeEvent.network_name : ''
                });
            }

            // Sort chronologically
            sessions.sort((a, b) => a.start - b.start);

            // 3. Define timeline range (min 24 hours, max 30 days)
            let timelineEnd = now.getTime();
            let timelineStart = now.getTime() - (24 * 60 * 60 * 1000); // 24h default

            if (sessions.length > 0) {
                const oldestStart = sessions[0].start.getTime();
                const thirtyDaysAgo = now.getTime() - (30 * 24 * 60 * 60 * 1000);
                if (oldestStart < timelineStart) {
                    timelineStart = Math.max(oldestStart, thirtyDaysAgo);
                }
            }
            const totalDuration = timelineEnd - timelineStart;

            // 4. Generate Session Bars HTML
            let sessionBarsHTML = '';
            sessions.forEach(session => {
                let sStart = Math.max(session.start.getTime(), timelineStart);
                let sEnd = Math.min(session.end.getTime(), timelineEnd);
                if (sEnd > sStart) {
                    const left = ((sStart - timelineStart) / totalDuration) * 100;
                    const width = ((sEnd - sStart) / totalDuration) * 100;
                    const durText = formatEventDuration((sEnd - sStart) / 1000);
                    
                    sessionBarsHTML += `
                        <div class="presence-session-bar" style="left: ${left}%; width: ${width}%;">
                            ${htmlUtils.renderPresenceTooltipHtml(session, durText, d => d.toLocaleString(), { fontSize: '0.8rem', titleSize: '0.85rem', includeIP: true, currentEndLabel: 'Present (Active Now)' })}
                        </div>
                    `;
                }
            });

            // 5. Build full chart element
            const startLabel = new Date(timelineStart).toLocaleDateString([], { month: 'short', day: 'numeric' }) + ' ' + new Date(timelineStart).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            const midLabel = new Date(timelineStart + totalDuration / 2).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            const timespanDays = (totalDuration / (1000 * 60 * 60 * 24)).toFixed(1);

            const chartHTML = `
                <div class="presence-chart-container">
                    <h4 style="margin-top: 0; margin-bottom: 0.75rem; font-size: 0.9rem; color: var(--text-muted); display: flex; justify-content: space-between;">
                        <span>Interactive Timeline (Hover for session details)</span>
                        <span style="font-size: 0.8rem; font-weight: normal;">Timespan: ${timespanDays} day${timespanDays === '1.0' ? '' : 's'}</span>
                    </h4>
                    <div class="presence-chart-track">
                        ${sessionBarsHTML}
                    </div>
                    <div style="display: flex; justify-content: space-between; font-size: 0.75rem; color: var(--text-muted); padding: 0 4px; position: relative;">
                        <span>${startLabel}</span>
                        <span style="position: absolute; left: 50%; transform: translateX(-50%);">${midLabel}</span>
                        <span>Present</span>
                    </div>
                </div>
            `;

            // 6. Build chronological log list
            const logHTML = `
                <h4 style="margin-top: 1.5rem; margin-bottom: 0.75rem; font-size: 0.9rem; color: var(--text-muted);">Chronological Log</h4>
                <div style="display: flex; flex-direction: column; gap: 8px;">
                    ${events.map(event => {
                        const dateVal = new Date(event.created_at);
                        const ago = relativeTime(Math.floor(dateVal.getTime() / 1000));
                        return htmlUtils.renderDetailedHistoryEventHtml({
                            ...event,
                            createdStr: dateVal.toLocaleString()
                        }, ago, formatSeconds);
                    }).join('')}
                </div>
            `;

            // Render both chart and logs inside the modal body
            body.innerHTML = chartHTML + logHTML;
        } else {
            body.innerHTML = '<div class="timeline-empty" style="padding: 2rem 0; color: var(--text-muted); font-size: 0.9rem; text-align: center;">No logged presence history for this device.</div>';
        }
    } catch (e) {
        console.error('Failed to view device history', e);
        body.innerHTML = '<div class="timeline-error" style="padding: 2rem 0; color: #ef4444; font-size: 0.9rem; text-align: center;">Failed to load activity logs.</div>';
    }
}

function closeHistoryModal() {
    const modal = document.getElementById('history-modal');
    if (modal) modal.style.display = 'none';
}

// Scans Page Timeline Live Searching
let timelineSearchTimeout = null;
function filterTimeline() {
    clearTimeout(timelineSearchTimeout);
    timelineSearchTimeout = setTimeout(async () => {
        const q = (document.getElementById('timeline-search')?.value || '').trim();
        const container = document.getElementById('presence-timeline');
        if (!container) return;

        container.innerHTML = `<div style="text-align: center; color: var(--text-muted); padding: 2rem 0;">Searching...</div>`;

        try {
            const url = q ? `/api/scans/events?q=${encodeURIComponent(q)}` : '/api/scans/events';
            const res = await fetch(url);
            const data = await res.json();
            if (data.success) {
                renderPresenceTimeline(data.data);
            }
        } catch (e) {
            console.error('Failed to search timeline', e);
            container.innerHTML = `<div style="text-align: center; color: #ef4444; padding: 2rem 0;">Error loading timeline events</div>`;
        }
    }, 250);
}

// Sync searchable datalist value back to hidden input linked_mac
function syncLinkedMacValue() {
    const searchInput = document.getElementById('edit-linked-mac-search');
    const hiddenInput = document.getElementById('edit-linked-mac');
    const datalist = document.getElementById('parent-devices-list');
    const badge = document.getElementById('linked-parent-badge');
    const unlinkBtn = document.getElementById('btn-unlink-device');
    if (!searchInput || !hiddenInput || !datalist) return;

    const val = searchInput.value;
    const option = Array.from(datalist.options).find(opt => opt.value === val);

    if (option) {
        const mac = option.getAttribute('data-mac');
        hiddenInput.value = mac;
        if (badge) {
            badge.textContent = `🔗 Linked to parent MAC: ${mac.toUpperCase()}`;
            badge.style.display = 'block';
        }
        if (unlinkBtn) {
            unlinkBtn.style.display = 'block';
        }
    } else {
        // If blank, clear hidden linked mac
        if (!val) {
            hiddenInput.value = '';
            if (badge) {
                badge.style.display = 'none';
                badge.textContent = '';
            }
            if (unlinkBtn) {
                unlinkBtn.style.display = 'none';
            }
        }
    }
}

// Dissolve parent-child alias link on child device
function unlinkDeviceAlias() {
    const searchInput = document.getElementById('edit-linked-mac-search');
    const hiddenInput = document.getElementById('edit-linked-mac');
    const badge = document.getElementById('linked-parent-badge');
    const unlinkBtn = document.getElementById('btn-unlink-device');

    if (searchInput) searchInput.value = '';
    if (hiddenInput) hiddenInput.value = '';
    if (badge) {
        badge.style.display = 'none';
        badge.textContent = '';
    }
    if (unlinkBtn) {
        unlinkBtn.style.display = 'none';
    }

    showToast('Link cleared. Click "Save Changes" to apply.', 'success');
}

// Sever alias relationship directly from parent's view
async function unlinkChildFromParent(childIP, parentIP) {
    if (!confirm(`Unlink this child device (${childIP}) from this parent?`)) return;
    try {
        const result = await api('device', { ip: childIP, linked_mac: "" }, 'POST');
        if (result.success) {
            showToast('Alias unlinked successfully', 'success');
            // Dynamically refresh the parent's details modal to reflect change instantly!
            await editDevice(parentIP);
        } else {
            showToast(result.error || 'Failed to unlink alias', 'error');
        }
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

// Scan Exclusions Management
async function loadScanExclusions() {
    const tbody = document.getElementById('scan-exclusions-table-body') || document.getElementById('exclusions-table-body');
    if (!tbody) return;

    try {
        const res = await fetch('/api/scan/exclusions');
        const data = await res.json();
        if (!data.success || !Array.isArray(data.data)) {
            tbody.innerHTML = '<tr><td colspan="6" style="text-align: center; color: var(--danger);">Failed to load scan exclusions</td></tr>';
            return;
        }

        const exclusions = data.data;
        if (exclusions.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" style="text-align: center; padding: 1.5rem; color: var(--text-muted);">No scan exclusions configured. Add an IP or MAC above to skip during sweeps.</td></tr>';
            return;
        }

        const renderRow = (typeof htmlUtils !== 'undefined' && htmlUtils.renderScanExclusionRowHtml)
            ? htmlUtils.renderScanExclusionRowHtml
            : renderScanExclusionRowFallback;

        tbody.innerHTML = exclusions.map(renderRow).join('');
    } catch (e) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align: center; color: var(--danger);">Failed to load scan exclusions</td></tr>';
    }
}

function renderScanExclusionRowFallback(ex) {
    const escape = typeof escapeHtml === 'function' ? escapeHtml : (s => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'));
    const id = escape(String(ex?.id ?? ''));
    const target = escape(ex?.target || '');
    const mac = ex?.mac ? `<code>${escape(ex.mac)}</code>` : '<span style="color: var(--text-muted);">—</span>';
    const notes = ex?.notes ? escape(ex.notes) : '<span style="color: var(--text-muted);">—</span>';
    const mode = ex?.scan_mode || 'skip_deep';
    let modeLabel = 'Normal';
    let badgeClass = 'badge-scan-excluded';
    if (mode === 'skip_deep') {
        modeLabel = 'Skip Deep Scan';
        badgeClass = 'badge-scan-skip-deep';
    } else if (mode === 'skip_quick') {
        modeLabel = 'Skip Quick Scan';
        badgeClass = 'badge-scan-skip-quick';
    } else if (mode === 'skip_all') {
        modeLabel = 'Exclude from All Scans';
        badgeClass = 'badge-scan-excluded';
    } else if (mode) {
        modeLabel = String(mode);
    }
    const createdDate = ex?.created_at ? new Date(ex.created_at).toLocaleDateString() : '—';

    return `
        <tr style="border-bottom: 1px solid var(--border);">
            <td style="padding: 0.75rem 0.5rem; font-weight: 500;"><code>${target}</code></td>
            <td style="padding: 0.75rem 0.5rem;">${mac}</td>
            <td style="padding: 0.75rem 0.5rem;">
                <span class="badge badge-scan-exclusion ${badgeClass}">${escape(modeLabel)}</span>
            </td>
            <td style="padding: 0.75rem 0.5rem; font-size: 0.9rem;">${notes}</td>
            <td style="padding: 0.75rem 0.5rem; color: var(--text-muted); font-size: 0.85rem;">${escape(createdDate)}</td>
            <td style="padding: 0.75rem 0.5rem; text-align: right;">
                <button type="button" class="btn btn-danger btn-sm js-delete-exclusion" data-exclusion-id="${id}">Delete</button>
            </td>
        </tr>
    `;
}

async function addScanExclusion(event) {
    if (event && typeof event.preventDefault === 'function') {
        event.preventDefault();
    }

    const targetInput = document.getElementById('new-exclusion-target');
    const modeSelect = document.getElementById('new-exclusion-mode');
    const notesInput = document.getElementById('new-exclusion-notes');

    const target = targetInput ? targetInput.value.trim() : '';
    const scan_mode = modeSelect ? modeSelect.value : 'skip_deep';
    const notes = notesInput ? notesInput.value.trim() : '';

    if (!target) {
        showToast('Target IP or MAC address is required', 'error');
        return;
    }

    try {
        const res = await fetch('/api/scan/exclusions', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ target, scan_mode, notes })
        });
        const data = await res.json();
        if (data.success) {
            showToast('Scan exclusion added', 'success');
            if (targetInput) targetInput.value = '';
            if (notesInput) notesInput.value = '';
            await loadScanExclusions();
        } else {
            showToast(data.error || 'Failed to add scan exclusion', 'error');
        }
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

async function deleteScanExclusion(id) {
    if (!id) return;
    if (typeof confirm === 'function' && !confirm('Are you sure you want to delete this scan exclusion?')) {
        return;
    }

    try {
        const res = await fetch(`/api/scan/exclusions/${encodeURIComponent(id)}`, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' }
        });
        const data = await res.json();
        if (data.success) {
            showToast('Scan exclusion deleted', 'success');
            await loadScanExclusions();
        } else {
            showToast(data.error || 'Failed to delete scan exclusion', 'error');
        }
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

let cachedExclusionDevices = null;
let activeAutocompleteIndex = -1;
let currentAutocompleteMatches = [];

async function fetchExclusionDevices() {
    if (cachedExclusionDevices && Array.isArray(cachedExclusionDevices) && cachedExclusionDevices.length > 0) {
        return cachedExclusionDevices;
    }
    try {
        const res = await fetch('/api/devices');
        const data = await res.json();
        let list = [];
        if (data && data.success && data.data) {
            list = Array.isArray(data.data) ? data.data : Object.values(data.data);
        } else if (data && typeof data === 'object') {
            list = Array.isArray(data) ? data : Object.values(data);
        }
        if (Array.isArray(list) && list.length > 0) {
            cachedExclusionDevices = list;
            return list;
        }
        return list || [];
    } catch {
        return [];
    }
}

function selectScanExclusionDevice(device) {
    if (!device) return;
    const targetInput = document.getElementById('new-exclusion-target');
    const notesInput = document.getElementById('new-exclusion-notes');
    const suggestionsBox = document.getElementById('scan-exclusion-suggestions');

    if (targetInput) {
        targetInput.value = device.mac || device.ip || '';
    }
    if (notesInput && (!notesInput.value || notesInput.value.trim() === '')) {
        const note = device.label || device.custom_hostname || device.unifi_name || device.hostname || '';
        if (note) {
            notesInput.value = note;
        }
    }
    if (suggestionsBox) {
        suggestionsBox.style.display = 'none';
        suggestionsBox.innerHTML = '';
    }
    currentAutocompleteMatches = [];
    activeAutocompleteIndex = -1;
}

async function handleScanExclusionAutocompleteInput() {
    const targetInput = document.getElementById('new-exclusion-target');
    const suggestionsBox = document.getElementById('scan-exclusion-suggestions');
    if (!targetInput || !suggestionsBox) return;

    const query = (targetInput.value || '').trim().toLowerCase();
    if (!query) {
        suggestionsBox.style.display = 'none';
        suggestionsBox.innerHTML = '';
        currentAutocompleteMatches = [];
        activeAutocompleteIndex = -1;
        return;
    }

    const devices = await fetchExclusionDevices();
    const matches = devices.filter(d => {
        const host = (d.hostname || '').toLowerCase();
        const customHost = (d.custom_hostname || '').toLowerCase();
        const unifiName = (d.unifi_name || '').toLowerCase();
        const label = (d.label || '').toLowerCase();
        const vendor = (d.vendor || '').toLowerCase();
        const ip = (d.ip || '').toLowerCase();
        const mac = (d.mac || '').toLowerCase();
        const net = (d.network_name || '').toLowerCase();
        return host.includes(query) ||
               customHost.includes(query) ||
               unifiName.includes(query) ||
               label.includes(query) ||
               vendor.includes(query) ||
               ip.includes(query) ||
               mac.includes(query) ||
               net.includes(query);
    }).slice(0, 8);

    currentAutocompleteMatches = matches;
    activeAutocompleteIndex = -1;

    const esc = (typeof escapeHtml === 'function')
        ? escapeHtml
        : (typeof window !== 'undefined' && typeof window.escapeHtml === 'function')
            ? window.escapeHtml
            : (s => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;'));

    if (matches.length === 0) {
        suggestionsBox.innerHTML = '<div class="autocomplete-empty">No matching devices found</div>';
        suggestionsBox.style.display = 'block';
        return;
    }

    let html = '';
    matches.forEach((d, idx) => {
        const name = d.label || d.custom_hostname || d.unifi_name || d.hostname || d.ip || 'Unknown Device';
        const netBadge = d.network_name ? `<span class="autocomplete-badge">${esc(d.network_name)}</span>` : '';
        html += `
            <div class="autocomplete-item" data-index="${idx}" role="option">
                <div class="autocomplete-item-header">
                    <span class="autocomplete-item-name">${esc(name)}</span>
                    ${netBadge}
                </div>
                <div class="autocomplete-item-details">
                    <span>${esc(d.ip || '—')}</span>
                    <span>•</span>
                    <span>${esc(d.mac || '—')}</span>
                </div>
            </div>
        `;
    });

    suggestionsBox.innerHTML = html;
    suggestionsBox.style.display = 'block';
}

function updateAutocompleteActiveItem(items) {
    if (!items || !items.forEach) return;
    items.forEach((item, idx) => {
        if (idx === activeAutocompleteIndex) {
            item.classList?.add('active');
            item.scrollIntoView?.({ block: 'nearest' });
        } else {
            item.classList?.remove('active');
        }
    });
}

function initScanExclusionAutocomplete() {
    const targetInput = document.getElementById('new-exclusion-target');
    const suggestionsBox = document.getElementById('scan-exclusion-suggestions');
    if (!targetInput || !suggestionsBox) return;

    if (targetInput.hasAttribute && targetInput.hasAttribute('data-autocomplete-bound')) return;
    targetInput.setAttribute?.('data-autocomplete-bound', 'true');

    fetchExclusionDevices().catch(() => {});

    targetInput.addEventListener('input', () => {
        handleScanExclusionAutocompleteInput();
    });

    targetInput.addEventListener('focus', () => {
        if ((targetInput.value || '').trim()) {
            handleScanExclusionAutocompleteInput();
        }
    });

    targetInput.addEventListener('keydown', (e) => {
        if (suggestionsBox.style.display === 'none' || currentAutocompleteMatches.length === 0) {
            return;
        }

        const items = suggestionsBox.querySelectorAll ? suggestionsBox.querySelectorAll('.autocomplete-item') : [];
        if (e.key === 'ArrowDown') {
            e.preventDefault();
            activeAutocompleteIndex = Math.min(activeAutocompleteIndex + 1, currentAutocompleteMatches.length - 1);
            updateAutocompleteActiveItem(items);
        } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            activeAutocompleteIndex = Math.max(activeAutocompleteIndex - 1, 0);
            updateAutocompleteActiveItem(items);
        } else if (e.key === 'Enter') {
            if (activeAutocompleteIndex >= 0 && activeAutocompleteIndex < currentAutocompleteMatches.length) {
                e.preventDefault();
                e.stopPropagation();
                selectScanExclusionDevice(currentAutocompleteMatches[activeAutocompleteIndex]);
            }
        } else if (e.key === 'Escape') {
            e.preventDefault();
            suggestionsBox.style.display = 'none';
        }
    });

    suggestionsBox.addEventListener('click', (e) => {
        const item = e.target.closest ? e.target.closest('.autocomplete-item') : null;
        if (!item) return;
        const idx = parseInt(item.dataset?.index ?? item.getAttribute?.('data-index'), 10);
        if (!isNaN(idx) && currentAutocompleteMatches[idx]) {
            selectScanExclusionDevice(currentAutocompleteMatches[idx]);
        }
    });

    if (typeof document !== 'undefined') {
        document.addEventListener('click', (e) => {
            if (e.target !== targetInput && !suggestionsBox.contains?.(e.target)) {
                suggestionsBox.style.display = 'none';
            }
        });
    }
}

(function initScanExclusions() {
    function shouldLoad() {
        if (typeof window !== 'undefined' && window.location && typeof window.location.pathname === 'string') {
            if (window.location.pathname.startsWith('/settings')) return true;
        }
        if (typeof document !== 'undefined') {
            if (document.getElementById('scan-exclusions-table') || document.getElementById('exclusions-table')) {
                return true;
            }
        }
        return false;
    }

    function setup() {
        const tableBody = document.getElementById('scan-exclusions-table-body') || document.getElementById('exclusions-table-body');
        if (tableBody) {
            tableBody.addEventListener('click', (e) => {
                const btn = e.target.closest('.js-delete-exclusion');
                if (!btn) return;
                const id = btn.dataset.exclusionId;
                if (id) deleteScanExclusion(id);
            });
        }

        const form = document.getElementById('scan-exclusion-form');
        if (form && !form.hasAttribute('data-bound')) {
            form.setAttribute('data-bound', 'true');
            form.addEventListener('submit', addScanExclusion);
        }

        initScanExclusionAutocomplete();

        if (shouldLoad()) {
            loadScanExclusions();
        }
    }

    if (typeof document !== 'undefined') {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', setup);
        } else {
            setup();
        }
    }
})();

async function submitSidebarAddIP(newIP) {
    const currentIP = document.getElementById('sb-edit-ip')?.value;
    if (!currentIP) return;

    let ip = newIP;
    if (!ip) {
        const input = document.querySelector('.js-new-ip-input');
        ip = input?.value?.trim();
    }
    if (!ip) {
        showToast('Please enter an IPv4 address', 'error');
        return;
    }

    try {
        const res = await fetch(`/api/devices/${encodeURIComponent(currentIP)}/ips`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ip })
        });
        const data = await res.json();
        if (data && data.success) {
            showToast(`Added IP ${ip}`, 'success');
            if (typeof refreshInPlace === 'function') {
                await refreshInPlace();
            }
            if (data.data && typeof populateSidebar === 'function') {
                populateSidebar(data.data);
            }
        } else {
            showToast(data.error || 'Failed to add IP attachment', 'error');
        }
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

async function setPrimaryDeviceIP(currentIP, targetIP) {
    const devIP = currentIP || document.getElementById('sb-edit-ip')?.value;
    if (!devIP || !targetIP) return;

    try {
        const res = await fetch(`/api/devices/${encodeURIComponent(devIP)}/ips/${encodeURIComponent(targetIP)}/primary`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' }
        });
        const data = await res.json();
        if (data && data.success) {
            showToast(`Set ${targetIP} as primary IP`, 'success');
            lastSidebarDeviceIp = targetIP;
            const selectedRow = document.querySelector('.device-row.selected-row');
            if (selectedRow) {
                selectedRow.dataset.ip = targetIP;
            }
            const editIp = document.getElementById('sb-edit-ip');
            if (editIp) {
                editIp.value = targetIP;
            }
            if (typeof refreshInPlace === 'function') {
                await refreshInPlace();
            }
            if (data.data && typeof populateSidebar === 'function') {
                populateSidebar(data.data);
            }
        } else {
            showToast(data.error || 'Failed to set primary IP', 'error');
        }
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

async function removeDeviceIPAttachment(currentIP, targetIP, purge = true) {
    const devIP = currentIP || document.getElementById('sb-edit-ip')?.value;
    if (!devIP || !targetIP) return;

    try {
        const res = await fetch(`/api/devices/${encodeURIComponent(devIP)}/ips/${encodeURIComponent(targetIP)}?purge=${purge ? 'true' : 'false'}`, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' }
        });
        const data = await res.json();
        if (data && data.success) {
            showToast(`IP ${targetIP} removed and history purged`, 'success');
            if (data.data?.ip) {
                lastSidebarDeviceIp = data.data.ip;
                const selectedRow = document.querySelector('.device-row.selected-row');
                if (selectedRow) {
                    selectedRow.dataset.ip = data.data.ip;
                }
                const editIp = document.getElementById('sb-edit-ip');
                if (editIp) {
                    editIp.value = data.data.ip;
                }
            }
            if (typeof refreshInPlace === 'function') {
                await refreshInPlace();
            }
            if (data.data && typeof populateSidebar === 'function') {
                populateSidebar(data.data);
            } else if (!data.data && typeof closeDeviceSidebar === 'function') {
                closeDeviceSidebar();
            }
        } else {
            showToast(data.error || 'Failed to remove IP', 'error');
        }
    } catch (e) {
        showToast('Error: ' + e.message, 'error');
    }
}

function handleSidebarIPAction(e) {
    const target = e.target;
    if (!target) return;

    const toggleBtn = target.closest?.('.js-toggle-add-ip');
    if (toggleBtn) {
        const container = toggleBtn.closest('.sb-ip-add-container');
        const form = container?.querySelector('.sb-ip-add-form');
        if (form) {
            const isHidden = form.style.display === 'none' || !form.style.display;
            form.style.display = isHidden ? 'flex' : 'none';
            toggleBtn.style.display = isHidden ? 'none' : 'inline-block';
            if (isHidden) {
                const input = form.querySelector('.js-new-ip-input');
                input?.focus();
            }
        }
        return;
    }

    const cancelBtn = target.closest?.('.js-cancel-new-ip');
    if (cancelBtn) {
        const container = cancelBtn.closest('.sb-ip-add-container');
        const form = container?.querySelector('.sb-ip-add-form');
        const toggle = container?.querySelector('.js-toggle-add-ip');
        if (form) form.style.display = 'none';
        if (toggle) toggle.style.display = 'inline-block';
        const input = form?.querySelector('.js-new-ip-input');
        if (input) input.value = '';
        return;
    }

    const saveBtn = target.closest?.('.js-save-new-ip');
    if (saveBtn) {
        submitSidebarAddIP();
        return;
    }

    const primaryBtn = target.closest?.('.js-set-primary-ip');
    if (primaryBtn) {
        const ip = primaryBtn.dataset?.ip ?? primaryBtn.getAttribute?.('data-ip');
        if (ip) {
            setPrimaryDeviceIP(null, ip);
        }
        return;
    }

    const removeBtn = target.closest?.('.js-remove-ip');
    if (removeBtn) {
        const ip = removeBtn.dataset?.ip ?? removeBtn.getAttribute?.('data-ip');
        if (ip) {
            const confirmed = (typeof confirm === 'function') ? confirm(`Remove IP ${ip} from this device and purge its history?`) : true;
            if (confirmed) {
                removeDeviceIPAttachment(null, ip, true);
            }
        }
        return;
    }
}

(function initSidebarIPHandlers() {
    function setup() {
        const ipEl = document.getElementById('sb-ip');
        if (ipEl && (!ipEl.hasAttribute || !ipEl.hasAttribute('data-ip-handlers-bound'))) {
            ipEl.setAttribute?.('data-ip-handlers-bound', 'true');
            ipEl.addEventListener?.('click', handleSidebarIPAction);
            ipEl.addEventListener?.('keydown', (e) => {
                if (e.key === 'Enter' && e.target?.classList?.contains?.('js-new-ip-input')) {
                    e.preventDefault();
                    submitSidebarAddIP();
                } else if (e.key === 'Escape' && e.target?.classList?.contains?.('js-new-ip-input')) {
                    const cancelBtn = e.target.closest?.('.sb-ip-add-form')?.querySelector?.('.js-cancel-new-ip');
                    cancelBtn?.click?.();
                }
            });
        }
    }
    if (typeof document !== 'undefined') {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', setup);
        } else {
            setup();
        }
    }
})();

if (typeof window !== 'undefined') {
    window.loadScanExclusions = loadScanExclusions;
    window.addScanExclusion = addScanExclusion;
    window.deleteScanExclusion = deleteScanExclusion;
    window.initScanExclusionAutocomplete = initScanExclusionAutocomplete;
    window.handleScanExclusionAutocompleteInput = handleScanExclusionAutocompleteInput;
    window.selectScanExclusionDevice = selectScanExclusionDevice;
    window.submitSidebarAddIP = submitSidebarAddIP;
    window.setPrimaryDeviceIP = setPrimaryDeviceIP;
    window.removeDeviceIPAttachment = removeDeviceIPAttachment;
    window.handleSidebarIPAction = handleSidebarIPAction;
}

