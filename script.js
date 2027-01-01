// Chart instances
let trafficChart;
let usageChart = null;

// State
let lastStats = null;
let peakDownload = 0;
let peakUpload = 0;
let isAdmin = false;
let pendingToggles = new Map();
let lockdownStatusRequest = 0;
let firewallRefreshRequest = 0;
let isRefreshing = false;
let refreshPending = false;
let isUpdatingStats = false;
let activeProcesses = [];
let activeFirewallRules = [];
let hasScannedOptimizer = false;
let hasScannedNetwork = false;
let lastUserProcessHtml = null;
let lastSystemProcessHtml = null;
let prefs = {
    notifications: true,
    refreshRateMs: 2000,
    startup: false,
    lightMode: false,
    largeText: false,
    dataCapGB: 0
};
const DEFAULT_PREFS = Object.freeze({
    notifications: true,
    refreshRateMs: 2000,
    startup: false,
    lightMode: false,
    largeText: false,
    dataCapGB: 0
});
const boundListeners = new WeakMap();
let pollIntervalId = null;
let tempFilesCategories = [];
let lastUsageHistory = null;
let lastTodayTotals = null;
const sortState = {}; // tableId -> { key, dir }
const shownNewApps = new Set(); // dedup new-app toasts per session

// Toast queue to avoid overwriting
let toastQueue = [];
let toastTimeoutId = null;

// Escape a value for safe interpolation into HTML text/attributes
function escHtml(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function escapeSelector(value) {
    const str = String(value ?? '');
    if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
        return CSS.escape(str);
    }
    return str.replace(/([ #;?%&,.+*~':"!^$[\]()=>|/@\\])/g, '\\$1');
}

// External integration hooks for real-time Windows events
window.FlowGuard = window.FlowGuard || {};
window.FlowGuard.onFirewallChanged = function() {
    refreshFirewall();
    refreshProcesses();
    checkLockdownStatus();
};

function bindOnce(idOrEl, event, handler, key = event) {
    const el = typeof idOrEl === 'string' ? document.getElementById(idOrEl) : idOrEl;
    if (!el || typeof el.addEventListener !== 'function') return;
    let keys = boundListeners.get(el);
    if (!keys) {
        keys = new Set();
        boundListeners.set(el, keys);
    }
    if (keys.has(key)) return;
    keys.add(key);
    el.addEventListener(event, handler);
}

function getProcessSearchInput() {
    return document.getElementById('dashboard-process-search') || document.querySelector('.search-bar input');
}

// Initialize — ensure correct ordering
window.addEventListener('pywebviewready', async () => {
    const workspaceStatus = document.getElementById('workspace-status');
    if (workspaceStatus) {
        workspaceStatus.textContent = 'Local session';
        workspaceStatus.dataset.state = 'connected';
    }
    attachStaticHandlers();
    attachProcessTableHandlers();
    attachSortHandlers();
    attachNetworkPresetHandlers();
    await loadPreferences();
    setupNavigation();
    // Sync startup from registry before starting polling so prefs.refreshRateMs is correct
    await syncStartupPref();
    checkAdmin();
    checkLockdownStatus();
    loadAppInfo();
    initChart();
    startPolling();
    updateStats();
    refreshProcesses();
    refreshFirewall();
    maybeShowWelcome();
});

async function loadAppInfo() {
    try {
        if (typeof pywebview === 'undefined' || !pywebview?.api?.get_app_info) return;
        const info = await pywebview.api.get_app_info();
        if (!info) return;
        const ver = info.version || '1.1.0';
        const aboutVer = document.getElementById('about-version');
        if (aboutVer) aboutVer.textContent = 'v' + ver;
        const sidebarVer = document.getElementById('sidebar-version');
        if (sidebarVer) sidebarVer.textContent = 'v' + ver.split('.').slice(0, 2).join('.');
        const dbPathEl = document.getElementById('about-db-path');
        if (dbPathEl) {
            const label = info.memory_fallback
                ? 'In-memory fallback (disk unavailable)'
                : (info.db_path || 'Local SQLite storage');
            dbPathEl.textContent = label;
            dbPathEl.title = label;
        }
    } catch (_) { /* optional metadata */ }
}

// The registry is the source of truth for the autostart entry
async function syncStartupPref() {
    try {
        const enabled = await pywebview.api.is_startup_enabled();
        prefs.startup = !!enabled;
        const cb = document.getElementById('pref-startup');
        if (cb) cb.checked = prefs.startup;
    } catch (e) { /* backend unavailable; keep stored value */ }
}

// ── Appearance (theme / accessibility) ──
function applyDisplayPrefs(recreateCharts) {
    if (document.body && document.body.classList) {
        document.body.classList.toggle('light-mode', !!prefs.lightMode);
        document.body.classList.toggle('large-text', !!prefs.largeText);
    }
    // NOTE: toggling a body class changes layout (fonts, padding, card size),
    // so any chart resize must happen AFTER the browser has applied the new
    // styles. Chart.js measures its parent container — resizing synchronously
    // here reads the stale (pre-theme) size and can grow the canvas each flip.
    const schedule = typeof requestAnimationFrame === 'function'
        ? requestAnimationFrame
        : (fn) => fn();
    schedule(() => {
        if (trafficChart) {
            applyChartTheme(trafficChart, ['upload', 'download']);
        }
        if (usageChart) {
            applyChartTheme(usageChart, ['download', 'upload']);
        }
    });
    // `recreateCharts` is kept for API compatibility but no longer destroys
    // charts: destroy()+re-init resets live traffic data and was the source
    // of the vertical growth loop on theme toggle.
}

function chartToken(name, fallback) {
    return getComputedStyle(document.body).getPropertyValue(name).trim() || fallback;
}

function getChartTheme() {
    return {
        grid: chartToken('--chart-grid', 'rgba(139, 151, 182, 0.15)'),
        tick: chartToken('--chart-tick', '#919bb0'),
        font: chartToken('--font-body', '"Segoe UI", system-ui, sans-serif'),
        upload: chartToken('--chart-upload', '#a79cfa'),
        uploadFill: chartToken('--chart-upload-fill', 'rgba(167, 156, 250, 0.12)'),
        download: chartToken('--chart-download', '#5ed4e5'),
        downloadFill: chartToken('--chart-download-fill', 'rgba(94, 212, 229, 0.14)')
    };
}

function applyChartTheme(chart, series) {
    const theme = getChartTheme();
    chart.options.scales.y.grid.color = theme.grid;
    chart.options.scales.y.ticks.color = theme.tick;
    chart.options.scales.x.ticks.color = theme.tick;
    if (chart.options.plugins.legend.display !== false) {
        chart.options.plugins.legend.labels.color = theme.tick;
    }
    chart.data.datasets.forEach((dataset, index) => {
        const color = series[index];
        dataset.borderColor = theme[color];
        dataset.backgroundColor = chart.config.type === 'bar' ? theme[color] : theme[color + 'Fill'];
    });
    chart.resize();
    chart.update('none');
}

function attachNetworkPresetHandlers() {
    document.querySelectorAll('.chip-btn[data-ping-host]').forEach(btn => {
        bindOnce(btn, 'click', () => {
            const input = document.getElementById('ping-input');
            if (input) {
                input.value = btn.dataset.pingHost || '';
                runPingTest();
            }
        }, 'click:ping-preset');
    });
}

// Wire up delegated events once; rows carry their data in HTML-encoded
// data attributes so process names/paths can never break the markup.
function attachProcessTableHandlers() {
    ['user-process-list', 'system-process-list'].forEach(listId => {
        const tbody = document.getElementById(listId);
        if (!tbody || tbody.dataset.bound) return;
        tbody.dataset.bound = '1';
        tbody.addEventListener('change', (e) => {
            const input = e.target.closest('input[data-fw-toggle]');
            if (!input) return;
            const row = input.closest('tr');
            if (!row) return;
            toggleFirewall(row.dataset.name, row.dataset.path, input.checked, row.dataset.pid);
        });
        tbody.addEventListener('click', (e) => {
            const menuBtn = e.target.closest('button[data-row-menu]');
            if (!menuBtn) return;
            e.stopPropagation();
            const row = menuBtn.closest('tr');
            if (!row) return;
            const rect = menuBtn.getBoundingClientRect();
            showProcessContextMenu(
                { preventDefault() {}, clientX: rect.left, clientY: rect.bottom + 4 },
                row.dataset.path,
                row.dataset.pid,
                row.dataset.name,
                row.dataset.createTime,
                row.dataset.system === '1'
            );
        });
        tbody.addEventListener('contextmenu', (e) => {
            const row = e.target.closest('tr[data-path]');
            if (!row) return;
            if (!row.dataset.path && !row.dataset.pid) return;
            showProcessContextMenu(
                e,
                row.dataset.path,
                row.dataset.pid,
                row.dataset.name,
                row.dataset.createTime,
                row.dataset.system === '1'
            );
        });
    });

    const rulesList = document.getElementById('rules-list');
    if (rulesList && !rulesList.dataset.bound) {
        rulesList.dataset.bound = '1';
        rulesList.addEventListener('click', async (e) => {
            const btn = e.target.closest('button[data-remove-rule]');
            if (!btn) return;
            const row = btn.closest('tr');
            if (!row) return;
            const name = row.dataset.name;
            const path = row.dataset.path || '';
            const ruleName = row.dataset.rule || '';
            btn.disabled = true;
            await toggleFirewall(name, path, false, undefined, ruleName);
            await refreshFirewall();
            refreshProcesses();
        });
    }

    const runningList = document.getElementById('running-procs-list');
    if (runningList && !runningList.dataset.bound) {
        runningList.dataset.bound = '1';
        runningList.addEventListener('contextmenu', (e) => {
            const row = e.target.closest('tr[data-path]');
            if (!row) return;
            if (!row.dataset.path && !row.dataset.pid) return;
            showProcessContextMenu(
                e,
                row.dataset.path,
                row.dataset.pid,
                row.dataset.name,
                row.dataset.createTime,
                row.dataset.system === '1'
            );
        });
    }
}

function setupNavigation() {
    const navLinks = document.querySelectorAll('.nav-links li[data-page]');
    const pages = document.querySelectorAll('.page');
    const workspacePage = document.getElementById('workspace-page');
    const main = document.getElementById('main-content');

    navLinks.forEach(link => {
        link.addEventListener('click', (e) => {
            e.stopPropagation();
            const pageId = link.getAttribute('data-page');
            
            navLinks.forEach(l => {
                l.classList.remove('active');
                l.removeAttribute('aria-current');
            });
            link.classList.add('active');
            link.setAttribute('aria-current', 'page');

            pages.forEach(p => p.classList.remove('active'));
            
            const targetPage = document.getElementById(pageId);
            if (targetPage) targetPage.classList.add('active');
            if (workspacePage) workspacePage.textContent = link.dataset.pageLabel || link.textContent.trim();
            if (main) main.scrollTop = 0;

            if (pageId === 'network' && !hasScannedNetwork) {
                hasScannedNetwork = true;
                refreshNetwork();
            }
            if (pageId === 'firewall') refreshFirewall();
            if (pageId === 'usage') {
                renderUsageChartFromCache();
                refreshUsageSummary();
            }
            if (pageId === 'optimizer') {
                if (!hasScannedOptimizer) {
                    hasScannedOptimizer = true;
                    scanTempFiles();
                }
                refreshRunningProcesses();
            }
        });
        // Keyboard support
        link.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                link.click();
            }
        });
    });
    document.getElementById('dashboard-open-firewall')?.addEventListener('click', () => {
        const firewallLink = document.querySelector('.nav-links li[data-page="firewall"]');
        firewallLink?.click?.();
        firewallLink?.focus?.();
    });
}

async function checkAdmin() {
    const status = document.getElementById('dashboard-privilege');
    try {
        isAdmin = await pywebview.api.is_admin();
        if (status) {
            status.textContent = isAdmin ? 'Administrator' : 'Standard user';
            status.dataset.state = isAdmin ? 'elevated' : 'standard';
        }
        const badge = document.getElementById('admin-status');
        if (!badge) return;
        if (isAdmin) {
            badge.classList.add('is-admin');
            badge.innerHTML = '<i class="fas fa-user-shield" aria-hidden="true"></i> Administrator';
        } else {
            badge.classList.remove('is-admin');
            badge.innerHTML = '<i class="fas fa-user" aria-hidden="true"></i> Standard user';
        }
    } catch (e) {
        if (status) {
            status.textContent = 'Unavailable';
            status.dataset.state = 'unavailable';
        }
        console.error("Failed to check admin status", e);
    }
}

function initChart() {
    if (typeof Chart === 'undefined') {
        console.warn("Chart.js not loaded - traffic chart disabled.");
        return;
    }
    const canvas = document.getElementById('trafficChart');
    if (!canvas) return;
    // Strip any stale inline size left by a previous Chart.js instance.
    // Chart.js writes style width/height on the canvas; after theme-driven
    // layout changes those stale values become the new measured size and
    // the chart grows on every toggle if they aren't cleared.
    canvas.removeAttribute('style');
    canvas.parentElement?.removeAttribute('style');
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    
    const theme = getChartTheme();
    const tickFont = { family: theme.font, size: 11 };

    trafficChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: Array(30).fill(''),
            datasets: [
                {
                    label: 'Upload',
                    data: Array(30).fill(null),
                    borderColor: theme.upload,
                    backgroundColor: theme.uploadFill,
                    fill: true,
                    tension: 0.28,
                    borderWidth: 2,
                    pointRadius: 0,
                    pointHoverRadius: 4
                },
                {
                    label: 'Download',
                    data: Array(30).fill(null),
                    borderColor: theme.download,
                    backgroundColor: theme.downloadFill,
                    fill: true,
                    tension: 0.28,
                    borderWidth: 2,
                    pointRadius: 0,
                    pointHoverRadius: 4
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            resizeDelay: 150,
            interaction: { mode: 'index', intersect: false },
            scales: {
                x: {
                    border: { color: theme.grid },
                    grid: { display: false },
                    ticks: { color: theme.tick, font: tickFont, maxRotation: 0, maxTicksLimit: 6 }
                },
                y: {
                    beginAtZero: true,
                    suggestedMax: 1024,
                    border: { display: false },
                    grid: { color: theme.grid },
                    ticks: {
                        color: theme.tick,
                        font: tickFont,
                        maxTicksLimit: 5,
                        callback: value => formatBytes(value) + '/s'
                    }
                }
            },
            plugins: {
                legend: { display: false },
                tooltip: {
                    bodyFont: { family: theme.font },
                    titleFont: { family: theme.font },
                    callbacks: { label: item => item.dataset.label + ': ' + formatBytes(item.raw) + '/s' }
                }
            },
            animation: { duration: 0 }
        }
    });
}

let statsIntervalId = null;
let usageIntervalId = null;

function startPolling() {
    if (pollIntervalId) clearInterval(pollIntervalId);
    if (statsIntervalId) clearInterval(statsIntervalId);
    if (usageIntervalId) clearInterval(usageIntervalId);
    
    statsIntervalId = setInterval(updateStats, prefs.refreshRateMs);
    pollIntervalId = setInterval(refreshProcesses, prefs.refreshRateMs); 
    usageIntervalId = setInterval(refreshUsageSummary, 10000);
}

function coercePrefBool(value, fallback) {
    if (typeof value === 'boolean') return value;
    if (value === 1 || value === '1' || value === 'true') return true;
    if (value === 0 || value === '0' || value === 'false') return false;
    return fallback;
}

function sanitizePrefs(raw, base = DEFAULT_PREFS) {
    const next = {
        notifications: base.notifications,
        refreshRateMs: base.refreshRateMs,
        startup: base.startup,
        lightMode: base.lightMode,
        largeText: base.largeText,
        dataCapGB: base.dataCapGB
    };
    if (typeof base.welcomeVersion === 'string') {
        next.welcomeVersion = base.welcomeVersion.slice(0, 16);
    }
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        return next;
    }
    if (Object.hasOwn(raw, 'notifications')) {
        next.notifications = coercePrefBool(raw.notifications, next.notifications);
    }
    if (Object.hasOwn(raw, 'lightMode')) {
        next.lightMode = coercePrefBool(raw.lightMode, next.lightMode);
    }
    if (Object.hasOwn(raw, 'largeText')) {
        next.largeText = coercePrefBool(raw.largeText, next.largeText);
    }
    if (Object.hasOwn(raw, 'startup')) {
        next.startup = coercePrefBool(raw.startup, next.startup);
    }
    if (Object.hasOwn(raw, 'refreshRateMs') &&
        (typeof raw.refreshRateMs === 'number' ||
            (typeof raw.refreshRateMs === 'string' && raw.refreshRateMs.trim() !== ''))) {
        const rateNum = Number(raw.refreshRateMs);
        if (Number.isFinite(rateNum)) {
            next.refreshRateMs = Math.max(1000, Math.min(Math.round(rateNum), 10000));
        }
    }
    if (Object.hasOwn(raw, 'dataCapGB') &&
        (typeof raw.dataCapGB === 'number' ||
            (typeof raw.dataCapGB === 'string' && raw.dataCapGB.trim() !== ''))) {
        const capNum = Number(raw.dataCapGB);
        if (Number.isFinite(capNum)) {
            next.dataCapGB = Math.max(0, Math.min(capNum, 9999));
        }
    }
    if (Object.hasOwn(raw, 'welcomeVersion') && typeof raw.welcomeVersion === 'string') {
        next.welcomeVersion = raw.welcomeVersion.slice(0, 16);
    }
    return next;
}

function syncRefreshRateDisplay(seconds) {
    const parsed = parseInt(seconds, 10);
    const rateSec = Math.max(1, Math.min(Number.isFinite(parsed) ? parsed : 2, 10));
    const rateEl = document.getElementById('pref-refresh-rate');
    if (rateEl) {
        rateEl.value = String(rateSec);
        if (typeof rateEl.setAttribute === 'function') {
            rateEl.setAttribute('aria-valuetext', `${rateSec} seconds`);
        }
    }
    const rateVal = document.getElementById('pref-refresh-val');
    if (rateVal) rateVal.textContent = `${rateSec}s`;
    return rateSec;
}

async function loadPreferences() {
    let loadedFromBackend = false;
    try {
        if (typeof pywebview !== 'undefined' && pywebview?.api?.get_prefs) {
            const backendPrefs = await pywebview.api.get_prefs();
            if (backendPrefs && typeof backendPrefs === 'object' && !Array.isArray(backendPrefs) &&
                Object.keys(backendPrefs).length > 0) {
                prefs = sanitizePrefs(backendPrefs, DEFAULT_PREFS);
                loadedFromBackend = true;
                try {
                    if (typeof localStorage !== 'undefined') {
                        localStorage.setItem('flowguard_prefs', JSON.stringify(prefs));
                    }
                } catch (_) {}
            }
        }
    } catch (_) {}

    if (!loadedFromBackend) {
        try {
            if (typeof localStorage !== 'undefined') {
                const stored = localStorage.getItem('flowguard_prefs');
                if (stored) {
                    let parsed = null;
                    let valid = false;
                    try {
                        parsed = JSON.parse(stored);
                        valid = Boolean(parsed && typeof parsed === 'object' && !Array.isArray(parsed));
                    } catch (_) {
                        valid = false;
                    }
                    if (valid) {
                        prefs = sanitizePrefs(parsed, DEFAULT_PREFS);
                    } else {
                        localStorage.removeItem('flowguard_prefs');
                        console.warn("Cleared corrupt flowguard_prefs");
                    }
                }
            }
        } catch (e) {
            console.warn("Failed to read local preferences", e);
        }
    }

    prefs = sanitizePrefs(prefs, DEFAULT_PREFS);

    const notifEl = document.getElementById('pref-notifications');
    if (notifEl) notifEl.checked = !!prefs.notifications;
    syncRefreshRateDisplay(Math.round(prefs.refreshRateMs / 1000));
    const startupEl = document.getElementById('pref-startup');
    if (startupEl) startupEl.checked = !!prefs.startup;
    const lightEl = document.getElementById('pref-light-mode');
    if (lightEl) lightEl.checked = !!prefs.lightMode;
    const largeEl = document.getElementById('pref-large-text');
    if (largeEl) largeEl.checked = !!prefs.largeText;
    const capEl = document.getElementById('pref-data-cap');
    if (capEl) capEl.value = prefs.dataCapGB || 0;

    applyDisplayPrefs(false);
    updateUsageCapBar(lastTodayTotals);
}

async function updatePreferences() {
    const notifEl = document.getElementById('pref-notifications');
    const rateEl = document.getElementById('pref-refresh-rate');
    const startupEl = document.getElementById('pref-startup');
    const lightEl = document.getElementById('pref-light-mode');
    const largeEl = document.getElementById('pref-large-text');
    const capEl = document.getElementById('pref-data-cap');

    if (notifEl) prefs.notifications = !!notifEl.checked;

    const rateSec = syncRefreshRateDisplay(rateEl ? rateEl.value : Math.round(prefs.refreshRateMs / 1000));
    const newRateMs = rateSec * 1000;
    const rateChanged = prefs.refreshRateMs !== newRateMs;
    prefs.refreshRateMs = newRateMs;

    const newStartup = startupEl ? !!startupEl.checked : prefs.startup;
    const startupChanged = prefs.startup !== newStartup;
    prefs.startup = newStartup;

    const themeChanged = prefs.lightMode !== (lightEl ? !!lightEl.checked : false);
    if (lightEl) prefs.lightMode = !!lightEl.checked;
    if (largeEl) prefs.largeText = !!largeEl.checked;

    let capGB = capEl ? parseFloat(capEl.value) : 0;
    if (!Number.isFinite(capGB) || capGB < 0) capGB = 0;
    prefs.dataCapGB = Math.min(capGB, 9999);
    if (capEl) capEl.value = prefs.dataCapGB;

    // Only call backend if startup actually changed
    let startupFailed = false;
    if (startupChanged) {
        const prevStartup = !prefs.startup;
        try {
            const res = await pywebview.api.set_startup(prefs.startup);
            if (!res || !res.success) {
                startupFailed = true;
                showToast(`Could not update startup setting: ${res ? res.error : 'backend unavailable'}`, { type: 'error', force: true });
                prefs.startup = prevStartup;
                if (startupEl) startupEl.checked = prefs.startup;
            }
        } catch (e) {
            startupFailed = true;
            showToast('Could not update startup setting.', { type: 'error', force: true });
            prefs.startup = prevStartup;
            if (startupEl) startupEl.checked = prefs.startup;
        }
    }

    try {
        if (typeof localStorage !== 'undefined') {
            localStorage.setItem('flowguard_prefs', JSON.stringify(prefs));
        }
    } catch (e) {
        console.warn("Failed to persist prefs", e);
    }

    try {
        if (typeof pywebview !== 'undefined' && pywebview?.api?.save_prefs) {
            await pywebview.api.save_prefs(prefs);
        }
    } catch (e) {
        console.warn("Failed to persist prefs to backend", e);
    }

    applyDisplayPrefs(themeChanged);
    updateUsageCapBar(lastTodayTotals);
    if (rateChanged) startPolling();

    if (!startupFailed) {
        showToast("Preferences saved.", { type: 'success', force: true });
    }
}

async function updateStats() {
    if (isUpdatingStats) return;
    if (document.hidden) return;
    isUpdatingStats = true;
    try {
        const stats = await pywebview.api.get_stats();
        const sampledAt = new Date(Number(stats?.timestamp) * 1000);
        if (!Number.isFinite(sampledAt.getTime())) return;
        const sampleTime = sampledAt.toLocaleTimeString();
        const lastSample = document.getElementById('dashboard-last-sample');
        if (lastSample) {
            lastSample.textContent = 'Updated ' + sampleTime;
            lastSample.dateTime = sampledAt.toISOString();
        }
        
        if (lastStats && stats && stats.timestamp > lastStats.timestamp) {
            const timeDiff = stats.timestamp - lastStats.timestamp;
            // If window was suspended/hidden for >30s, reset baseline to avoid stale average spike
            if (timeDiff <= 0 || !isFinite(timeDiff) || timeDiff > 30) {
                lastStats = stats;
                return;
            }
            let upSpeed = (stats.bytes_sent - lastStats.bytes_sent) / timeDiff;
            let downSpeed = (stats.bytes_recv - lastStats.bytes_recv) / timeDiff;
            // Handle counter resets: negative diff -> 0 for that direction
            if (!isFinite(upSpeed) || upSpeed < 0) upSpeed = 0;
            if (!isFinite(downSpeed) || downSpeed < 0) downSpeed = 0;

            if (downSpeed > peakDownload) peakDownload = downSpeed;
            if (upSpeed > peakUpload) peakUpload = upSpeed;
            
            const upEl = document.getElementById('total-upload');
            if (upEl) upEl.textContent = formatBytes(upSpeed) + '/s';
            const downEl = document.getElementById('total-download');
            if (downEl) downEl.textContent = formatBytes(downSpeed) + '/s';

            const peakDownEl = document.getElementById('peak-download');
            if (peakDownEl) peakDownEl.textContent = 'Peak: ' + formatBytes(peakDownload) + '/s';
            const peakUpEl = document.getElementById('peak-upload');
            if (peakUpEl) peakUpEl.textContent = 'Peak: ' + formatBytes(peakUpload) + '/s';
            
            updateChart(upSpeed, downSpeed, sampleTime);
        }
        
        if (stats) lastStats = stats;
    } catch (e) {
        console.error("Failed to update stats", e);
    } finally {
        isUpdatingStats = false;
    }
}

function updateChart(up, down, sampleTime) {
    if (!trafficChart) return;
    if (!isFinite(up) || !isFinite(down)) return;
    trafficChart.data.labels.push(sampleTime);
    trafficChart.data.labels.shift();

    trafficChart.data.datasets[0].data.push(Math.max(0, up));
    trafficChart.data.datasets[0].data.shift();
    
    trafficChart.data.datasets[1].data.push(Math.max(0, down));
    trafficChart.data.datasets[1].data.shift();
    
    trafficChart.update('none');
}

// ── Column sorting ──
function attachSortHandlers() {
    document.querySelectorAll('th.sortable').forEach(th => {
        if (th.dataset.bound) return;
        th.dataset.bound = '1';
        th.setAttribute('tabindex', '0');
        th.setAttribute('role', 'button');
        const handler = () => {
            const table = th.closest('table');
            if (!table) return;
            const tbody = table.querySelector('tbody');
            if (!tbody) return;
            const tableId = tbody.id;
            const key = th.dataset.sort;
            const state = sortState[tableId] || (sortState[tableId] = { key: null, dir: 1 });
            if (state.key === key) {
                state.dir *= -1;
            } else {
                state.key = key;
                state.dir = 1;
            }
            th.closest('tr').querySelectorAll('th.sortable').forEach(h => {
                h.classList.remove('sorted-asc', 'sorted-desc');
                h.setAttribute('aria-sort', 'none');
            });
            th.classList.add(state.dir === 1 ? 'sorted-asc' : 'sorted-desc');
            th.setAttribute('aria-sort', state.dir === 1 ? 'ascending' : 'descending');
            renderProcesses();
        };
        th.addEventListener('click', handler);
        th.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                handler();
            }
        });
    });
}

function sortProcessList(list, tableId) {
    const state = sortState[tableId];
    if (!state || !state.key) {
        list.sort((a, b) => (a.name || '').localeCompare(b.name || ''));
        return;
    }
    const dir = state.dir;
    list.sort((a, b) => {
        if (state.key === 'pid') {
            return ((a.pid || 0) - (b.pid || 0)) * dir;
        }
        if (state.key === 'net' || state.key === 'io') {
            const rateA = a.io_bps !== undefined ? a.io_bps : (a.net_bps || 0);
            const rateB = b.io_bps !== undefined ? b.io_bps : (b.net_bps || 0);
            return (rateA - rateB) * dir;
        }
        const va = a.name || '';
        const vb = b.name || '';
        return va.localeCompare(vb) * dir;
    });
}

async function refreshProcesses() {
    if (isRefreshing) {
        refreshPending = true;
        return;
    }
    if (document.hidden) return;
    isRefreshing = true;
    try {
        const processes = await pywebview.api.get_processes();
        activeProcesses = Array.isArray(processes) ? processes : [];
        const userCount = activeProcesses.filter(process => !process.is_system).length;
        const sysCount = activeProcesses.length - userCount;
        const totalConns = activeProcesses.reduce((sum, p) => sum + (Number(p.connections) || 1), 0);

        const summary = document.getElementById('summary-active');
        if (summary) summary.textContent = userCount.toLocaleString();
        const connSub = document.getElementById('summary-connections');
        if (connSub) {
            connSub.textContent = `${totalConns.toLocaleString()} open socket${totalConns === 1 ? '' : 's'}`;
        }
        const userPill = document.getElementById('user-process-count');
        if (userPill) userPill.textContent = userCount.toLocaleString();
        const sysPill = document.getElementById('system-process-count');
        if (sysPill) sysPill.textContent = sysCount.toLocaleString();

        renderProcesses();
    } catch (e) {
        console.error("Failed to refresh processes", e);
    } finally {
        isRefreshing = false;
        if (refreshPending) {
            refreshPending = false;
            refreshProcesses();
        }
    }
}

function getProcessKey(p) {
    const name = (p.name || '').toLowerCase();
    const path = p.path && p.path !== 'N/A' ? p.path.replace(/\//g, '\\').toLowerCase() : '';
    return `${name}::${path}`;
}

function renderProcesses() {
    const userList = document.getElementById('user-process-list');
    const systemList = document.getElementById('system-process-list');
    if (!userList || !systemList) return;
    const searchInput = getProcessSearchInput();
    const query = searchInput ? (searchInput.value || '').toLowerCase().trim() : '';

    const filtered = activeProcesses.filter(p => {
        const name = (p.name || '').toLowerCase();
        const path = (p.path || '').toLowerCase();
        const pidStr = String(p.pid ?? '').toLowerCase();
        return name.includes(query) || path.includes(query) || pidStr.includes(query);
    });

    const userProcs = filtered.filter(p => !p.is_system);
    const systemProcs = filtered.filter(p => p.is_system);
    sortProcessList(userProcs, 'user-process-list');
    sortProcessList(systemProcs, 'system-process-list');

    const focus = document.activeElement;
    const focusedPid = focus?.matches?.('input[data-fw-toggle]') ? focus.closest('tr')?.dataset.pid : null;

    const buildHtml = (procs) => {
        let html = '';
        procs.forEach(p => {
            const key = getProcessKey(p);
            const pending = pendingToggles.has(key);
            const blocked = pending ? pendingToggles.get(key) : !!p.blocked;

            if (p.is_new) {
                const toastKey = `${p.name}::${p.path || ''}`;
                if (!shownNewApps.has(toastKey)) {
                    shownNewApps.add(toastKey);
                    showToast(`New app detected: ${p.name}`, { type: 'info' });
                }
            }

            const rawPath = p.path || '';
            const pathDisplay = rawPath ? escHtml(rawPath) : 'Path unavailable';
            const ioRate = p.io_bps !== undefined ? p.io_bps : (p.net_bps || 0);
            const traffic = formatBytes(ioRate) + '/s';
            const trafficActive = ioRate > 0;
            const conns = Number(p.connections) || 0;
            const connBadge = conns > 0
                ? `<span class="conn-pill" title="${escHtml(conns)} open socket${conns === 1 ? '' : 's'}">${escHtml(conns)}</span>`
                : '';
            const statusHtml = blocked
                ? '<span class="status-blocked">Blocked</span>'
                : '<span class="status-active">Active</span>';
            const isSys = p.is_system ? '1' : '0';

            html += `
                <tr data-name="${escHtml(p.name)}" data-path="${escHtml(rawPath)}" data-pid="${escHtml(p.pid)}" data-create-time="${escHtml(p.create_time ?? '')}" data-system="${isSys}">
                    <td>
                        <div class="app-info">
                            <div>
                                <div class="app-name-row">
                                    <span class="app-name">${escHtml(p.name)}</span>
                                    ${connBadge}
                                </div>
                                <span class="app-path" title="${escHtml(rawPath)}">${pathDisplay}</span>
                            </div>
                        </div>
                    </td>
                    <td><span class="data-mono">${escHtml(p.pid)}</span></td>
                    <td>${statusHtml}</td>
                    <td><span class="rate-value${trafficActive ? ' has-traffic' : ''}">${escHtml(traffic)}</span></td>
                    <td>
                        <label class="switch" aria-label="Block ${escHtml(p.name)}">
                            <input type="checkbox" ${blocked ? 'checked' : ''} ${pending ? 'disabled' : ''} data-fw-toggle>
                            <span class="slider"></span>
                        </label>
                    </td>
                    <td>
                        <button type="button" class="btn-row-menu" data-row-menu aria-label="Actions for ${escHtml(p.name)}" title="Process actions">
                            <i class="fas fa-ellipsis-vertical" aria-hidden="true"></i>
                        </button>
                    </td>
                </tr>
            `;
        });
        return html;
    };

    const nextUserHtml = buildHtml(userProcs) || '<tr><td colspan="6" class="loading-cell">' +
        (query ? 'No applications match this search.' : 'No user applications have open connections.') + '</td></tr>';
    const nextSysHtml = buildHtml(systemProcs) || '<tr><td colspan="6" class="loading-cell">' +
        (query ? 'No system processes match this search.' : 'No system processes have open connections.') + '</td></tr>';

    if (nextUserHtml !== lastUserProcessHtml) {
        userList.innerHTML = nextUserHtml;
        lastUserProcessHtml = nextUserHtml;
    }
    if (nextSysHtml !== lastSystemProcessHtml) {
        systemList.innerHTML = nextSysHtml;
        lastSystemProcessHtml = nextSysHtml;
    }

    if (focusedPid) {
        const selector = `tr[data-pid="${escapeSelector(focusedPid)}"] input[data-fw-toggle]:not([disabled])`;
        document.querySelector(selector)?.focus?.({ preventScroll: true });
    }
}

async function refreshNetwork() {
    const list = document.getElementById('network-list');
    const scanBtn = document.getElementById('btn-network-scan');
    const countEl = document.getElementById('network-device-count');
    if (!list) return;
    if (scanBtn) scanBtn.disabled = true;
    list.innerHTML = '<tr><td colspan="3" class="loading-cell"><i class="fas fa-spinner fa-spin" aria-hidden="true"></i> Scanning local network…</td></tr>';
    
    try {
        const devices = await pywebview.api.get_network_devices();
        const entries = Array.isArray(devices) ? devices : [];
        if (countEl) countEl.textContent = entries.length.toLocaleString();
        let html = '';
        entries.forEach(d => {
            html += `
                <tr>
                    <td><strong class="data-mono">${escHtml(d.ip)}</strong></td>
                    <td><span class="data-mono">${escHtml(d.mac)}</span></td>
                    <td><span class="text-accent">${escHtml(d.type)}</span></td>
                </tr>
            `;
        });
        list.innerHTML = html || '<tr><td colspan="3" class="loading-cell">No local devices found.</td></tr>';
    } catch (e) {
        if (countEl) countEl.textContent = '0';
        list.innerHTML = '<tr><td colspan="3" class="loading-cell text-danger">Failed to scan network.</td></tr>';
    } finally {
        if (scanBtn) scanBtn.disabled = false;
    }
}

function renderFirewallWarnings(warnings) {
    const items = Array.isArray(warnings)
        ? warnings.map(w => String(w || '').trim()).filter(Boolean)
        : [];
    const containers = [
        document.getElementById('dashboard-firewall-warnings'),
        document.getElementById('firewall-health-warnings')
    ];
    containers.forEach(el => {
        if (!el) return;
        if (!items.length) {
            el.classList?.add('hidden');
            el.innerHTML = '';
            return;
        }
        const listHtml = items.length === 1
            ? `<span>${escHtml(items[0])}</span>`
            : `<ul class="firewall-health-list">${items.map(w => `<li>${escHtml(w)}</li>`).join('')}</ul>`;
        el.innerHTML = `<i class="fas fa-triangle-exclamation" aria-hidden="true"></i><div><strong>Firewall warning</strong><div>${listHtml}</div></div>`;
        el.classList?.remove('hidden');
    });
}

async function checkFirewallHealth() {
    if (typeof pywebview === 'undefined' || !pywebview?.api?.get_firewall_health) return null;
    try {
        const health = await pywebview.api.get_firewall_health();
        if (health && typeof health === 'object') {
            renderFirewallWarnings(health.warnings || []);
        }
        return health;
    } catch (e) {
        console.error("Failed to check firewall health", e);
        return null;
    }
}

function renderFirewallRules() {
    const list = document.getElementById('rules-list');
    if (!list) return;
    const searchInput = document.getElementById('firewall-rule-search');
    const query = searchInput ? (searchInput.value || '').toLowerCase().trim() : '';

    const entries = (activeFirewallRules || []).filter(r => {
        if (!query) return true;
        return (r.app || '').toLowerCase().includes(query)
            || (r.name || '').toLowerCase().includes(query)
            || (r.path || '').toLowerCase().includes(query);
    });

    let html = '';
    entries.forEach(r => {
        const cleanPath = (r.path && r.path !== 'N/A') ? r.path : '';
        const appTitle = r.app || r.name;
        html += `
            <tr data-name="${escHtml(appTitle)}" data-path="${escHtml(cleanPath)}" data-rule="${escHtml(r.name)}">
                <td>
                    <span class="app-name">${escHtml(appTitle)}</span>
                    <span class="app-path" title="${escHtml(r.name)}">${escHtml(r.name)}</span>
                </td>
                <td><span class="app-path" title="${escHtml(r.path)}">${escHtml(r.path)}</span></td>
                <td><span class="rule-status"><i class="fas fa-ban" aria-hidden="true"></i> Blocked</span></td>
                <td>
                    <button type="button" class="btn btn-secondary btn-compact" data-remove-rule aria-label="Remove rule ${escHtml(r.name)}">
                        Remove
                    </button>
                </td>
            </tr>
        `;
    });
    list.innerHTML = html || `<tr><td colspan="4" class="loading-cell">${query ? 'No firewall rules match this filter.' : 'No custom FlowGuard rules active.'}</td></tr>`;
}

async function refreshFirewall() {
    checkFirewallHealth();
    const list = document.getElementById('rules-list');
    const count = document.getElementById('dashboard-rule-count');
    const pageCount = document.getElementById('firewall-rule-count');
    const navBadge = document.getElementById('nav-rule-badge');
    if (!list && !count && !pageCount && !navBadge) return;
    const request = ++firewallRefreshRequest;
    
    try {
        const rules = await pywebview.api.get_firewall_rules();
        if (request !== firewallRefreshRequest) return;
        activeFirewallRules = Array.isArray(rules) ? rules : [];
        const total = activeFirewallRules.length;
        if (count) count.textContent = total.toLocaleString();
        if (pageCount) pageCount.textContent = total.toLocaleString();
        if (navBadge) {
            navBadge.textContent = total.toLocaleString();
            navBadge.classList.toggle('hidden', total === 0);
        }
        renderFirewallRules();
    } catch (e) {
        if (request !== firewallRefreshRequest) return;
        if (count) count.textContent = '—';
        if (list) list.innerHTML = '<tr><td colspan="4" class="loading-cell text-danger">Failed to load rules.</td></tr>';
    }
}

async function refreshUsageSummary() {
    try {
        const totals = await pywebview.api.get_period_totals();
        if (totals) {
            lastTodayTotals = totals.today;
            setUsageFigure('totals-today', totals.today);
            setUsageFigure('totals-week', totals.week);
            setUsageFigure('totals-month', totals.month);
            updateUsageCapBar(totals.today);
            checkDataCap(totals.today);
        }
    } catch (e) {
        console.error("Failed to load usage summary", e);
    }

    try {
        const history = await pywebview.api.get_usage_history(30);
        lastUsageHistory = history;
        // Only render if usage page visible or chart already exists; still update cache
        const usagePage = document.getElementById('usage');
        if (usageChart || usagePage?.classList.contains('active')) {
            renderUsageChart(history);
        }
    } catch (e) {
        console.error("Failed to load usage history", e);
    }
}

function updateUsageCapBar(todayTotals) {
    const card = document.getElementById('usage-cap-card');
    if (!card) return;
    const capGB = Number(prefs.dataCapGB) || 0;
    if (!capGB) {
        card.classList.add('hidden');
        return;
    }
    card.classList.remove('hidden');
    const usedBytes = todayTotals ? ((todayTotals.sent || 0) + (todayTotals.recv || 0)) : 0;
    const usedGB = usedBytes / 1073741824;
    const pct = Math.min(100, Math.round((usedGB / capGB) * 100));

    const meta = document.getElementById('usage-cap-meta');
    if (meta) meta.textContent = `${usedGB.toFixed(2)} GB / ${capGB} GB (${pct}%)`;
    const fill = document.getElementById('usage-cap-bar-fill');
    if (fill) {
        fill.style.width = pct + '%';
        fill.classList.toggle('danger', pct >= 90);
        fill.classList.toggle('warn', pct >= 75 && pct < 90);
    }
    const track = document.getElementById('usage-cap-bar-track');
    if (track) track.setAttribute('aria-valuenow', String(pct));
}

function setUsageFigure(prefix, totals) {
    if (!totals) return;
    const up = document.getElementById(`${prefix}-up`);
    const down = document.getElementById(`${prefix}-down`);
    if (up) up.textContent = formatBytes(totals.sent || 0);
    if (down) down.textContent = formatBytes(totals.recv || 0);
}

function renderUsageChartFromCache() {
    if (lastUsageHistory) renderUsageChart(lastUsageHistory);
}

function renderUsageChart(history) {
    if (typeof Chart === 'undefined') return;
    const canvas = document.getElementById('usageChart');
    if (!canvas) return;
    // Same stale-inline-style guard as initChart (see above).
    if (!usageChart) {
        canvas.removeAttribute('style');
        canvas.parentElement?.removeAttribute('style');
    }
    // Empty history -> clear chart if exists
    if (!history || !history.length) {
        if (usageChart) {
            usageChart.data.labels = [];
            usageChart.data.datasets[0].data = [];
            usageChart.data.datasets[1].data = [];
            usageChart.update();
        }
        return;
    }

    const labels = history.map(h => (h.date || '').slice(5));
    const received = history.map(h => h.recv || 0);
    const sent = history.map(h => h.sent || 0);

    if (usageChart) {
        usageChart.data.labels = labels;
        usageChart.data.datasets[0].data = received;
        usageChart.data.datasets[1].data = sent;
        usageChart.update('none');
        return;
    }

    const theme = getChartTheme();
    const tickFont = { family: theme.font, size: 11 };

    usageChart = new Chart(canvas.getContext('2d'), {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [
                {
                    label: 'Download',
                    data: received,
                    backgroundColor: theme.download,
                    borderRadius: 3,
                    maxBarThickness: 16
                },
                {
                    label: 'Upload',
                    data: sent,
                    backgroundColor: theme.upload,
                    borderRadius: 3,
                    maxBarThickness: 16
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            resizeDelay: 150,
            scales: {
                x: {
                    stacked: true,
                    border: { color: theme.grid },
                    grid: { display: false },
                    ticks: { color: theme.tick, font: tickFont, maxRotation: 0, maxTicksLimit: 10 }
                },
                y: {
                    stacked: true,
                    beginAtZero: true,
                    suggestedMax: 1024,
                    border: { display: false },
                    grid: { color: theme.grid },
                    ticks: { color: theme.tick, font: tickFont, maxTicksLimit: 6, callback: formatBytes }
                }
            },
            plugins: {
                legend: { labels: { color: theme.tick, font: tickFont, usePointStyle: true, boxWidth: 8 } },
                tooltip: {
                    intersect: false,
                    mode: 'index',
                    bodyFont: { family: theme.font },
                    titleFont: { family: theme.font },
                    callbacks: { label: item => item.dataset.label + ': ' + formatBytes(item.raw) }
                }
            }
        }
    });
}

function getLocalDateKey(date) {
    const y = date.getFullYear();
    const m = String(date.getMonth() + 1).padStart(2, '0');
    const d = String(date.getDate()).padStart(2, '0');
    return `${y}-${m}-${d}`;
}

function checkDataCap(todayTotals) {
    const capGB = Number(prefs.dataCapGB) || 0;
    if (!capGB || !todayTotals || !prefs.notifications) return;
    const usedBytes = (todayTotals.sent || 0) + (todayTotals.recv || 0);
    const usedGB = usedBytes / 1073741824;
    let stage = null;
    if (usedGB >= capGB) stage = 'reached';
    else if (usedGB >= capGB * 0.9) stage = 'near';
    if (!stage) return;

    const todayKey = getLocalDateKey(new Date());
    const flagKey = `flowguard_cap_${todayKey}_${capGB}_${stage}`;
    try {
        if (localStorage.getItem(flagKey)) return;
        localStorage.setItem(flagKey, '1');
    } catch (e) { /* localStorage unavailable */ }

    if (stage === 'reached') {
        showToast(`Data cap reached (${usedGB.toFixed(2)} / ${capGB} GB today).`, { type: 'warning' });
    } else {
        showToast(`Warning: at ${Math.round((usedGB / capGB) * 100)}% of your daily data cap.`, { type: 'warning' });
    }
}

async function exportUsageCsv() {
    try {
        const res = await pywebview.api.export_usage_csv();
        if (!res) {
            showToast('Failed to export CSV.', { type: 'error', force: true });
            return;
        }
        if (res.canceled) return;
        if (res.success) {
            showToast(`Exported ${res.rows} rows to ${res.path}`, { type: 'success', force: true });
        } else {
            showToast(`Export failed: ${res.error}`, { type: 'error', force: true });
        }
    } catch (e) {
        showToast('Failed to export CSV.', { type: 'error', force: true });
    }
}

// ── Speed Test & Ping ──
async function runSpeedTest() {
    const btn = document.getElementById('btn-speed-test');
    const resultEl = document.getElementById('speed-result');
    if (!btn || btn.disabled || !resultEl) return;
    
    const originalLabel = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin" aria-hidden="true"></i> Testing…';
    resultEl.className = 'tool-result';
    resultEl.textContent = 'Measuring…';
    
    try {
        const res = await pywebview.api.speed_test();
        if (res.success) {
            const mbps = escHtml(String(res.mbps));
            const mb = escHtml(String(res.mb));
            const secs = escHtml(String(res.seconds));
            resultEl.innerHTML = `${mbps} Mbps<small>${mb} MB in ${secs}s</small>`;
            showToast(`Download speed: ${res.mbps} Mbps`, { type: 'success', force: true });
        } else {
            resultEl.className = 'tool-result err';
            resultEl.textContent = res.error || 'Speed test failed.';
            showToast(`Speed test failed: ${res.error || 'Server unreachable'}`, { type: 'error', force: true });
        }
    } catch (e) {
        resultEl.className = 'tool-result err';
        resultEl.textContent = 'Speed test failed.';
        showToast('Speed test failed.', { type: 'error', force: true });
    } finally {
        btn.disabled = false;
        btn.innerHTML = originalLabel;
    }
}

async function runPingTest() {
    const btn = document.getElementById('btn-ping');
    const input = document.getElementById('ping-input');
    const resultEl = document.getElementById('ping-result');
    if (!btn || btn.disabled || !input || !resultEl) return;
    const host = (input.value || '').trim();
    
    if (!host) {
        showToast('Enter a hostname or IP to ping.', { type: 'warning', force: true });
        return;
    }
    
    const originalLabel = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin" aria-hidden="true"></i> Pinging…';
    resultEl.className = 'tool-result';
    resultEl.textContent = 'Pinging…';
    
    try {
        const res = await pywebview.api.ping_host(host, 4);
        if (res.success) {
            const avg = escHtml(String(res.avg_ms));
            const mn = escHtml(String(res.min_ms));
            const mx = escHtml(String(res.max_ms));
            const loss = escHtml(String(res.loss_pct));
            resultEl.innerHTML = `${avg} ms avg<small>min ${mn} / max ${mx} ms &middot; ${loss}% loss</small>`;
        } else {
            resultEl.className = 'tool-result err';
            resultEl.textContent = res.error || 'Ping failed.';
            showToast(`Ping failed: ${res.error || 'Host unreachable'}`, { type: 'error', force: true });
        }
    } catch (e) {
        resultEl.className = 'tool-result err';
        resultEl.textContent = 'Ping failed.';
        showToast('Ping failed.', { type: 'error', force: true });
    } finally {
        btn.disabled = false;
        btn.innerHTML = originalLabel;
    }
}

async function executeLockdownToggle(enable) {
    const btn = document.getElementById('lockdown-btn');
    if (!btn || btn.disabled) return;
    btn.disabled = true;
    lockdownStatusRequest++;
    
    try {
        const result = await pywebview.api.toggle_lockdown(enable);
        if (result && Array.isArray(result.warnings)) {
            renderFirewallWarnings(result.warnings);
        }
        if (result && result.success) {
            updateLockdownUI(result.lockdown);
            showToast(
                result.lockdown ? 'Global lockdown enabled — all network traffic blocked.' : 'Global lockdown disabled.',
                { type: result.lockdown ? 'warning' : 'success', force: true }
            );
            if (Array.isArray(result.warnings) && result.warnings.length > 0) {
                showToast(`Firewall warning: ${result.warnings[0]}`, { type: 'warning', force: true });
            } else if (!Array.isArray(result.warnings)) {
                checkFirewallHealth();
            }
        } else {
            showToast(`Error: ${result ? result.error : 'Unknown error'}`, { type: 'error', force: true });
            if (result && Array.isArray(result.warnings) && result.warnings.length > 0) {
                showToast(`Firewall warning: ${result.warnings[0]}`, { type: 'warning', force: true });
            }
        }
    } catch (e) {
        showToast('Failed to toggle lockdown mode.', { type: 'error', force: true });
    } finally {
        await checkLockdownStatus();
        btn.disabled = false;
    }
}

async function toggleLockdown() {
    if (!isAdmin) {
        showToast('Administrator privileges required for Lockdown mode.', { type: 'warning', force: true });
        return;
    }

    const btn = document.getElementById('lockdown-btn');
    if (!btn || btn.disabled) return;
    const isLocked = btn.classList.contains('locked');

    if (!isLocked && modalOverlay) {
        showModal('Enable Global Lockdown', `
            <p class="modal-copy">
                Enabling global lockdown will immediately block <strong>all inbound and outbound network traffic</strong> on this PC using Windows Defender Firewall rules.
            </p>
            <p class="modal-copy">
                You can disable lockdown anytime from the sidebar, or recover via CLI with <code class="inline-code">FlowGuard.exe --reset-lockdown</code>.
            </p>
            <div class="modal-actions">
                <button type="button" class="btn btn-secondary" data-modal-close>Cancel</button>
                <button type="button" class="btn btn-danger" id="confirm-lockdown-btn">Enable lockdown</button>
            </div>
        `);
        document.getElementById('confirm-lockdown-btn')?.addEventListener('click', () => {
            hideModal();
            executeLockdownToggle(true);
        });
        return;
    }

    await executeLockdownToggle(!isLocked);
}

async function checkLockdownStatus() {
    const request = ++lockdownStatusRequest;
    try {
        const isActive = await pywebview.api.is_lockdown_active();
        if (request === lockdownStatusRequest) updateLockdownUI(isActive);
    } catch (e) {
        const status = document.getElementById('dashboard-lockdown-status');
        if (status && request === lockdownStatusRequest) {
            status.textContent = 'Unavailable';
            status.dataset.state = 'unavailable';
        }
        console.error("Failed to check lockdown status", e);
    }
}

function updateLockdownUI(isLocked) {
    const status = document.getElementById('dashboard-lockdown-status');
    if (status) {
        status.textContent = isLocked ? 'Lockdown active' : 'Lockdown off';
        status.dataset.state = isLocked ? 'active' : 'inactive';
    }
    const btn = document.getElementById('lockdown-btn');
    if (!btn) return;
    if (isLocked) {
        btn.classList.add('locked');
        btn.innerHTML = '<i class="fas fa-unlock" aria-hidden="true"></i> <span>Disable lockdown</span>';
        btn.setAttribute('aria-pressed', 'true');
    } else {
        btn.classList.remove('locked');
        btn.innerHTML = '<i class="fas fa-lock" aria-hidden="true"></i> <span>Enable lockdown</span>';
        btn.setAttribute('aria-pressed', 'false');
    }
}

async function toggleFirewall(name, path, block, pid, ruleName) {
    if (!isAdmin) {
        showToast('Administrator privileges required for firewall control.', { type: 'warning', force: true });
        refreshProcesses();
        return;
    }
    
    const key = getProcessKey({ name, path, pid });
    if (pendingToggles.has(key)) return;
    pendingToggles.set(key, block);
    renderProcesses();
    
    try {
        const result = await pywebview.api.toggle_firewall(name, path, block, ruleName);
        if (result.success) {
            showToast(`${name} has been ${block ? 'blocked' : 'unblocked'}.`, { type: 'success', force: true });
        } else {
            showToast(`Error: ${result.error}`, { type: 'error', force: true });
        }
    } catch (e) {
        showToast('Failed to communicate with backend.', { type: 'error', force: true });
    } finally {
        pendingToggles.delete(key);
        renderProcesses();
        refreshProcesses();
        refreshFirewall();
    }
}

function formatBytes(bytes) {
    if (!isFinite(bytes) || bytes <= 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.max(0, Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function debounce(fn, delay) {
    let t = null;
    return (...args) => {
        if (t) clearTimeout(t);
        t = setTimeout(() => fn(...args), delay);
    };
}

function showToast(message, options = {}) {
    const opts = options || {};
    const type = opts.type || 'info';
    const force = Boolean(opts.force) || type === 'error';
    if (!force && !prefs.notifications) return;
    // Queue management: if a toast is visible, queue next
    const toast = document.getElementById('toast');
    if (!toast) return;
    if (toast.classList.contains('show')) {
        // A toast is already visible: just queue, don't touch the current
        // text. Replacing it AND queuing would show the message twice and
        // reorder rapid sequences when the queue drains.
        if (toastQueue.length > 5) toastQueue.shift();
        toastQueue.push({ message, type });
        if (!toastTimeoutId) toastTimeoutId = setTimeout(processToastQueue, 3000);
        return;
    }
    toast.textContent = message;
    if (toast.dataset) toast.dataset.type = type;
    toast.classList.add('show');
    if (typeof toast.setAttribute === 'function') {
        toast.setAttribute('aria-live', 'polite');
    }
    if (toastTimeoutId) clearTimeout(toastTimeoutId);
    toastTimeoutId = setTimeout(processToastQueue, 3200);
}

function processToastQueue() {
    const toast = document.getElementById('toast');
    if (!toast) return;
    if (toastQueue.length > 0) {
        const next = toastQueue.shift();
        toast.textContent = next.message;
        if (toast.dataset) toast.dataset.type = next.type || 'info';
        toast.classList.add('show');
        toastTimeoutId = setTimeout(processToastQueue, 3200);
    } else {
        toast.classList.remove('show');
        toastTimeoutId = null;
    }
}

// ── System Optimizer State & Logic ──
let runningProcessesList = [];
let isScanningCleaner = false;
let isCleaning = false;

function setCleanerProgress(active, label) {
    const bar = document.getElementById('cleaner-progress');
    const text = document.getElementById('cleaner-progress-label');
    if (!bar) return;
    bar.classList.toggle('hidden', !active);
    if (text && label) text.textContent = label;
}

function setScanButtonsEnabled(enabled) {
    const scanBtn = document.getElementById('btn-scan');
    const selectBtn = document.getElementById('btn-select-all');
    const cleanBtn = document.getElementById('btn-clean');
    if (scanBtn) scanBtn.disabled = !enabled;
    if (selectBtn) selectBtn.disabled = !enabled || !(tempFilesCategories || []).length;
    if (cleanBtn && !enabled) cleanBtn.disabled = true;
}

async function scanTempFiles() {
    if (isScanningCleaner) return;
    const listContainer = document.getElementById('cleaner-list');
    if (!listContainer) return;
    isScanningCleaner = true;
    setScanButtonsEnabled(false);
    setCleanerProgress(true, 'Scanning…');
    listContainer.innerHTML = `
        <div class="loading-cell cleaner-empty cleaner-scanning">
            <span class="cleaner-scanning-icon"><i class="fas fa-spinner fa-spin" aria-hidden="true"></i></span>
            <strong class="cleaner-scanning-title">Scanning temporary files</strong>
            <span class="cleaner-scanning-detail">Checking browser caches and temporary folders.</span>
        </div>
    `;

    try {
        tempFilesCategories = await pywebview.api.scan_temp_files();
        renderTempFiles();
    } catch (e) {
        tempFilesCategories = [];
        listContainer.innerHTML = '<div class="loading-cell cleaner-empty text-danger">Failed to scan temporary files.</div>';
    } finally {
        isScanningCleaner = false;
        setCleanerProgress(false);
        setScanButtonsEnabled(true);
        updateEstimatedCleanSize();
    }
}

function iconBrand(id) {
    return /chrome|firefox|edge|brave|opera|vivaldi|chromium/i.test(String(id)) ? 'fab' : 'fas';
}

function renderTempFiles() {
    const listContainer = document.getElementById('cleaner-list');
    const sizeEl = document.getElementById('estimated-clean-size');
    const btnClean = document.getElementById('btn-clean');
    if (!listContainer) return;
    // Biggest reclaimable first — high-value junk surfaces at the top.
    (tempFilesCategories || []).sort((a, b) => (b.size_bytes || 0) - (a.size_bytes || 0));

    if (!tempFilesCategories || tempFilesCategories.length === 0) {
        listContainer.innerHTML = '<div class="loading-cell cleaner-empty">No temporary files found.</div>';
        if (sizeEl) sizeEl.textContent = '0 B';
        if (btnClean) btnClean.disabled = true;
        updateEstimatedCleanSize();
        return;
    }

    let html = '';
    tempFilesCategories.forEach(cat => {
        const iconMap = {
            user_temp: 'fa-folder-open',
            system_temp: 'fa-folder',
            chrome_cache: 'fa-chrome',
            edge_cache: 'fa-edge',
            firefox_cache: 'fa-firefox',
            chromium_cache: 'fa-chrome',
            win_update_cache: 'fa-download',
            win_logs_dumps: 'fa-triangle-exclamation',
            dx_thumb_cache: 'fa-image',
            prefetch: 'fa-rocket',
            recent_files: 'fa-history',
            recycle_bin: 'fa-trash'
        };
        const icon = Object.hasOwn(iconMap, cat.id) ? iconMap[cat.id] : 'fa-file-alt';
        const fileCount = Number(cat.file_count || 0).toLocaleString();
        const partialNote = cat.truncated ? ' · partial scan' : '';

        html += `
            <div class="cleaner-item ${cat.checked ? 'selected' : ''}" data-cat="${escHtml(cat.id)}" title="${escHtml(cat.name)} — click to toggle">
                <div class="cleaner-item-left">
                    <label class="checkbox-container">
                        <input type="checkbox" id="chk-${escHtml(cat.id)}" ${cat.checked ? 'checked' : ''} data-cleaner-toggle aria-label="${escHtml(cat.name)}">
                        <span class="checkbox-checkmark"></span>
                    </label>
                    <div class="cleaner-item-info">
                        <span class="cleaner-item-name"><i class="${escHtml(iconBrand(cat.id))} ${escHtml(icon)} cleaner-item-icon" aria-hidden="true"></i>${escHtml(cat.name)}</span>
                        <span class="cleaner-item-details">${escHtml(fileCount)} files found${partialNote}</span>
                    </div>
                </div>
                <span class="cleaner-item-size">${escHtml(formatBytes(cat.size_bytes))}</span>
            </div>
        `;
    });

    listContainer.innerHTML = html;
    updateEstimatedCleanSize();
}

function toggleSelectAllCleaner(btn) {
    if (!tempFilesCategories || !tempFilesCategories.length) return;
    const allChecked = tempFilesCategories.every(c => c.checked);
    tempFilesCategories.forEach(c => { c.checked = !allChecked; });
    renderTempFiles();
    if (btn) btn.textContent = allChecked ? 'Select all' : 'Deselect all';
}

function toggleCategorySelection(catId, checked) {
    const isChecked = !!checked;
    const cat = tempFilesCategories.find(c => c.id === catId);
    if (cat) {
        cat.checked = isChecked;
    }
    const listContainer = document.getElementById('cleaner-list');
    const rows = typeof listContainer?.querySelectorAll === 'function'
        ? listContainer.querySelectorAll('.cleaner-item')
        : [];
    for (const row of rows) {
        if (row.dataset?.cat === catId) {
            row.classList.toggle('selected', isChecked);
            const box = row.querySelector('input[type="checkbox"]');
            if (box && box.checked !== isChecked) box.checked = isChecked;
            break;
        }
    }
    updateEstimatedCleanSize();
}

function updateEstimatedCleanSize() {
    let totalSize = 0;
    let totalFiles = 0;
    let checkedCount = 0;

    (tempFilesCategories || []).forEach(cat => {
        if (cat.checked) {
            totalSize += cat.size_bytes || 0;
            totalFiles += cat.file_count || 0;
            checkedCount += 1;
        }
    });

    const el = document.getElementById('estimated-clean-size');
    if (el) el.textContent = formatBytes(totalSize);
    const countEl = document.getElementById('estimated-clean-count');
    if (countEl) {
        countEl.textContent = checkedCount
            ? `${checkedCount} categor${checkedCount === 1 ? 'y' : 'ies'} · ${Number(totalFiles).toLocaleString()} files`
            : '';
    }
    const btn = document.getElementById('btn-clean');
    if (btn) btn.disabled = checkedCount === 0 || isCleaning;
    const selectBtn = document.getElementById('btn-select-all');
    if (selectBtn) {
        const allChecked = (tempFilesCategories || []).length > 0
            && (tempFilesCategories || []).every(c => c.checked);
        selectBtn.textContent = allChecked ? 'Deselect all' : 'Select all';
        selectBtn.disabled = !(tempFilesCategories || []).length || isCleaning || isScanningCleaner;
    }
}

async function cleanTempFiles() {
    const selectedIds = (tempFilesCategories || []).filter(cat => cat.checked).map(cat => cat.id);
    if (selectedIds.length === 0 || isCleaning || isScanningCleaner) return;

    const btnClean = document.getElementById('btn-clean');
    if (!btnClean) return;
    const originalHtml = btnClean.innerHTML;
    isCleaning = true;
    btnClean.disabled = true;
    setScanButtonsEnabled(false);
    btnClean.innerHTML = '<i class="fas fa-spinner fa-spin" aria-hidden="true"></i> Cleaning…';
    setCleanerProgress(true, 'Cleaning selected files…');

    try {
        const result = await pywebview.api.clean_temp_files(selectedIds);
        if (result.success || result.partial_success) {
            showToast(`Freed ${formatBytes(result.freed_bytes)} across ${result.deleted_files} files.`, { type: 'success', force: true });
            if (result.errors && result.errors.length) {
                showToast(`Some files could not be deleted: ${result.errors[0]}`, { type: 'warning', force: true });
            }
            await scanTempFiles();
        } else {
            showToast(result.errors && result.errors.length ? `Cleanup failed: ${result.errors[0]}` : 'Failed to clean files.', { type: 'error', force: true });
        }
    } catch (e) {
        showToast('Error communicating with optimizer backend.', { type: 'error', force: true });
    } finally {
        isCleaning = false;
        setCleanerProgress(false);
        setScanButtonsEnabled(true);
        btnClean.innerHTML = originalHtml;
        updateEstimatedCleanSize();
    }
}

let isRefreshingMem = false;
async function refreshRunningProcesses() {
    if (isRefreshingMem) return;
    const list = document.getElementById('running-procs-list');
    if (!list) return;
    isRefreshingMem = true;
    const btn = document.getElementById('btn-mem-refresh');
    const originalBtn = btn ? btn.innerHTML : '';
    if (btn) {
        btn.disabled = true;
        btn.innerHTML = '<i class="fas fa-spinner fa-spin" aria-hidden="true"></i> Refreshing…';
    }
    list.innerHTML = '<tr><td colspan="4" class="loading-cell"><i class="fas fa-spinner fa-spin" aria-hidden="true"></i> Fetching active memory map…</td></tr>';

    try {
        runningProcessesList = await pywebview.api.get_running_processes();
        renderRunningProcesses();
    } catch (e) {
        list.innerHTML = '<tr><td colspan="4" class="loading-cell text-danger">Failed to load processes.</td></tr>';
    } finally {
        isRefreshingMem = false;
        if (btn) {
            btn.disabled = false;
            btn.innerHTML = originalBtn;
        }
    }
}

let procSearchDebounce = null;
function renderRunningProcesses() {
    const list = document.getElementById('running-procs-list');
    if (!list) return;
    const queryInput = document.getElementById('proc-search');
    const query = queryInput ? (queryInput.value || '').toLowerCase().trim() : '';

    // Debounce handling is done via input listener; this is direct render
    const filtered = (runningProcessesList || []).filter(p => {
        const name = (p.name || '').toLowerCase();
        const pidStr = String(p.pid || '');
        return name.includes(query) || pidStr.includes(query);
    });

    // Summary line: top consumer + total footprint.
    const summaryEl = document.getElementById('mem-summary');
    const maxMem = Math.max(1, ...((runningProcessesList || []).map(p => Number(p.memory_mb) || 0)));
    if (summaryEl) {
        if ((runningProcessesList || []).length) {
            const top = (runningProcessesList || [])[0];
            const total = (runningProcessesList || []).reduce((s, p) => s + (Number(p.memory_mb) || 0), 0);
            summaryEl.textContent = `${runningProcessesList.length} processes · ${(total / 1024).toFixed(2)} GB · Top: ${top.name || '—'} ${Number(top.memory_mb || 0).toFixed(0)} MB`;
        } else {
            summaryEl.textContent = '';
        }
    }

    if (filtered.length === 0) {
        list.innerHTML = '<tr><td colspan="4" class="loading-cell">No matching processes found.</td></tr>';
        return;
    }

    let html = '';
    filtered.forEach(p => {
        const memVal = Number(p.memory_mb) || 0;
        let ramClass = 'low';
        if (memVal > 500) {
            ramClass = 'high';
        } else if (memVal > 150) {
            ramClass = 'medium';
        }
        const barPct = Math.max(3, Math.min(100, Math.round((memVal / maxMem) * 100)));

        const isSystemProcess = !!p.is_system;
        const rawPath = p.path || '';
        const displayPath = rawPath ? escHtml(rawPath) : 'Path unavailable';
        const titlePath = escHtml(rawPath || 'N/A');

        html += `
            <tr data-name="${escHtml(p.name)}" data-path="${escHtml(rawPath)}" data-pid="${escHtml(p.pid)}" data-create-time="${escHtml(p.create_time ?? '')}" data-system="${isSystemProcess ? '1' : '0'}">
                <td>
                    <div class="app-info">
                        <div>
                            <span class="app-name">${escHtml(p.name)} ${isSystemProcess ? '<i class="fas fa-lock process-protected-icon" aria-hidden="true" title="Protected system process"></i>' : ''}</span>
                            <span class="app-path" title="${titlePath}">${displayPath}</span>
                        </div>
                    </div>
                </td>
                <td><span class="data-mono">${escHtml(p.pid)}</span></td>
                <td>
                    <div class="mem-cell">
                        <span class="memory-badge ${escHtml(ramClass)}">${escHtml(p.memory_mb)} MB</span>
                        <div class="mem-mini-bar ${escHtml(ramClass)}" aria-hidden="true"><span data-bar-pct="${barPct}"></span></div>
                    </div>
                </td>
                <td class="mem-row-action">
                    <button type="button" class="btn-end-task" data-end-task="${escHtml(p.pid)}" ${isSystemProcess ? 'disabled' : ''} title="${isSystemProcess ? 'Protected system process' : `End ${escHtml(p.name)} (PID ${escHtml(p.pid)})`}" aria-label="${isSystemProcess ? `Protected system process ${escHtml(p.name)}` : `End task ${escHtml(p.name)}`}"><i class="fas fa-times" aria-hidden="true"></i></button>
                </td>
            </tr>
        `;
    });

    list.innerHTML = html;
    if (typeof list.querySelectorAll === 'function') {
        list.querySelectorAll('.mem-mini-bar > span[data-bar-pct]').forEach(bar => {
            if (bar.style) bar.style.width = bar.dataset.barPct + '%';
        });
    }
}

async function confirmEndTask(pid, rowName = null, rowCreateTime = null) {
    const proc = (runningProcessesList || []).find(p => Number(p.pid) === Number(pid));
    const expectedName = (proc && proc.name) ? proc.name : (rowName || null);
    const displayName = expectedName || `PID ${pid}`;
    const isSys = proc ? !!proc.is_system : false;
    if (isSys) {
        showToast(`'${displayName}' is a protected system process.`, { type: 'warning', force: true });
        return;
    }
    const rawCt = (proc && proc.create_time !== undefined && proc.create_time !== null && proc.create_time !== '')
        ? proc.create_time
        : rowCreateTime;
    const parsedCt = (rawCt !== undefined && rawCt !== null && rawCt !== '') ? Number(rawCt) : NaN;
    const expectedCreateTime = Number.isFinite(parsedCt) ? parsedCt : null;

    showModal('End Task', `
        <p class="modal-copy">
            End <strong>${escHtml(displayName)}</strong>
            (PID ${escHtml(pid)})? Unsaved work in that process may be lost.
        </p>
        <div class="modal-actions">
            <button type="button" class="btn btn-secondary" data-modal-close>Cancel</button>
            <button type="button" class="btn btn-danger" id="confirm-end-task-btn">End Task</button>
        </div>`);
    document.getElementById('confirm-end-task-btn')?.addEventListener('click', async () => {
        hideModal();
        try {
            const res = await pywebview.api.kill_process(pid, expectedName, expectedCreateTime);
            showToast(res.success ? 'Process ended.' : `Error: ${res.error}`, { type: res.success ? 'success' : 'error', force: true });
            refreshRunningProcesses();
            refreshProcesses();
        } catch (err) {
            showToast('Failed to end process.', { type: 'error', force: true });
        }
    });
}

// ── Context Menu Logic ──
let activeContextPath = null;
let activeContextPid = null;
let activeContextName = null;
let activeContextCreateTime = null;
let activeContextSystem = false;
let endTaskArmed = false;
let endTaskArmTimer = null;
let contextMenuOpener = null;
const contextMenu = document.getElementById('context-menu');

function showProcessContextMenu(e, path, pid, name, createTime, isSystem = false) {
    if (!contextMenu || (!path && !pid)) return;
    e.preventDefault();
    if (contextMenu.getAttribute('aria-hidden') === 'true') {
        contextMenuOpener = document.activeElement;
    }
    activeContextPath = path || null;
    activeContextPid = pid ? parseInt(pid, 10) : null;
    if (activeContextPid !== null && isNaN(activeContextPid)) activeContextPid = null;
    const fallbackProc = activeContextPid !== null
        ? ((activeProcesses || []).find(p => Number(p.pid) === activeContextPid) ||
            (runningProcessesList || []).find(p => Number(p.pid) === activeContextPid))
        : null;
    activeContextName = name || fallbackProc?.name || null;
    const rawCt = (createTime !== undefined && createTime !== null && createTime !== '')
        ? createTime
        : fallbackProc?.create_time;
    const parsedCt = (rawCt !== undefined && rawCt !== null && rawCt !== '') ? Number(rawCt) : NaN;
    activeContextCreateTime = Number.isFinite(parsedCt) ? parsedCt : null;
    activeContextSystem = Boolean(isSystem || fallbackProc?.is_system);

    endTaskArmed = false;
    if (endTaskArmTimer) clearTimeout(endTaskArmTimer);
    const endLabel = document.getElementById('ctx-end-task-label');
    if (endLabel) endLabel.textContent = activeContextSystem ? 'Protected system process' : 'End task';
    const endItem = document.getElementById('ctx-end-task');
    if (endItem) {
        endItem.style.display = activeContextPid ? 'flex' : 'none';
        endItem.disabled = activeContextSystem;
    }
    const connItem = document.getElementById('ctx-view-connections');
    if (connItem) connItem.style.display = activeContextPid ? 'flex' : 'none';
    const locItem = document.getElementById('ctx-open-location');
    if (locItem) locItem.style.display = (activeContextPath && activeContextPath !== 'N/A') ? 'flex' : 'none';
    
    contextMenu.style.display = 'block';
    
    let x = e.clientX;
    let y = e.clientY;
    
    // Use viewport size, account for scroll
    const menuW = contextMenu.offsetWidth || 204;
    const menuH = contextMenu.offsetHeight || 120;
    if (x + menuW > window.innerWidth) {
        x = window.innerWidth - menuW - 8;
    }
    if (y + menuH > window.innerHeight) {
        y = window.innerHeight - menuH - 8;
    }
    if (x < 6) x = 6;
    if (y < 6) y = 6;
    
    contextMenu.style.left = x + 'px';
    contextMenu.style.top = y + 'px';
    contextMenu.setAttribute('aria-hidden', 'false');
    contextMenu.querySelector('[role="menuitem"]:not([disabled]):not([style*="display: none"])')?.focus?.();
}

function hideContextMenu(restoreFocus = false) {
    if (contextMenu && contextMenu.style.display === 'block') {
        contextMenu.style.display = 'none';
        contextMenu.setAttribute('aria-hidden', 'true');
        activeContextPath = null;
        activeContextPid = null;
        activeContextName = null;
        activeContextCreateTime = null;
        activeContextSystem = false;
        endTaskArmed = false;
        if (endTaskArmTimer) clearTimeout(endTaskArmTimer);
        const endLabel = document.getElementById('ctx-end-task-label');
        if (endLabel) endLabel.textContent = 'End task';
        if (restoreFocus) contextMenuOpener?.focus?.({ preventScroll: true });
        contextMenuOpener = null;
    }
}

// ── Modal Logic ──
const modalOverlay = document.getElementById('modal-overlay');
let modalOpener = null;

function showModal(title, bodyHtml) {
    if (!modalOverlay) return;
    if (modalOverlay.classList.contains('hidden')) modalOpener = document.activeElement;
    const titleEl = document.getElementById('modal-title');
    const bodyEl = document.getElementById('modal-body');
    if (titleEl) titleEl.textContent = title;
    if (bodyEl) bodyEl.innerHTML = bodyHtml;
    modalOverlay.classList.remove('hidden');
    document.getElementById('modal-close')?.focus?.();
}

function hideModal() {
    if (!modalOverlay || modalOverlay.classList.contains('hidden')) return;
    modalOverlay.classList.add('hidden');
    const restoreTarget = modalOpener?.getClientRects?.().length ? modalOpener : document.getElementById('main-content');
    restoreTarget?.focus?.({ preventScroll: true });
    modalOpener = null;
}

function attachStaticHandlers() {
    bindOnce('lockdown-btn', 'click', toggleLockdown);
    bindOnce('btn-refresh-processes', 'click', refreshProcesses);
    bindOnce('btn-refresh-firewall', 'click', refreshFirewall);
    bindOnce('btn-export-usage', 'click', exportUsageCsv);
    bindOnce('btn-speed-test', 'click', runSpeedTest);
    bindOnce('btn-ping', 'click', runPingTest);
    bindOnce('btn-network-scan', 'click', refreshNetwork);
    bindOnce('btn-select-all', 'click', (e) => toggleSelectAllCleaner(e.currentTarget));
    bindOnce('btn-scan', 'click', scanTempFiles);
    bindOnce('btn-clean', 'click', cleanTempFiles);
    bindOnce('btn-mem-refresh', 'click', refreshRunningProcesses);
    bindOnce('toast', 'click', () => {
        if (toastTimeoutId) clearTimeout(toastTimeoutId);
        processToastQueue();
    }, 'click:toast');
    attachNetworkPresetHandlers();

    [
        'pref-light-mode',
        'pref-large-text',
        'pref-notifications',
        'pref-data-cap',
        'pref-startup',
        'pref-refresh-rate'
    ].forEach(id => bindOnce(id, 'change', updatePreferences, 'change:prefs'));

    bindOnce('pref-refresh-rate', 'input', (e) => {
        syncRefreshRateDisplay(e.target.value);
    }, 'input:refresh-rate');

    bindOnce(getProcessSearchInput(), 'input', debounce(renderProcesses, 150), 'input:process-search');
    bindOnce('firewall-rule-search', 'input', debounce(renderFirewallRules, 150), 'input:firewall-search');
    bindOnce('proc-search', 'input', debounce(renderRunningProcesses, 150), 'input:proc-search');
    bindOnce('ping-input', 'keydown', (e) => {
        if (e.key === 'Enter') {
            e.preventDefault();
            runPingTest();
        }
    }, 'keydown:ping');

    bindOnce('cleaner-list', 'change', (e) => {
        const box = e.target?.closest?.('input[type="checkbox"][data-cleaner-toggle]');
        if (!box) return;
        const row = box.closest('.cleaner-item');
        if (!row) return;
        toggleCategorySelection(row.dataset.cat, box.checked);
    }, 'change:cleaner');

    bindOnce('cleaner-list', 'click', (e) => {
        if (e.target?.closest?.('input[type="checkbox"], label')) return;
        const row = e.target?.closest?.('.cleaner-item');
        if (!row) return;
        const box = row.querySelector('input[type="checkbox"][data-cleaner-toggle]');
        if (!box) return;
        box.checked = !box.checked;
        toggleCategorySelection(row.dataset.cat, box.checked);
    }, 'click:cleaner');

    bindOnce('running-procs-list', 'click', (e) => {
        const btn = e.target?.closest?.('[data-end-task]');
        if (!btn || btn.disabled) return;
        e.stopPropagation();
        const pid = parseInt(btn.dataset.endTask, 10);
        if (!pid || isNaN(pid)) return;
        const row = btn.closest('tr');
        confirmEndTask(pid, row?.dataset?.name, row?.dataset?.createTime);
    }, 'click:end-task');

    bindOnce(contextMenu, 'keydown', (e) => {
        const items = [...contextMenu.querySelectorAll('[role="menuitem"]')]
            .filter(item => item.style.display !== 'none' && !item.disabled);
        if (!items.length) return;
        const index = items.indexOf(document.activeElement);
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            e.preventDefault();
            const offset = e.key === 'ArrowDown' ? 1 : -1;
            items[(index + offset + items.length) % items.length].focus();
        } else if (e.key === 'Home' || e.key === 'End') {
            e.preventDefault();
            items[e.key === 'Home' ? 0 : items.length - 1].focus();
        } else if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            items[index]?.click();
        } else if (e.key === 'Tab') {
            hideContextMenu(true);
        }
    }, 'keydown:context-menu');

    bindOnce(document, 'click', () => hideContextMenu(), 'doc:click');
    bindOnce(document, 'keydown', (e) => {
        if (e.key === 'Escape') {
            hideContextMenu(true);
            hideModal();
        }
    }, 'doc:keydown');
    bindOnce(document, 'visibilitychange', () => {
        if (!document.hidden) {
            updateStats();
            refreshProcesses();
        }
    }, 'doc:visibilitychange');

    bindOnce('ctx-open-location', 'click', async () => {
        const pathToOpen = activeContextPath;
        hideContextMenu(true);
        if (pathToOpen) {
            try {
                const res = await pywebview.api.open_file_location(pathToOpen);
                if (!res.success) {
                    showToast("Failed to open location: " + res.error, { type: 'error', force: true });
                }
            } catch (err) {
                console.error(err);
            }
        }
    });

    bindOnce('ctx-end-task', 'click', async (e) => {
        if (!activeContextPid || activeContextSystem) return;
        if (!endTaskArmed) {
            e.stopPropagation();
            endTaskArmed = true;
            const label = document.getElementById('ctx-end-task-label');
            if (label) label.textContent = 'Click again to confirm';
            if (endTaskArmTimer) clearTimeout(endTaskArmTimer);
            endTaskArmTimer = setTimeout(() => {
                endTaskArmed = false;
                if (label) label.textContent = 'End task';
            }, 3000);
            return;
        }
        const pidToKill = activeContextPid;
        const nameToKill = activeContextName;
        const createTimeToKill = activeContextCreateTime;
        hideContextMenu(true);
        try {
            const res = await pywebview.api.kill_process(pidToKill, nameToKill, createTimeToKill);
            showToast(res.success ? "Process ended." : `Error: ${res.error}`, { type: res.success ? 'success' : 'error', force: true });
            refreshProcesses();
            refreshRunningProcesses();
        } catch (err) {
            showToast("Failed to end process.", { type: 'error', force: true });
        }
    });

    bindOnce('ctx-view-connections', 'click', async () => {
        if (!activeContextPid) return;
        const pidForConn = activeContextPid;
        hideContextMenu(true);
        try {
            const res = await pywebview.api.get_process_connections(pidForConn);
            if (!res.success) {
                showModal('Connections', `<div class="conn-summary text-danger">${escHtml(res.error)}</div>`);
                return;
            }
            let rows = '';
            (res.connections || []).forEach(c => {
                rows += `
                    <tr>
                        <td><strong>${escHtml(c.proto)}</strong></td>
                        <td><span class="data-mono">${escHtml(c.local)}</span></td>
                        <td><span class="data-mono">${escHtml(c.remote)}</span></td>
                        <td>${escHtml(c.status)}</td>
                    </tr>
                `;
            });
            const connCount = (res.connections || []).length;
            const table = `
                <div class="conn-summary">${connCount} connection${connCount === 1 ? '' : 's'} &middot; PID ${escHtml(pidForConn)}</div>
                <table class="process-table">
                    <thead><tr><th scope="col">Protocol</th><th scope="col">Local Address</th><th scope="col">Remote Address</th><th scope="col">Status</th></tr></thead>
                    <tbody>${rows || '<tr><td colspan="4" class="loading-cell">No active connections.</td></tr>'}</tbody>
                </table>`;
            showModal(`Connections — ${res.name || ''}`, table);
        } catch (err) {
            showToast("Failed to fetch connections.", { type: 'error', force: true });
        }
    });

    bindOnce('modal-close', 'click', hideModal);
    bindOnce(modalOverlay, 'click', (e) => {
        if (e.target === modalOverlay || e.target?.closest?.('[data-modal-close]')) {
            hideModal();
        }
    }, 'click:modal-overlay');
    bindOnce(modalOverlay, 'keydown', (e) => {
        if (e.key !== 'Tab') return;
        const focusable = [...modalOverlay.querySelectorAll('button:not([disabled]), a[href], [tabindex="0"]')];
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (e.shiftKey && document.activeElement === first) {
            e.preventDefault();
            last?.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
            e.preventDefault();
            first?.focus();
        }
    }, 'keydown:modal-overlay');
}

// ── First-Run Welcome ──
function maybeShowWelcome() {
    const WELCOME_VERSION = '1.2';
    let seen = prefs.welcomeVersion;
    if (!seen) {
        try {
            if (typeof localStorage !== 'undefined') {
                seen = localStorage.getItem('flowguard_welcomed');
            }
        } catch (_) {}
    }
    if (seen === WELCOME_VERSION) return;
    prefs.welcomeVersion = WELCOME_VERSION;
    try {
        if (typeof localStorage !== 'undefined') {
            localStorage.setItem('flowguard_welcomed', WELCOME_VERSION);
        }
    } catch (_) {}
    try {
        if (typeof pywebview !== 'undefined' && pywebview?.api?.save_prefs) {
            pywebview.api.save_prefs({ welcomeVersion: WELCOME_VERSION });
        }
    } catch (_) {}
    const html = `
        <div class="welcome-steps">
            <div class="welcome-step">
                <i class="fas fa-user-shield" aria-hidden="true"></i>
                <div>
                    <div class="step-title">Run as Administrator</div>
                    <div class="step-desc">Administrator mode unlocks firewall blocking, lockdown, and process control.</div>
                </div>
            </div>
            <div class="welcome-step">
                <i class="fas fa-shield-halved" aria-hidden="true"></i>
                <div>
                    <div class="step-title">Manage application access</div>
                    <div class="step-desc">Use the Block switch to manage an application's network access in Windows Defender Firewall.</div>
                </div>
            </div>
            <div class="welcome-step">
                <i class="fas fa-lock" aria-hidden="true"></i>
                <div>
                    <div class="step-title">Global lockdown</div>
                    <div class="step-desc">Enable lockdown from the sidebar to block all inbound and outbound traffic during emergencies.</div>
                </div>
            </div>
            <div class="welcome-step">
                <i class="fas fa-chart-column" aria-hidden="true"></i>
                <div>
                    <div class="step-title">Track your data</div>
                    <div class="step-desc">View 30 days of local usage or export a CSV. Set a daily data cap alert in Settings.</div>
                </div>
            </div>
            <div class="welcome-step">
                <i class="fas fa-network-wired" aria-hidden="true"></i>
                <div>
                    <div class="step-title">Inspect live sockets</div>
                    <div class="step-desc">Click the row menu button or right-click any process to inspect connections, open its folder, or end the task.</div>
                </div>
            </div>
        </div>
        <div class="modal-actions">
            <button type="button" class="btn btn-primary" data-modal-close>Got it</button>
        </div>`;
    showModal('Welcome to FlowGuard', html);
}

if (document.readyState !== 'loading') {
    attachStaticHandlers();
}

