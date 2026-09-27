// Chart instance
let trafficChart;

// State
let lastStats = null;
let isAdmin = false;
let localProcesses = new Map(); // key: `${name}::${path}::${pid}` or name::path to avoid flickering
let isRefreshing = false;
let isUpdatingStats = false;
let activeProcesses = [];
let prefs = {
    notifications: true,
    refreshRateMs: 2000,
    startup: false,
    lightMode: false,
    largeText: false,
    dataCapGB: 0
};
let pollIntervalId = null;
let tempFilesCategories = [];
let usageChart = null;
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

// Initialize — ensure correct ordering
window.addEventListener('pywebviewready', async () => {
    attachProcessTableHandlers();
    attachSortHandlers();
    loadPreferences();
    setupNavigation();
    // Sync startup from registry before starting polling so prefs.refreshRateMs is correct
    await syncStartupPref();
    checkAdmin();
    checkLockdownStatus();
    initChart();
    startPolling();
    refreshProcesses();
    maybeShowWelcome();

    const searchInput = document.querySelector('.search-bar input');
    if (searchInput) {
        searchInput.addEventListener('input', debounce(renderProcesses, 150));
    }
    const pingInput = document.getElementById('ping-input');
    if (pingInput) {
        pingInput.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                e.preventDefault();
                runPingTest();
            }
        });
    }
    // Pause polling when tab hidden to save CPU
    document.addEventListener('visibilitychange', () => {
        if (document.hidden) {
            // keep intervals but skip work via guards; alternative could clear
        }
    });
});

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
    document.body.classList.toggle('light-mode', !!prefs.lightMode);
    document.body.classList.toggle('large-text', !!prefs.largeText);
    // NOTE: toggling a body class changes layout (fonts, padding, card size),
    // so any chart resize must happen AFTER the browser has applied the new
    // styles. Chart.js measures its parent container — resizing synchronously
    // here reads the stale (pre-theme) size and can grow the canvas each flip.
    requestAnimationFrame(() => {
        const gridColor = getChartGridColor();
        if (trafficChart) {
            try {
                trafficChart.options.scales.y.grid.color = gridColor;
                applyChartTickColors(trafficChart);
                trafficChart.resize();
                trafficChart.update();
            } catch (_) {}
        }
        if (usageChart) {
            try {
                usageChart.options.scales.y.grid.color = gridColor;
                applyChartTickColors(usageChart);
                usageChart.resize();
                usageChart.update();
            } catch (_) {}
        }
    });
    // `recreateCharts` is kept for API compatibility but no longer destroys
    // charts: destroy()+re-init resets live traffic data and was the source
    // of the vertical growth loop on theme toggle.
}

function getChartGridColor() {
    const v = getComputedStyle(document.body).getPropertyValue('--chart-grid').trim();
    return v || 'rgba(255, 255, 255, 0.05)';
}

function getChartTickColor() {
    return document.body.classList.contains('light-mode') ? '#74839c' : '#606060';
}

function applyChartTickColors(chart) {
    const tickColor = getChartTickColor();
    try {
        if (chart.options.scales?.y?.ticks) chart.options.scales.y.ticks.color = tickColor;
        if (chart.options.scales?.x?.ticks) chart.options.scales.x.ticks.color = tickColor;
        if (chart.options.scales?.y?.title) chart.options.scales.y.title.color = tickColor;
        if (chart.options.plugins?.legend?.labels) chart.options.plugins.legend.labels.color = tickColor;
    } catch (_) {}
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
        tbody.addEventListener('contextmenu', (e) => {
            const row = e.target.closest('tr[data-path]');
            if (!row) return;
            if (!row.dataset.path && !row.dataset.pid) return;
            showProcessContextMenu(e, row.dataset.path, row.dataset.pid);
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
            // Also unblock any matching processes in local cache
            for (const [k, v] of localProcesses.entries()) {
                if (k.startsWith(`${name}::`)) {
                    v.blocked = false;
                }
            }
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
            showProcessContextMenu(e, row.dataset.path, row.dataset.pid);
        });
    }
}

function setupNavigation() {
    const navLinks = document.querySelectorAll('.nav-links li[data-page]');
    const pages = document.querySelectorAll('.page');

    navLinks.forEach(link => {
        link.addEventListener('click', (e) => {
            e.stopPropagation();
            const pageId = link.getAttribute('data-page');
            
            document.querySelectorAll('.nav-links li').forEach(l => {
                l.classList.remove('active');
                l.removeAttribute('aria-current');
            });
            link.classList.add('active');
            link.setAttribute('aria-current', 'page');

            pages.forEach(p => p.classList.remove('active'));
            
            const targetPage = document.getElementById(pageId);
            if (targetPage) targetPage.classList.add('active');

            if (pageId === 'network') refreshNetwork();
            if (pageId === 'firewall') refreshFirewall();
            if (pageId === 'usage') refreshUsageSummary();
            if (pageId === 'optimizer') {
                scanTempFiles();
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
}

function toggleSettingsSubmenu(event) {
    const parent = document.getElementById('settings-parent');
    const submenu = document.getElementById('settings-submenu');
    const trigger = parent ? parent.querySelector('.submenu-trigger') : null;
    
    if (!parent || !submenu) return;
    const isOpen = parent.classList.toggle('open');
    submenu.classList.toggle('open');
    if (trigger) trigger.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
}

async function checkAdmin() {
    try {
        isAdmin = await pywebview.api.is_admin();
        const badge = document.getElementById('admin-status');
        if (!badge) return;
        if (isAdmin) {
            badge.classList.add('is-admin');
            badge.innerHTML = '<i class="fas fa-user-shield"></i> Administrator Mode';
        } else {
            badge.classList.remove('is-admin');
            badge.innerHTML = '<i class="fas fa-user"></i> Standard Mode (Limited)';
            showToast("Run as Administrator to enable firewall control.");
        }
    } catch (e) {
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
    
    const upGradient = ctx.createLinearGradient(0, 0, 0, 300);
    upGradient.addColorStop(0, 'rgba(0, 242, 255, 0.35)');
    upGradient.addColorStop(1, 'rgba(0, 242, 255, 0)');

    const downGradient = ctx.createLinearGradient(0, 0, 0, 300);
    downGradient.addColorStop(0, 'rgba(157, 78, 221, 0.35)');
    downGradient.addColorStop(1, 'rgba(157, 78, 221, 0)');

    trafficChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: Array(20).fill(''),
            datasets: [
                {
                    label: 'Upload',
                    data: Array(20).fill(0),
                    borderColor: '#00f2ff',
                    backgroundColor: upGradient,
                    fill: true,
                    tension: 0.4,
                    borderWidth: 2.5,
                    pointRadius: 0
                },
                {
                    label: 'Download',
                    data: Array(20).fill(0),
                    borderColor: '#9d4edd',
                    backgroundColor: downGradient,
                    fill: true,
                    tension: 0.4,
                    borderWidth: 2.5,
                    pointRadius: 0
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            resizeDelay: 150,
            scales: {
                x: { display: false },
                y: {
                    beginAtZero: true,
                    grid: { color: getChartGridColor() },
                    ticks: { color: getChartTickColor(), font: { size: 10 } }
                }
            },
            plugins: {
                legend: { display: false }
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

function loadPreferences() {
    try {
        const stored = localStorage.getItem('flowguard_prefs');
        if (stored) {
            try {
                const parsed = JSON.parse(stored);
                prefs = { ...prefs, ...parsed };
            } catch (e) {
                // Corrupt storage — clear it
                localStorage.removeItem('flowguard_prefs');
                console.warn("Cleared corrupt flowguard_prefs");
            }
        }
        
        if (!prefs.refreshRateMs || isNaN(prefs.refreshRateMs)) {
            prefs.refreshRateMs = 2000;
        }
        prefs.refreshRateMs = Math.max(1000, Math.min(prefs.refreshRateMs, 10000));

        const notifEl = document.getElementById('pref-notifications');
        if (notifEl) notifEl.checked = !!prefs.notifications;
        const rateEl = document.getElementById('pref-refresh-rate');
        if (rateEl) rateEl.value = prefs.refreshRateMs / 1000;
        const rateVal = document.getElementById('pref-refresh-val');
        if (rateVal) rateVal.innerText = (prefs.refreshRateMs / 1000) + 's';
        const startupEl = document.getElementById('pref-startup');
        if (startupEl) startupEl.checked = !!prefs.startup;
        const lightEl = document.getElementById('pref-light-mode');
        if (lightEl) lightEl.checked = !!prefs.lightMode;
        const largeEl = document.getElementById('pref-large-text');
        if (largeEl) largeEl.checked = !!prefs.largeText;
        const capEl = document.getElementById('pref-data-cap');
        if (capEl) capEl.value = prefs.dataCapGB || 0;
    } catch (e) {
        console.error("Failed to load preferences", e);
    }
    applyDisplayPrefs(false);
}

async function updatePreferences() {
    const notifEl = document.getElementById('pref-notifications');
    const rateEl = document.getElementById('pref-refresh-rate');
    const startupEl = document.getElementById('pref-startup');
    const lightEl = document.getElementById('pref-light-mode');
    const largeEl = document.getElementById('pref-large-text');
    const capEl = document.getElementById('pref-data-cap');

    if (notifEl) prefs.notifications = notifEl.checked;
    
    let rateSec = rateEl ? parseInt(rateEl.value) : 2;
    if (isNaN(rateSec)) rateSec = 2;
    rateSec = Math.max(1, Math.min(rateSec, 10));
    const newRateMs = rateSec * 1000;
    const rateChanged = prefs.refreshRateMs !== newRateMs;
    prefs.refreshRateMs = newRateMs;
    const rateVal = document.getElementById('pref-refresh-val');
    if (rateVal) rateVal.innerText = rateSec + 's';
    
    const newStartup = startupEl ? startupEl.checked : prefs.startup;
    const startupChanged = prefs.startup !== newStartup;
    prefs.startup = newStartup;

    const themeChanged = prefs.lightMode !== (lightEl ? lightEl.checked : false);
    if (lightEl) prefs.lightMode = lightEl.checked;
    if (largeEl) prefs.largeText = largeEl.checked;

    let capGB = capEl ? parseFloat(capEl.value) : 0;
    if (isNaN(capGB) || capGB < 0) capGB = 0;
    prefs.dataCapGB = Math.min(capGB, 9999);
    if (capEl) capEl.value = prefs.dataCapGB;

    // Only call backend if startup actually changed
    if (startupChanged) {
        const prevStartup = !prefs.startup;
        try {
            const res = await pywebview.api.set_startup(prefs.startup);
            if (!res || !res.success) {
                showToast(`Could not update startup setting: ${res ? res.error : 'backend unavailable'}`);
                prefs.startup = prevStartup;
                if (startupEl) startupEl.checked = prefs.startup;
            }
        } catch (e) {
            showToast('Could not update startup setting.');
            prefs.startup = prevStartup;
            if (startupEl) startupEl.checked = prefs.startup;
        }
    }

    try {
        localStorage.setItem('flowguard_prefs', JSON.stringify(prefs));
    } catch (e) {
        console.warn("Failed to persist prefs", e);
    }
    
    applyDisplayPrefs(themeChanged);
    if (rateChanged) startPolling();
    
    showToast("Preferences saved.");
}

async function updateStats() {
    if (isUpdatingStats) return;
    if (document.hidden) return;
    isUpdatingStats = true;
    try {
        const stats = await pywebview.api.get_stats();
        
        if (lastStats && stats && stats.timestamp > lastStats.timestamp) {
            const timeDiff = stats.timestamp - lastStats.timestamp;
            if (timeDiff <= 0 || !isFinite(timeDiff)) {
                lastStats = stats;
                return;
            }
            let upSpeed = (stats.bytes_sent - lastStats.bytes_sent) / timeDiff;
            let downSpeed = (stats.bytes_recv - lastStats.bytes_recv) / timeDiff;
            // Handle counter resets: negative diff -> 0 for that direction
            if (!isFinite(upSpeed) || upSpeed < 0) upSpeed = 0;
            if (!isFinite(downSpeed) || downSpeed < 0) downSpeed = 0;
            
            const upEl = document.getElementById('total-upload');
            if (upEl) upEl.textContent = formatBytes(upSpeed) + '/s';
            const downEl = document.getElementById('total-download');
            if (downEl) downEl.textContent = formatBytes(downSpeed) + '/s';
            
            updateChart(upSpeed, downSpeed);
        }
        
        if (stats) lastStats = stats;
    } catch (e) {
        console.error("Failed to update stats", e);
    } finally {
        isUpdatingStats = false;
    }
}

function updateChart(up, down) {
    if (!trafficChart) return;
    if (!isFinite(up) || !isFinite(down)) return;
    
    trafficChart.data.datasets[0].data.push(Math.max(0, up) / 1024);
    trafficChart.data.datasets[0].data.shift();
    
    trafficChart.data.datasets[1].data.push(Math.max(0, down) / 1024);
    trafficChart.data.datasets[1].data.shift();
    
    trafficChart.update();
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
                h.removeAttribute('aria-sort');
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
    if (isRefreshing) return;
    if (document.hidden) return;
    isRefreshing = true;
    try {
        const processes = await pywebview.api.get_processes();
        activeProcesses = Array.isArray(processes) ? processes : [];
        renderProcesses();
    } catch (e) {
        console.error("Failed to refresh processes", e);
    } finally {
        isRefreshing = false;
    }
}

function getProcessKey(p) {
    // Use name+path+pid to avoid collision; path may be empty so include pid
    const name = p.name || '';
    const path = p.path || '';
    const pid = p.pid || '';
    // If path empty, key includes pid to avoid merging access-denied entries
    if (!path) return `${name}::${pid}`;
    return `${name}::${path}`;
}

function renderProcesses() {
    const userList = document.getElementById('user-process-list');
    const systemList = document.getElementById('system-process-list');
    if (!userList || !systemList) return;
    const searchInput = document.querySelector('.search-bar input');
    const query = searchInput ? (searchInput.value || '').toLowerCase().trim() : '';

    const filtered = activeProcesses.filter(p => {
        const name = (p.name || '').toLowerCase();
        const path = (p.path || '').toLowerCase();
        return name.includes(query) || path.includes(query);
    });

    const userProcs = filtered.filter(p => !p.is_system);
    const systemProcs = filtered.filter(p => p.is_system);
    sortProcessList(userProcs, 'user-process-list');
    sortProcessList(systemProcs, 'system-process-list');

    const mainContent = document.querySelector('.main-content');
    const scrollTop = mainContent ? mainContent.scrollTop : 0;

    const buildHtml = (procs) => {
        let html = '';
        procs.forEach(p => {
            const key = getProcessKey(p);
            if (localProcesses.has(key)) {
                p.blocked = localProcesses.get(key).blocked;
            } else {
                localProcesses.set(key, { blocked: !!p.blocked });
            }
            // Bound map to prevent unbounded growth (prune oldest 200 when >800)
            if (localProcesses.size > 800) {
                const iter = localProcesses.keys();
                for (let i = 0; i < 200; i++) {
                    const k = iter.next().value;
                    if (k) localProcesses.delete(k);
                }
            }

            if (p.is_new) {
                const toastKey = `${p.name}::${p.path || ''}`;
                if (!shownNewApps.has(toastKey)) {
                    shownNewApps.add(toastKey);
                    showToast(`New App Detected: ${p.name}`);
                }
            }

            const rawPath = p.path || '';
            const pathDisplay = rawPath ? escHtml(rawPath.length > 50 ? rawPath.substring(0, 50) + '...' : rawPath) : 'N/A';
            const ioRate = p.io_bps !== undefined ? p.io_bps : (p.net_bps || 0);
            const traffic = formatBytes(ioRate) + '/s';
            const trafficActive = ioRate > 0;

            html += `
                <tr data-name="${escHtml(p.name)}" data-path="${escHtml(rawPath)}" data-pid="${escHtml(p.pid)}">
                    <td>
                        <div class="app-info">
                            <div>
                                <span class="app-name">${escHtml(p.name)}</span>
                                <span class="app-path" title="${escHtml(rawPath)}">${pathDisplay}</span>
                            </div>
                        </div>
                    </td>
                    <td><span style="color: #606060">${escHtml(p.pid)}</span></td>
                    <td><span class="status-active">Active</span></td>
                    <td><span style="font-family: 'Outfit'; font-weight: 600; color: ${trafficActive ? 'var(--accent-cyan)' : '#606060'};">${escHtml(traffic)}</span></td>
                    <td>
                        <label class="switch" aria-label="Block ${escHtml(p.name)}">
                            <input type="checkbox" ${p.blocked ? 'checked' : ''} data-fw-toggle>
                            <span class="slider"></span>
                        </label>
                    </td>
                </tr>
            `;
        });
        return html;
    };

    userList.innerHTML = buildHtml(userProcs) || '<tr><td colspan="5" class="loading-cell">No user applications found matching query.</td></tr>';
    systemList.innerHTML = buildHtml(systemProcs) || '<tr><td colspan="5" class="loading-cell">No system processes found matching query.</td></tr>';
    
    if (mainContent) {
        requestAnimationFrame(() => {
            try {
                const maxScroll = mainContent.scrollHeight - mainContent.clientHeight;
                mainContent.scrollTop = Math.min(scrollTop, Math.max(0, maxScroll));
            } catch (_) {}
        });
    }
}

async function refreshNetwork() {
    const list = document.getElementById('network-list');
    if (!list) return;
    list.innerHTML = '<tr><td colspan="3" class="loading-cell">Scanning network...</td></tr>';
    
    try {
        const devices = await pywebview.api.get_network_devices();
        let html = '';
        (devices || []).forEach(d => {
            html += `
                <tr>
                    <td><strong>${escHtml(d.ip)}</strong></td>
                    <td><span style="font-family: monospace; color: #a0a0a0;">${escHtml(d.mac)}</span></td>
                    <td><span style="color: var(--accent-cyan);">${escHtml(d.type)}</span></td>
                </tr>
            `;
        });
        list.innerHTML = html || '<tr><td colspan="3" class="loading-cell">No devices found.</td></tr>';
    } catch (e) {
        list.innerHTML = '<tr><td colspan="3" class="loading-cell" style="color: var(--danger);">Failed to scan network.</td></tr>';
    }
}

async function refreshFirewall() {
    const list = document.getElementById('rules-list');
    if (!list) return;
    
    try {
        const rules = await pywebview.api.get_firewall_rules();
        let html = '';
        (rules || []).forEach(r => {
            const cleanPath = (r.path && r.path !== 'N/A') ? r.path : '';
            html += `
                <tr data-name="${escHtml(r.app)}" data-path="${escHtml(cleanPath)}" data-rule="${escHtml(r.name)}">
                    <td><strong>${escHtml(r.name)}</strong></td>
                    <td><span class="app-path" title="${escHtml(r.path)}">${escHtml(r.path)}</span></td>
                    <td><span style="color: var(--danger);"><i class="fas fa-ban"></i> Blocked</span></td>
                    <td>
                        <button class="btn btn-secondary" style="padding: 5px 10px;" data-remove-rule aria-label="Remove rule ${escHtml(r.name)}">
                            Remove
                        </button>
                    </td>
                </tr>
            `;
        });
        list.innerHTML = html || '<tr><td colspan="4" class="loading-cell">No custom rules found.</td></tr>';
    } catch (e) {
        list.innerHTML = '<tr><td colspan="4" class="loading-cell" style="color: var(--danger);">Failed to load rules.</td></tr>';
    }
}

let lastUsageHistory = null;

async function refreshUsageSummary() {
    try {
        const totals = await pywebview.api.get_period_totals();
        if (totals) {
            setUsageFigure('totals-today', totals.today);
            setUsageFigure('totals-week', totals.week);
            setUsageFigure('totals-month', totals.month);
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
        if (usagePage && usagePage.classList.contains('active')) {
            renderUsageChart(history);
        } else if (usageChart) {
            renderUsageChart(history);
        } else {
            // Cache for later; don't create chart if not visible
            if (document.getElementById('usageChart') && history && history.length) {
                // Lazy: wait until page shown
            }
        }
    } catch (e) {
        console.error("Failed to load usage history", e);
    }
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
    const recvMB = history.map(h => +((h.recv || 0) / 1048576).toFixed(2));
    const sentMB = history.map(h => +((h.sent || 0) / 1048576).toFixed(2));
    const gridColor = getChartGridColor();

    if (usageChart) {
        usageChart.data.labels = labels;
        usageChart.data.datasets[0].data = recvMB;
        usageChart.data.datasets[1].data = sentMB;
        try { usageChart.options.scales.y.grid.color = gridColor; } catch(_) {}
        usageChart.update();
        return;
    }

    usageChart = new Chart(canvas.getContext('2d'), {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [
                {
                    label: 'Download (MB)',
                    data: recvMB,
                    backgroundColor: 'rgba(0, 242, 255, 0.55)',
                    borderColor: '#00f2ff',
                    borderWidth: 1,
                    borderRadius: 4
                },
                {
                    label: 'Upload (MB)',
                    data: sentMB,
                    backgroundColor: 'rgba(157, 78, 221, 0.55)',
                    borderColor: '#9d4edd',
                    borderWidth: 1,
                    borderRadius: 4
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            resizeDelay: 150,
            scales: {
                x: { grid: { display: false }, ticks: { color: getChartTickColor(), font: { size: 9 } } },
                y: {
                    beginAtZero: true,
                    grid: { color: gridColor },
                    ticks: { color: getChartTickColor(), font: { size: 10 } },
                    title: { display: true, text: 'MB', color: getChartTickColor(), font: { size: 10 } }
                }
            },
            plugins: {
                legend: { labels: { color: '#a0a0a0', boxWidth: 12 } },
                tooltip: { intersect: false, mode: 'index' }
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
    if (!capGB || !todayTotals) return;
    const usedBytes = (todayTotals.sent || 0) + (todayTotals.recv || 0);
    const usedGB = usedBytes / 1073741824;
    let stage = null;
    if (usedGB >= capGB) stage = 'reached';
    else if (usedGB >= capGB * 0.9) stage = 'near';
    if (!stage) return;

    const todayKey = getLocalDateKey(new Date());
    const flagKey = `flowguard_cap_${todayKey}_${stage}`;
    try {
        if (localStorage.getItem(flagKey)) return;
        localStorage.setItem(flagKey, '1');
    } catch (e) { /* localStorage unavailable */ }

    if (stage === 'reached') {
        showToast(`Data cap reached (${usedGB.toFixed(2)} / ${capGB} GB today)!`);
    } else {
        showToast(`Warning: at ${Math.round((usedGB / capGB) * 100)}% of your daily data cap.`);
    }
}

async function exportUsageCsv() {
    try {
        const res = await pywebview.api.export_usage_csv();
        if (!res) {
            showToast('Failed to export CSV.');
            return;
        }
        if (res.canceled) return;
        if (res.success) {
            showToast(`Exported ${res.rows} rows to ${res.path}`);
        } else {
            showToast(`Export failed: ${res.error}`);
        }
    } catch (e) {
        showToast('Failed to export CSV.');
    }
}

// ── Speed Test & Ping ──
async function runSpeedTest() {
    const btn = document.getElementById('btn-speed-test');
    const resultEl = document.getElementById('speed-result');
    if (!btn || !resultEl) return;
    
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Testing...';
    resultEl.className = 'tool-result';
    resultEl.textContent = 'Measuring...';
    
    try {
        const res = await pywebview.api.speed_test();
        if (res.success) {
            const mbps = escHtml(String(res.mbps));
            const mb = escHtml(String(res.mb));
            const secs = escHtml(String(res.seconds));
            resultEl.innerHTML = `${mbps} Mbps<small>${mb} MB in ${secs}s</small>`;
            showToast(`Download speed: ${res.mbps} Mbps`);
        } else {
            resultEl.className = 'tool-result err';
            resultEl.textContent = res.error || 'Speed test failed.';
        }
    } catch (e) {
        resultEl.className = 'tool-result err';
        resultEl.textContent = 'Speed test failed.';
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="fas fa-bolt"></i> Start Test';
    }
}

async function runPingTest() {
    const btn = document.getElementById('btn-ping');
    const input = document.getElementById('ping-input');
    const resultEl = document.getElementById('ping-result');
    if (!btn || !input || !resultEl) return;
    const host = (input.value || '').trim();
    
    if (!host) {
        showToast('Enter a hostname or IP to ping.');
        return;
    }
    
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Pinging...';
    resultEl.className = 'tool-result';
    resultEl.textContent = 'Pinging...';
    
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
        }
    } catch (e) {
        resultEl.className = 'tool-result err';
        resultEl.textContent = 'Ping failed.';
    } finally {
        btn.disabled = false;
        btn.innerHTML = 'Send 4 Pings';
    }
}

async function toggleLockdown() {
    if (!isAdmin) {
        showToast("Administrator privileges required for Lockdown mode.");
        return;
    }

    const btn = document.getElementById('lockdown-btn');
    if (!btn) return;
    const isLocked = btn.classList.contains('locked');
    
    try {
        const result = await pywebview.api.toggle_lockdown(!isLocked);
        if (result.success) {
            updateLockdownUI(result.lockdown);
            showToast(result.lockdown ? "GLOBAL LOCKDOWN ENABLED" : "Lockdown disabled.");
        } else {
            showToast(`Error: ${result.error}`);
        }
    } catch (e) {
        showToast("Failed to toggle lockdown mode.");
    }
}

async function checkLockdownStatus() {
    try {
        const isActive = await pywebview.api.is_lockdown_active();
        updateLockdownUI(isActive);
    } catch (e) {
        console.error("Failed to check lockdown status", e);
    }
}

function updateLockdownUI(isLocked) {
    const btn = document.getElementById('lockdown-btn');
    if (!btn) return;
    if (isLocked) {
        btn.classList.add('locked');
        btn.innerHTML = '<i class="fas fa-unlock"></i> <span>Disable Lockdown</span>';
        btn.setAttribute('aria-pressed', 'true');
    } else {
        btn.classList.remove('locked');
        btn.innerHTML = '<i class="fas fa-hand-paper"></i> <span>Enable Lockdown</span>';
        btn.setAttribute('aria-pressed', 'false');
    }
}

async function toggleFirewall(name, path, block, pid, ruleName) {
    if (!isAdmin) {
        showToast("Administrator privileges required for firewall control.");
        refreshProcesses();
        return;
    }
    
    const key = getProcessKey({ name, path, pid });
    localProcesses.set(key, { blocked: block });
    
    try {
        const result = await pywebview.api.toggle_firewall(name, path, block, ruleName);
        if (result.success) {
            showToast(`${name} has been ${block ? 'blocked' : 'unblocked'}.`);
        } else {
            showToast(`Error: ${result.error}`);
            localProcesses.set(key, { blocked: !block });
            refreshProcesses();
        }
    } catch (e) {
        showToast(`Failed to communicate with backend.`);
        localProcesses.set(key, { blocked: !block });
        refreshProcesses();
    }
}

function formatBytes(bytes) {
    if (!isFinite(bytes) || bytes === 0) return '0 B';
    if (bytes < 0) bytes = 0;
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1);
    if (!isFinite(i) || i < 0) return '0 B';
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function debounce(fn, delay) {
    let t = null;
    return (...args) => {
        if (t) clearTimeout(t);
        t = setTimeout(() => fn(...args), delay);
    };
}

function showToast(message) {
    if (!prefs.notifications) return;
    // Queue management: if a toast is visible, queue next
    const toast = document.getElementById('toast');
    if (!toast) return;
    if (toast.classList.contains('show')) {
        // A toast is already visible: just queue, don't touch the current
        // text. Replacing it AND queuing would show the message twice and
        // reorder rapid sequences when the queue drains.
        if (toastQueue.length > 5) toastQueue.shift();
        toastQueue.push(message);
        if (!toastTimeoutId) toastTimeoutId = setTimeout(processToastQueue, 3000);
        return;
    }
    toast.textContent = message;
    toast.classList.add('show');
    toast.setAttribute('aria-live', 'polite');
    if (toastTimeoutId) clearTimeout(toastTimeoutId);
    toastTimeoutId = setTimeout(processToastQueue, 3000);
}

function processToastQueue() {
    const toast = document.getElementById('toast');
    if (!toast) return;
    if (toastQueue.length > 0) {
        const next = toastQueue.shift();
        toast.textContent = next;
        toast.classList.add('show');
        toastTimeoutId = setTimeout(processToastQueue, 3000);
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
    if (scanBtn) scanBtn.disabled = !enabled;
    if (selectBtn) selectBtn.disabled = !enabled || !(tempFilesCategories || []).length;
}

async function scanTempFiles() {
    if (isScanningCleaner) return;
    const listContainer = document.getElementById('cleaner-list');
    if (!listContainer) return;
    isScanningCleaner = true;
    setScanButtonsEnabled(false);
    setCleanerProgress(true, 'Scanning…');
    listContainer.innerHTML = `
        <div class="loading-cell cleaner-empty">
            <div style="font-size: 28px; color: var(--success);">
                <i class="fas fa-radar fa-spin"></i>
            </div>
            <div style="font-size: 15px; font-weight: 700; color: var(--text-primary);">
                Scanning System for Temporary Files...
            </div>
            <div style="font-size: 12px; color: var(--text-muted);">
                Analyzing browser caches, temporary folders, and system junk.
            </div>
        </div>
    `;

    try {
        tempFilesCategories = await pywebview.api.scan_temp_files();
        renderTempFiles();
    } catch (e) {
        listContainer.innerHTML = '<div class="loading-cell" style="color: var(--danger); padding: 25px !important;">Failed to scan temporary files.</div>';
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
        listContainer.innerHTML = '<div class="loading-cell cleaner-empty"><span>System is already clean! No temporary files found.</span></div>';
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
        const icon = iconMap[cat.id] || 'fa-file-alt';
        const fileCount = Number(cat.file_count || 0).toLocaleString();

        html += `
            <div class="cleaner-item ${cat.checked ? 'selected' : ''}" data-cat="${escHtml(cat.id)}" role="checkbox" aria-checked="${cat.checked ? 'true' : 'false'}" tabindex="0" title="${escHtml(cat.name)} — click to toggle">
                <div class="cleaner-item-left">
                    <label class="checkbox-container" aria-label="${escHtml(cat.name)}">
                        <input type="checkbox" id="chk-${escHtml(cat.id)}" ${cat.checked ? 'checked' : ''} onchange="toggleCategorySelection('${escHtml(cat.id)}', this.checked)" tabindex="-1">
                        <span class="checkbox-checkmark"></span>
                    </label>
                    <div class="cleaner-item-info">
                        <span class="cleaner-item-name"><i class="${escHtml(iconBrand(cat.id))} ${escHtml(icon)}" style="margin-right: 8px;"></i>${escHtml(cat.name)}</span>
                        <span class="cleaner-item-details">${escHtml(fileCount)} files found</span>
                    </div>
                </div>
                <span class="cleaner-item-size">${escHtml(formatBytes(cat.size_bytes))}</span>
            </div>
        `;
    });

    listContainer.innerHTML = html;
    // Whole-row click toggles (except direct checkbox clicks which already fire).
    listContainer.querySelectorAll('.cleaner-item').forEach(row => {
        const toggle = () => {
            const id = row.dataset.cat;
            const box = row.querySelector('input[type="checkbox"]');
            if (box) {
                box.checked = !box.checked;
                toggleCategorySelection(id, box.checked);
            }
        };
        row.addEventListener('click', (e) => {
            if (e.target.closest('input[type="checkbox"], label')) return;
            toggle();
        });
        row.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                toggle();
            }
        });
    });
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
    const cat = tempFilesCategories.find(c => c.id === catId);
    if (cat) {
        cat.checked = checked;
    }
    const row = document.querySelector(`.cleaner-item[data-cat="${CSS.escape(catId)}"]`);
    if (row) {
        row.classList.toggle('selected', !!checked);
        row.setAttribute('aria-checked', checked ? 'true' : 'false');
        const box = row.querySelector('input[type="checkbox"]');
        if (box && box.checked !== !!checked) box.checked = !!checked;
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
    if (selectedIds.length === 0 || isCleaning) return;

    const btnClean = document.getElementById('btn-clean');
    if (!btnClean) return;
    const originalHtml = btnClean.innerHTML;
    isCleaning = true;
    btnClean.disabled = true;
    setScanButtonsEnabled(false);
    btnClean.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Cleaning...';
    setCleanerProgress(true, 'Cleaning selected files…');

    try {
        const result = await pywebview.api.clean_temp_files(selectedIds);
        if (result.success || result.partial_success) {
            showToast(`Freed ${formatBytes(result.freed_bytes)}! Cleaned ${result.deleted_files} files.`);
            if (result.errors && result.errors.length) {
                showToast(`Some files could not be deleted: ${result.errors[0]}`);
            }
            await scanTempFiles();
        } else {
            showToast(result.errors && result.errors.length ? `Cleanup failed: ${result.errors[0]}` : 'Failed to clean files.');
        }
    } catch (e) {
        showToast('Error communicating with optimizer backend.');
    } finally {
        isCleaning = false;
        setCleanerProgress(false);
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
        btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Refreshing…';
    }
    list.innerHTML = '<tr><td colspan="4" class="loading-cell"><i class="fas fa-spinner fa-spin"></i> Fetching active memory map...</td></tr>';

    try {
        runningProcessesList = await pywebview.api.get_running_processes();
        renderRunningProcesses();
    } catch (e) {
        list.innerHTML = '<tr><td colspan="4" class="loading-cell" style="color: var(--danger);">Failed to load processes.</td></tr>';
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
        let ramClass = 'low';
        if ((p.memory_mb || 0) > 500) {
            ramClass = 'high';
        } else if ((p.memory_mb || 0) > 150) {
            ramClass = 'medium';
        }

        const isSystemProcess = !!p.is_system;
        const rawPath = p.path || '';
        const displayPath = rawPath ? escHtml(rawPath.length > 50 ? rawPath.substring(0, 50) + '...' : rawPath) : 'System Process';
        const titlePath = escHtml(rawPath || 'N/A');

        html += `
            <tr data-path="${escHtml(rawPath)}" data-pid="${escHtml(p.pid)}">
                <td>
                    <div class="app-info">
                        <div>
                            <span class="app-name">${escHtml(p.name)} ${isSystemProcess ? '<i class="fas fa-lock" style="font-size: 10px; color: var(--text-muted); margin-left: 5px;" title="Protected System Process"></i>' : ''}</span>
                            <span class="app-path" title="${titlePath}">${displayPath}</span>
                        </div>
                    </div>
                </td>
                <td><span style="color: #606060">${escHtml(p.pid)}</span></td>
                <td><span class="memory-badge ${escHtml(ramClass)}">${escHtml(p.memory_mb)} MB</span></td>
                <td class="mem-row-action">
                    <button class="btn-end-task" data-end-task="${escHtml(p.pid)}" ${isSystemProcess ? 'disabled' : ''} title="${isSystemProcess ? 'Protected system process' : `End ${escHtml(p.name)} (PID ${escHtml(p.pid)})`}" aria-label="${isSystemProcess ? `Protected system process ${escHtml(p.name)}` : `End task ${escHtml(p.name)}`}"><i class="fas fa-times" aria-hidden="true"></i></button>
                </td>
            </tr>
        `;
    });

    list.innerHTML = html;
}

// Per-row end-task buttons (delegated; rows re-render often).
document.getElementById('running-procs-list')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-end-task]');
    if (!btn || btn.disabled) return;
    e.stopPropagation();
    const pid = parseInt(btn.dataset.endTask, 10);
    if (!pid || isNaN(pid)) return;
    confirmEndTask(pid);
});

async function confirmEndTask(pid) {
    const proc = (runningProcessesList || []).find(p => Number(p.pid) === Number(pid));
    const name = proc ? (proc.name || `PID ${pid}`) : `PID ${pid}`;
    const isSys = proc ? !!proc.is_system : false;
    if (isSys) {
        showToast(`'${name}' is a protected system process.`);
        return;
    }
    showModal('End Task', `
        <p style="font-size: 13.5px; color: var(--text-secondary); line-height: 1.6;">
            End <strong style="color: var(--text-primary);">${escHtml(name)}</strong>
            (PID ${escHtml(pid)})? Unsaved work in that process may be lost.
        </p>
        <div class="modal-actions">
            <button class="btn btn-secondary" onclick="hideModal()">Cancel</button>
            <button class="btn btn-danger" id="confirm-end-task-btn">End Task</button>
        </div>`);
    document.getElementById('confirm-end-task-btn')?.addEventListener('click', async () => {
        hideModal();
        try {
            const res = await pywebview.api.kill_process(pid);
            showToast(res.success ? 'Process ended.' : `Error: ${res.error}`);
            refreshRunningProcesses();
            refreshProcesses();
        } catch (err) {
            showToast('Failed to end process.');
        }
    });
}

// Debounced input handler for process search
document.getElementById('proc-search')?.addEventListener('input', debounce(renderRunningProcesses, 150));

// ── Context Menu Logic ──
let activeContextPath = null;
let activeContextPid = null;
let endTaskArmed = false;
let endTaskArmTimer = null;
const contextMenu = document.getElementById('context-menu');

function showProcessContextMenu(e, path, pid) {
    if (!path && !pid) return;
    e.preventDefault();
    activeContextPath = path || null;
    activeContextPid = pid ? parseInt(pid, 10) : null;
    if (activeContextPid !== null && isNaN(activeContextPid)) activeContextPid = null;

    endTaskArmed = false;
    if (endTaskArmTimer) clearTimeout(endTaskArmTimer);
    const endLabel = document.getElementById('ctx-end-task-label');
    if (endLabel) endLabel.textContent = 'End Task';
    const endItem = document.getElementById('ctx-end-task');
    if (endItem) endItem.style.display = activeContextPid ? 'flex' : 'none';
    const connItem = document.getElementById('ctx-view-connections');
    if (connItem) connItem.style.display = activeContextPid ? 'flex' : 'none';
    const locItem = document.getElementById('ctx-open-location');
    if (locItem) locItem.style.display = (activeContextPath && activeContextPath !== 'N/A') ? 'flex' : 'none';
    
    contextMenu.style.display = 'block';
    
    let x = e.clientX;
    let y = e.clientY;
    
    // Use viewport size, account for scroll
    const menuW = contextMenu.offsetWidth || 180;
    const menuH = contextMenu.offsetHeight || 120;
    if (x + menuW > window.innerWidth) {
        x = window.innerWidth - menuW - 5;
    }
    if (y + menuH > window.innerHeight) {
        y = window.innerHeight - menuH - 5;
    }
    if (x < 0) x = 5;
    if (y < 0) y = 5;
    
    contextMenu.style.left = x + 'px';
    contextMenu.style.top = y + 'px';
    contextMenu.setAttribute('aria-hidden', 'false');
}

function hideContextMenu() {
    if (contextMenu && contextMenu.style.display === 'block') {
        contextMenu.style.display = 'none';
        contextMenu.setAttribute('aria-hidden', 'true');
        activeContextPath = null;
        activeContextPid = null;
        endTaskArmed = false;
        if (endTaskArmTimer) clearTimeout(endTaskArmTimer);
        const endLabel = document.getElementById('ctx-end-task-label');
        if (endLabel) endLabel.textContent = 'End Task';
    }
}

document.addEventListener('click', hideContextMenu);
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
        hideContextMenu();
        hideModal();
    }
});

document.getElementById('ctx-open-location')?.addEventListener('click', async () => {
    const pathToOpen = activeContextPath;
    hideContextMenu();
    if (pathToOpen) {
        try {
            const res = await pywebview.api.open_file_location(pathToOpen);
            if (!res.success) {
                showToast("Failed to open location: " + res.error);
            }
        } catch (err) {
            console.error(err);
        }
    }
});

document.getElementById('ctx-end-task')?.addEventListener('click', async (e) => {
    if (!activeContextPid) return;
    if (!endTaskArmed) {
        e.stopPropagation();
        endTaskArmed = true;
        const label = document.getElementById('ctx-end-task-label');
        if (label) label.textContent = 'Click again to confirm';
        if (endTaskArmTimer) clearTimeout(endTaskArmTimer);
        endTaskArmTimer = setTimeout(() => {
            endTaskArmed = false;
            if (label) label.textContent = 'End Task';
        }, 3000);
        return;
    }
    const pidToKill = activeContextPid;
    hideContextMenu();
    try {
        const res = await pywebview.api.kill_process(pidToKill);
        showToast(res.success ? "Process ended." : `Error: ${res.error}`);
        refreshProcesses();
        refreshRunningProcesses();
    } catch (err) {
        showToast("Failed to end process.");
    }
});

document.getElementById('ctx-view-connections')?.addEventListener('click', async () => {
    if (!activeContextPid) return;
    const pidForConn = activeContextPid;
    hideContextMenu();
    try {
        const res = await pywebview.api.get_process_connections(pidForConn);
        if (!res.success) {
            showModal('Connections', `<div class="conn-summary" style="color: var(--danger);">${escHtml(res.error)}</div>`);
            return;
        }
        let rows = '';
        (res.connections || []).forEach(c => {
            rows += `
                <tr>
                    <td><strong>${escHtml(c.proto)}</strong></td>
                    <td><span style="font-family: monospace; color: #a0a0a0;">${escHtml(c.local)}</span></td>
                    <td><span style="font-family: monospace; color: #a0a0a0;">${escHtml(c.remote)}</span></td>
                    <td>${escHtml(c.status)}</td>
                </tr>
            `;
        });
        const table = `
            <div class="conn-summary">${res.connections.length} connection(s) &middot; PID ${escHtml(pidForConn)}</div>
            <table class="process-table">
                <thead><tr><th scope="col">Protocol</th><th scope="col">Local Address</th><th scope="col">Remote Address</th><th scope="col">Status</th></tr></thead>
                <tbody>${rows || '<tr><td colspan="4" class="loading-cell">No active connections.</td></tr>'}</tbody>
            </table>`;
        showModal(`Connections — ${res.name || ''}`, table);
    } catch (err) {
        showToast("Failed to fetch connections.");
    }
});

// ── Modal Logic ──
const modalOverlay = document.getElementById('modal-overlay');

function showModal(title, bodyHtml) {
    const titleEl = document.getElementById('modal-title');
    const bodyEl = document.getElementById('modal-body');
    if (titleEl) titleEl.textContent = title;
    if (bodyEl) bodyEl.innerHTML = bodyHtml;
    if (modalOverlay) modalOverlay.classList.remove('hidden');
    // Focus trap simple: focus close button
    const closeBtn = document.getElementById('modal-close');
    if (closeBtn) closeBtn.focus();
}

function hideModal() {
    if (modalOverlay) modalOverlay.classList.add('hidden');
}

document.getElementById('modal-close')?.addEventListener('click', hideModal);
modalOverlay?.addEventListener('click', (e) => {
    if (e.target === modalOverlay) hideModal();
});

// ── First-Run Welcome ──
function maybeShowWelcome() {
    const WELCOME_VERSION = '1.2';
    try {
        const seen = localStorage.getItem('flowguard_welcomed');
        if (seen === WELCOME_VERSION) return;
        localStorage.setItem('flowguard_welcomed', WELCOME_VERSION);
    } catch (e) {
        return;
    }
    const html = `
        <p style="font-size: 13.5px; color: var(--text-secondary);">A quick tour of what FlowGuard can do for you:</p>
        <div class="welcome-steps">
            <div class="welcome-step">
                <i class="fas fa-user-shield"></i>
                <div>
                    <div class="step-title">Run as Administrator</div>
                    <div class="step-desc">Administrator mode unlocks firewall blocking, lockdown and process control.</div>
                </div>
            </div>
            <div class="welcome-step">
                <i class="fas fa-shield-halved"></i>
                <div>
                    <div class="step-title">Cut an app's internet</div>
                    <div class="step-desc">Flip the Protection switch next to any application to block or allow it instantly.</div>
                </div>
            </div>
            <div class="welcome-step">
                <i class="fas fa-hand-paper"></i>
                <div>
                    <div class="step-title">Global Lockdown</div>
                    <div class="step-desc">The red sidebar button blocks ALL internet traffic until you turn it off.</div>
                </div>
            </div>
            <div class="welcome-step">
                <i class="fas fa-chart-column"></i>
                <div>
                    <div class="step-title">Track your data</div>
                    <div class="step-desc">Usage Stats shows a 30-day history with CSV export, and you can set a daily data cap alert in Preferences.</div>
                </div>
            </div>
            <div class="welcome-step">
                <i class="fas fa-network-wired"></i>
                <div>
                    <div class="step-title">Right-click for more</div>
                    <div class="step-desc">Right-click any process row to view its live connections, open its file location, or end the task. Click column headers to sort.</div>
                </div>
            </div>
        </div>
        <div class="modal-actions">
            <button class="btn btn-primary" onclick="hideModal()">Got it</button>
        </div>`;
    showModal('Welcome to FlowGuard', html);
}

