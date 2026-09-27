// Chart instance
let trafficChart;

// State
let lastStats = null;
let isAdmin = false;
let localProcesses = new Map(); // Store process state to avoid flickering
let isRefreshing = false;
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

// Escape a value for safe interpolation into HTML text/attributes
function escHtml(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

// Initialize
window.addEventListener('pywebviewready', async () => {
    attachProcessTableHandlers();
    attachSortHandlers();
    loadPreferences();
    setupNavigation();
    checkAdmin();
    checkLockdownStatus();
    initChart();
    startPolling();
    refreshProcesses();
    maybeShowWelcome();
    syncStartupPref();
    
    // Hook search bar input to filter processes list dynamically
    const searchInput = document.querySelector('.search-bar input');
    if (searchInput) {
        searchInput.addEventListener('input', renderProcesses);
    }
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
    if (recreateCharts) {
        if (trafficChart) {
            trafficChart.destroy();
            trafficChart = null;
        }
        if (usageChart) {
            usageChart.destroy();
            usageChart = null;
        }
        initChart();
        renderUsageChartFromCache();
    }
}

function getChartGridColor() {
    const v = getComputedStyle(document.body).getPropertyValue('--chart-grid').trim();
    return v || 'rgba(255, 255, 255, 0.05)';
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
            toggleFirewall(row.dataset.name, row.dataset.path, input.checked);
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
        rulesList.addEventListener('click', (e) => {
            const btn = e.target.closest('button[data-remove-rule]');
            if (!btn) return;
            const row = btn.closest('tr');
            if (!row) return;
            toggleFirewall(row.dataset.name, row.dataset.path, false);
            setTimeout(refreshFirewall, 1000);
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
            e.stopPropagation(); // Prevent parent triggers
            const pageId = link.getAttribute('data-page');
            
            // Update sidebar
            document.querySelectorAll('.nav-links li').forEach(l => l.classList.remove('active'));
            link.classList.add('active');

            // Update pages
            pages.forEach(p => p.classList.remove('active'));
            
            // Show specific page
            const targetPage = document.getElementById(pageId);
            if (targetPage) targetPage.classList.add('active');

            // Trigger specific refreshes based on page
            if (pageId === 'network') refreshNetwork();
            if (pageId === 'firewall') refreshFirewall();
            if (pageId === 'usage') refreshUsageSummary();
            if (pageId === 'optimizer') {
                scanTempFiles();
                refreshRunningProcesses();
            }
        });
    });
}

function toggleSettingsSubmenu(event) {
    const parent = document.getElementById('settings-parent');
    const submenu = document.getElementById('settings-submenu');
    
    parent.classList.toggle('open');
    submenu.classList.toggle('open');
}

async function checkAdmin() {
    try {
        isAdmin = await pywebview.api.is_admin();
        const badge = document.getElementById('admin-status');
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
        // Chart.js CDN unavailable (e.g. offline); keep the rest of the app working.
        console.warn("Chart.js not loaded - traffic chart disabled.");
        return;
    }
    const ctx = document.getElementById('trafficChart').getContext('2d');
    
    // Create gradient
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
            scales: {
                x: { display: false },
                y: {
                    beginAtZero: true,
                    grid: { color: getChartGridColor() },
                    ticks: { color: '#606060', font: { size: 10 } }
                }
            },
            plugins: {
                legend: { display: false }
            },
            animation: { duration: 0 } // No animation for real-time smoothness
        }
    });
}

let statsIntervalId = null;
let usageIntervalId = null;

function startPolling() {
    if (pollIntervalId) clearInterval(pollIntervalId);
    if (statsIntervalId) clearInterval(statsIntervalId);
    if (usageIntervalId) clearInterval(usageIntervalId);
    
    // Apply user's selected refresh rate to both stats and processes
    statsIntervalId = setInterval(updateStats, prefs.refreshRateMs);
    pollIntervalId = setInterval(refreshProcesses, prefs.refreshRateMs); 
    usageIntervalId = setInterval(refreshUsageSummary, 10000); // Update usage summary every 10s
}

function loadPreferences() {
    try {
        const stored = localStorage.getItem('flowguard_prefs');
        if (stored) {
            const parsed = JSON.parse(stored);
            prefs = { ...prefs, ...parsed }; // Merge with defaults
        }
        
        // Ensure valid values
        if (!prefs.refreshRateMs || isNaN(prefs.refreshRateMs)) {
            prefs.refreshRateMs = 2000;
        }

        // Update UI
        document.getElementById('pref-notifications').checked = prefs.notifications;
        document.getElementById('pref-refresh-rate').value = prefs.refreshRateMs / 1000;
        document.getElementById('pref-refresh-val').innerText = (prefs.refreshRateMs / 1000) + 's';
        document.getElementById('pref-startup').checked = prefs.startup;
        document.getElementById('pref-light-mode').checked = !!prefs.lightMode;
        document.getElementById('pref-large-text').checked = !!prefs.largeText;
        document.getElementById('pref-data-cap').value = prefs.dataCapGB || 0;
    } catch (e) {
        console.error("Failed to load preferences", e);
    }
    applyDisplayPrefs(false);
}

async function updatePreferences() {
    prefs.notifications = document.getElementById('pref-notifications').checked;
    
    let rateSec = parseInt(document.getElementById('pref-refresh-rate').value);
    if (isNaN(rateSec)) rateSec = 2;
    rateSec = Math.max(1, Math.min(rateSec, 10));
    prefs.refreshRateMs = rateSec * 1000;
    document.getElementById('pref-refresh-val').innerText = rateSec + 's';
    
    prefs.startup = document.getElementById('pref-startup').checked;

    const themeChanged = prefs.lightMode !== document.getElementById('pref-light-mode').checked;
    prefs.lightMode = document.getElementById('pref-light-mode').checked;
    prefs.largeText = document.getElementById('pref-large-text').checked;

    let capGB = parseFloat(document.getElementById('pref-data-cap').value);
    if (isNaN(capGB) || capGB < 0) capGB = 0;
    prefs.dataCapGB = Math.min(capGB, 9999);

    // Autostart is managed through the backend registry entry
    try {
        const res = await pywebview.api.set_startup(prefs.startup);
        if (!res || !res.success) {
            showToast(`Could not update startup setting: ${res ? res.error : 'backend unavailable'}`);
            prefs.startup = !(prefs.startup);
            document.getElementById('pref-startup').checked = prefs.startup;
        }
    } catch (e) {
        showToast('Could not update startup setting.');
        prefs.startup = !prefs.startup;
        document.getElementById('pref-startup').checked = prefs.startup;
    }

    localStorage.setItem('flowguard_prefs', JSON.stringify(prefs));
    
    applyDisplayPrefs(themeChanged);
    // Restart polling with new interval
    startPolling();
    
    showToast("Preferences saved.");
}

async function updateStats() {
    try {
        const stats = await pywebview.api.get_stats();
        
        if (lastStats && stats.timestamp > lastStats.timestamp) {
            const timeDiff = stats.timestamp - lastStats.timestamp;
            const upSpeed = (stats.bytes_sent - lastStats.bytes_sent) / timeDiff;
            const downSpeed = (stats.bytes_recv - lastStats.bytes_recv) / timeDiff;
            
            document.getElementById('total-upload').textContent = formatBytes(upSpeed) + '/s';
            document.getElementById('total-download').textContent = formatBytes(downSpeed) + '/s';
            
            updateChart(upSpeed, downSpeed);
        }
        
        lastStats = stats;
    } catch (e) {
        console.error("Failed to update stats", e);
    }
}

function updateChart(up, down) {
    if (!trafficChart) return;
    
    trafficChart.data.datasets[0].data.push(up / 1024); // KB
    trafficChart.data.datasets[0].data.shift();
    
    trafficChart.data.datasets[1].data.push(down / 1024); // KB
    trafficChart.data.datasets[1].data.shift();
    
    trafficChart.update();
}

// ── Column sorting ──
function attachSortHandlers() {
    document.querySelectorAll('th.sortable').forEach(th => {
        if (th.dataset.bound) return;
        th.dataset.bound = '1';
        th.addEventListener('click', () => {
            const tableId = th.closest('table').querySelector('tbody').id;
            const key = th.dataset.sort;
            const state = sortState[tableId] || (sortState[tableId] = { key: null, dir: 1 });
            if (state.key === key) {
                state.dir *= -1;
            } else {
                state.key = key;
                state.dir = 1;
            }
            th.closest('tr').querySelectorAll('th.sortable').forEach(h =>
                h.classList.remove('sorted-asc', 'sorted-desc'));
            th.classList.add(state.dir === 1 ? 'sorted-asc' : 'sorted-desc');
            renderProcesses();
        });
    });
}

function sortProcessList(list, tableId) {
    // Default: alphabetical
    list.sort((a, b) => a.name.localeCompare(b.name));
    const state = sortState[tableId];
    if (!state || !state.key) return;
    const dir = state.dir;
    list.sort((a, b) => {
        let va, vb;
        if (state.key === 'pid') {
            return (a.pid - b.pid) * dir;
        }
        if (state.key === 'net') {
            return ((a.net_bps || 0) - (b.net_bps || 0)) * dir;
        }
        va = a.name || '';
        vb = b.name || '';
        return va.localeCompare(vb) * dir;
    });
}

async function refreshProcesses() {
    if (isRefreshing) return;
    isRefreshing = true;
    try {
        const processes = await pywebview.api.get_processes();
        activeProcesses = processes;
        renderProcesses();
    } catch (e) {
        console.error("Failed to refresh processes", e);
    } finally {
        isRefreshing = false;
    }
}

function renderProcesses() {
    const userList = document.getElementById('user-process-list');
    const systemList = document.getElementById('system-process-list');
    const searchInput = document.querySelector('.search-bar input');
    const query = searchInput ? searchInput.value.toLowerCase().trim() : '';

    // Sort + filter based on current state
    const filtered = activeProcesses.filter(p => 
        p.name.toLowerCase().includes(query) || 
        (p.path || '').toLowerCase().includes(query)
    );

    // Split into User and System processes
    const userProcs = filtered.filter(p => !p.is_system);
    const systemProcs = filtered.filter(p => p.is_system);
    sortProcessList(userProcs, 'user-process-list');
    sortProcessList(systemProcs, 'system-process-list');

    // Store current scroll position to prevent reset jump on updates
    const mainContent = document.querySelector('.main-content');
    const scrollTop = mainContent.scrollTop;

    // Render helper function
    const buildHtml = (procs) => {
        let html = '';
        procs.forEach(p => {
            // Merge with local state to prevent checkbox state flickering on fetch
            const key = p.path;
            if (localProcesses.has(key)) {
                p.blocked = localProcesses.get(key).blocked;
            } else {
                localProcesses.set(key, { blocked: p.blocked });
            }

            // Alert on newly discovered app
            if (p.is_new) {
                showToast(`New App Detected: ${p.name}`);
            }

            const pathDisplay = escHtml((p.path || '').substring(0, 50)) + ((p.path || '').length > 50 ? '...' : '');
            const traffic = formatBytes(p.net_bps || 0) + '/s';
            const trafficActive = (p.net_bps || 0) > 0;

            html += `
                <tr data-name="${escHtml(p.name)}" data-path="${escHtml(p.path || '')}" data-pid="${escHtml(p.pid)}">
                    <td>
                        <div class="app-info">
                            <div>
                                <span class="app-name">${escHtml(p.name)}</span>
                                <span class="app-path" title="${escHtml(p.path)}">${pathDisplay}</span>
                            </div>
                        </div>
                    </td>
                    <td><span style="color: #606060">${escHtml(p.pid)}</span></td>
                    <td><span class="status-active">Active</span></td>
                    <td><span style="font-family: 'Outfit'; font-weight: 600; color: ${trafficActive ? 'var(--accent-cyan)' : '#606060'};">${traffic}</span></td>
                    <td>
                        <label class="switch">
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
    
    // Restore scroll position
    requestAnimationFrame(() => {
        mainContent.scrollTop = scrollTop;
    });
}

async function refreshNetwork() {
    const list = document.getElementById('network-list');
    list.innerHTML = '<tr><td colspan="3" class="loading-cell">Scanning network...</td></tr>';
    
    try {
        const devices = await pywebview.api.get_network_devices();
        let html = '';
        devices.forEach(d => {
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
    
    try {
        const rules = await pywebview.api.get_firewall_rules();
        let html = '';
        rules.forEach(r => {
            html += `
                <tr data-name="${escHtml(r.app)}" data-path="${escHtml(r.path)}">
                    <td><strong>${escHtml(r.name)}</strong></td>
                    <td><span class="app-path" title="${escHtml(r.path)}">${escHtml(r.path)}</span></td>
                    <td><span style="color: var(--danger);"><i class="fas fa-ban"></i> Blocked</span></td>
                    <td>
                        <button class="btn btn-secondary" style="padding: 5px 10px;" data-remove-rule>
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
        renderUsageChart(history);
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
    if (typeof Chart === 'undefined' || !history || !history.length) return;
    const canvas = document.getElementById('usageChart');
    if (!canvas) return;

    const labels = history.map(h => h.date.slice(5)); // MM-DD
    const recvMB = history.map(h => +(h.recv / 1048576).toFixed(2));
    const sentMB = history.map(h => +(h.sent / 1048576).toFixed(2));
    const gridColor = getChartGridColor();

    if (usageChart) {
        usageChart.data.labels = labels;
        usageChart.data.datasets[0].data = recvMB;
        usageChart.data.datasets[1].data = sentMB;
        usageChart.options.scales.y.grid.color = gridColor;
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
            scales: {
                x: { grid: { display: false }, ticks: { color: '#606060', font: { size: 9 } } },
                y: {
                    beginAtZero: true,
                    grid: { color: gridColor },
                    ticks: { color: '#606060', font: { size: 10 } },
                    title: { display: true, text: 'MB', color: '#606060', font: { size: 10 } }
                }
            },
            plugins: {
                legend: { labels: { color: '#a0a0a0', boxWidth: 12 } },
                tooltip: { intersect: false, mode: 'index' }
            }
        }
    });
}

function checkDataCap(todayTotals) {
    const capGB = Number(prefs.dataCapGB) || 0;
    if (!capGB || !todayTotals) return;
    const usedBytes = (todayTotals.sent || 0) + (todayTotals.recv || 0);
    const usedGB = usedBytes / 1073741824;
    let stage = null; // 'reached' | 'near'
    if (usedGB >= capGB) stage = 'reached';
    else if (usedGB >= capGB * 0.9) stage = 'near';
    if (!stage) return;

    // Warn once per day per stage
    const todayKey = new Date().toISOString().slice(0, 10);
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
    
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Testing...';
    resultEl.className = 'tool-result';
    resultEl.textContent = 'Measuring...';
    
    try {
        const res = await pywebview.api.speed_test();
        if (res.success) {
            resultEl.innerHTML = `${res.mbps} Mbps<small>${res.mb} MB in ${res.seconds}s</small>`;
            showToast(`Download speed: ${res.mbps} Mbps`);
        } else {
            resultEl.className = 'tool-result err';
            resultEl.textContent = res.error;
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
            resultEl.innerHTML =
                `${res.avg_ms} ms avg<small>min ${res.min_ms} / max ${res.max_ms} ms &middot; ${res.loss_pct}% loss</small>`;
        } else {
            resultEl.className = 'tool-result err';
            resultEl.textContent = res.error;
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
    if (isLocked) {
        btn.classList.add('locked');
        btn.innerHTML = '<i class="fas fa-unlock"></i> <span>Disable Lockdown</span>';
    } else {
        btn.classList.remove('locked');
        btn.innerHTML = '<i class="fas fa-hand-paper"></i> <span>Enable Lockdown</span>';
    }
}

async function toggleFirewall(name, path, block) {
    if (!isAdmin) {
        showToast("Administrator privileges required for firewall control.");
        refreshProcesses();
        return;
    }
    
    // Update local state immediately to prevent refresh from resetting the slider
    localProcesses.set(path, { blocked: block });
    
    try {
        const result = await pywebview.api.toggle_firewall(name, path, block);
        if (result.success) {
            showToast(`${name} has been ${block ? 'blocked' : 'unblocked'}.`);
        } else {
            showToast(`Error: ${result.error}`);
            // Revert local state on error
            localProcesses.set(path, { blocked: !block });
            refreshProcesses();
        }
    } catch (e) {
        showToast(`Failed to communicate with backend.`);
        localProcesses.set(path, { blocked: !block });
        refreshProcesses();
    }
}

function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

let toastTimeoutId = null;
function showToast(message) {
    if (!prefs.notifications) return;
    const toast = document.getElementById('toast');
    toast.textContent = message;
    toast.classList.add('show');
    if (toastTimeoutId) clearTimeout(toastTimeoutId);
    toastTimeoutId = setTimeout(() => {
        toast.classList.remove('show');
        toastTimeoutId = null;
    }, 3000);
}

// ── System Optimizer State & Logic ──
// Poll running processes
let runningProcessesList = [];

async function scanTempFiles() {
    const listContainer = document.getElementById('cleaner-list');
    listContainer.innerHTML = `
        <div class="loading-cell" style="padding: 40px !important; text-align: center; background: linear-gradient(135deg, rgba(0, 245, 155, 0.05), rgba(0, 242, 255, 0.05)); border-radius: 16px; border: 1px solid rgba(0, 245, 155, 0.15);">
            <div style="font-size: 38px; color: var(--success); margin-bottom: 20px; text-shadow: 0 0 20px rgba(0, 245, 155, 0.5);">
                <i class="fas fa-radar fa-spin"></i>
            </div>
            <div style="font-size: 18px; font-weight: 700; color: var(--text-primary); letter-spacing: 0.5px; margin-bottom: 8px;">
                Scanning System for Temporary Files...
            </div>
            <div style="font-size: 13px; color: var(--text-muted);">
                Analyzing browser caches, temporary folders, and system junk.
            </div>
        </div>
    `;
    
    try {
        tempFilesCategories = await pywebview.api.scan_temp_files();
        renderTempFiles();
    } catch (e) {
        listContainer.innerHTML = '<div class="loading-cell" style="color: var(--danger); padding: 25px !important;">Failed to scan temporary files.</div>';
    }
}

// Browser category icons live in the brands (fab) Font Awesome set
function iconBrand(id) {
    return /chrome|firefox|edge/i.test(String(id)) ? 'fab' : 'fas';
}

function renderTempFiles() {
    const listContainer = document.getElementById('cleaner-list');
    
    if (tempFilesCategories.length === 0) {
        listContainer.innerHTML = '<div class="loading-cell" style="padding: 25px !important;">System is already clean! No temporary files found.</div>';
        document.getElementById('estimated-clean-size').textContent = '0 B';
        document.getElementById('btn-clean').disabled = true;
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
            prefetch: 'fa-rocket',
            recent_files: 'fa-history',
            recycle_bin: 'fa-trash'
        };
        const icon = iconMap[cat.id] || 'fa-file-alt';
        
        html += `
            <div class="cleaner-item">
                <div class="cleaner-item-left">
                    <label class="checkbox-container">
                        <input type="checkbox" id="chk-${cat.id}" ${cat.checked ? 'checked' : ''} onchange="toggleCategorySelection('${cat.id}', this.checked)">
                        <span class="checkbox-checkmark"></span>
                    </label>
                    <div class="cleaner-item-info">
                        <span class="cleaner-item-name"><i class="${iconBrand(cat.id)} ${icon}" style="margin-right: 8px;"></i>${escHtml(cat.name)}</span>
                        <span class="cleaner-item-details">${escHtml(cat.file_count)} files found</span>
                    </div>
                </div>
                <span class="cleaner-item-size">${formatBytes(cat.size_bytes)}</span>
            </div>
        `;
    });
    
    listContainer.innerHTML = html;
    updateEstimatedCleanSize();
}

function toggleCategorySelection(catId, checked) {
    const cat = tempFilesCategories.find(c => c.id === catId);
    if (cat) {
        cat.checked = checked;
    }
    updateEstimatedCleanSize();
}

function updateEstimatedCleanSize() {
    let totalSize = 0;
    let anyChecked = false;
    
    tempFilesCategories.forEach(cat => {
        if (cat.checked) {
            totalSize += cat.size_bytes;
            anyChecked = true;
        }
    });
    
    document.getElementById('estimated-clean-size').textContent = formatBytes(totalSize);
    document.getElementById('btn-clean').disabled = !anyChecked;
}

async function cleanTempFiles() {
    const selectedIds = tempFilesCategories.filter(cat => cat.checked).map(cat => cat.id);
    if (selectedIds.length === 0) return;
    
    const btnClean = document.getElementById('btn-clean');
    const originalHtml = btnClean.innerHTML;
    btnClean.disabled = true;
    btnClean.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Cleaning...';
    
    try {
        const result = await pywebview.api.clean_temp_files(selectedIds);
        if (result.success) {
            showToast(`Freed ${formatBytes(result.freed_bytes)}! Cleaned ${result.deleted_files} files.`);
            scanTempFiles();
        } else {
            showToast('Failed to clean some files.');
        }
    } catch (e) {
        showToast('Error communicating with optimizer backend.');
    } finally {
        btnClean.innerHTML = originalHtml;
        btnClean.disabled = false;
    }
}

async function refreshRunningProcesses() {
    const list = document.getElementById('running-procs-list');
    list.innerHTML = '<tr><td colspan="3" class="loading-cell"><i class="fas fa-spinner fa-spin"></i> Fetching active memory map...</td></tr>';
    
    try {
        runningProcessesList = await pywebview.api.get_running_processes();
        renderRunningProcesses();
    } catch (e) {
        list.innerHTML = '<tr><td colspan="3" class="loading-cell" style="color: var(--danger);">Failed to load processes.</td></tr>';
    }
}

function renderRunningProcesses() {
    const list = document.getElementById('running-procs-list');
    const queryInput = document.getElementById('proc-search');
    const query = queryInput ? queryInput.value.toLowerCase().trim() : '';
    
    const filtered = runningProcessesList.filter(p => 
        p.name.toLowerCase().includes(query) || 
        p.pid.toString().includes(query)
    );
    
    if (filtered.length === 0) {
        list.innerHTML = '<tr><td colspan="3" class="loading-cell">No matching processes found.</td></tr>';
        return;
    }
    
    let html = '';
    filtered.forEach(p => {
        // Classify RAM severity
        let ramClass = 'low';
        if (p.memory_mb > 500) {
            ramClass = 'high';
        } else if (p.memory_mb > 150) {
            ramClass = 'medium';
        }
        
        const isSystemProcess = p.is_system;
        
        html += `
            <tr data-path="${escHtml(p.path || '')}" data-pid="${escHtml(p.pid)}">
                <td>
                    <div class="app-info">
                        <div>
                            <span class="app-name">${escHtml(p.name)} ${isSystemProcess ? '<i class="fas fa-lock" style="font-size: 10px; color: var(--text-muted); margin-left: 5px;" title="Protected System Process"></i>' : ''}</span>
                            <span class="app-path" title="${escHtml(p.path || 'N/A')}">${p.path ? escHtml(p.path.substring(0, 50)) + (p.path.length > 50 ? '...' : '') : 'System Process'}</span>
                        </div>
                    </div>
                </td>
                <td><span style="color: #606060">${escHtml(p.pid)}</span></td>
                <td><span class="memory-badge ${ramClass}">${escHtml(p.memory_mb)} MB</span></td>
            </tr>
        `;
    });
    
    list.innerHTML = html;
}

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

    // Reset End Task confirmation state each time the menu opens
    endTaskArmed = false;
    if (endTaskArmTimer) clearTimeout(endTaskArmTimer);
    const endLabel = document.getElementById('ctx-end-task-label');
    if (endLabel) endLabel.textContent = 'End Task';
    const endItem = document.getElementById('ctx-end-task');
    if (endItem) endItem.style.display = activeContextPid ? 'flex' : 'none';
    const connItem = document.getElementById('ctx-view-connections');
    if (connItem) connItem.style.display = activeContextPid ? 'flex' : 'none';
    
    contextMenu.style.display = 'block';
    
    // Prevent menu from going off-screen
    let x = e.pageX;
    let y = e.pageY;
    
    if (x + contextMenu.offsetWidth > window.innerWidth) {
        x -= contextMenu.offsetWidth;
    }
    if (y + contextMenu.offsetHeight > window.innerHeight) {
        y -= contextMenu.offsetHeight;
    }
    
    contextMenu.style.left = x + 'px';
    contextMenu.style.top = y + 'px';
}

function hideContextMenu() {
    if (contextMenu.style.display === 'block') {
        contextMenu.style.display = 'none';
        activeContextPath = null;
        activeContextPid = null;
        endTaskArmed = false;
        const endLabel = document.getElementById('ctx-end-task-label');
        if (endLabel) endLabel.textContent = 'End Task';
    }
}

document.addEventListener('click', hideContextMenu);

document.getElementById('ctx-open-location')?.addEventListener('click', async () => {
    if (activeContextPath) {
        try {
            const res = await pywebview.api.open_file_location(activeContextPath);
            if (!res.success) {
                showToast("Failed to open location: " + res.error);
            }
        } catch (err) {
            console.error(err);
        }
    }
});

document.getElementById('ctx-end-task')?.addEventListener('click', async () => {
    if (!activeContextPid) return;
    if (!endTaskArmed) {
        // Two-step confirmation to avoid accidental kills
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
    hideContextMenu();
    try {
        const res = await pywebview.api.kill_process(activeContextPid);
        showToast(res.success ? "Process ended." : `Error: ${res.error}`);
        refreshProcesses();
        refreshRunningProcesses();
    } catch (err) {
        showToast("Failed to end process.");
    }
});

document.getElementById('ctx-view-connections')?.addEventListener('click', async () => {
    if (!activeContextPid) return;
    try {
        const res = await pywebview.api.get_process_connections(activeContextPid);
        hideContextMenu();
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
            <div class="conn-summary">${res.connections.length} connection(s) &middot; PID ${escHtml(activeContextPid)}</div>
            <table class="process-table">
                <thead><tr><th>Protocol</th><th>Local Address</th><th>Remote Address</th><th>Status</th></tr></thead>
                <tbody>${rows || '<tr><td colspan="4" class="loading-cell">No active connections.</td></tr>'}</tbody>
            </table>`;
        showModal(`Connections — ${res.name}`, table);
    } catch (err) {
        showToast("Failed to fetch connections.");
    }
});

// ── Modal Logic ──
const modalOverlay = document.getElementById('modal-overlay');

function showModal(title, bodyHtml) {
    document.getElementById('modal-title').textContent = title;
    document.getElementById('modal-body').innerHTML = bodyHtml;
    modalOverlay.classList.remove('hidden');
}

function hideModal() {
    modalOverlay.classList.add('hidden');
}

document.getElementById('modal-close')?.addEventListener('click', hideModal);
modalOverlay?.addEventListener('click', (e) => {
    if (e.target === modalOverlay) hideModal();
});
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') hideModal();
});

// ── First-Run Welcome ──
function maybeShowWelcome() {
    try {
        if (localStorage.getItem('flowguard_welcomed')) return;
        localStorage.setItem('flowguard_welcomed', '1');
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


