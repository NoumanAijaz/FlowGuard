const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const script = fs.readFileSync(path.join(__dirname, '..', 'script.js'), 'utf8');

const indexHtml = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');

function makeClassList(initial = []) {
    const classes = new Set(initial);
    return {
        add: (...vals) => vals.forEach(v => classes.add(v)),
        remove: (...vals) => vals.forEach(v => classes.delete(v)),
        toggle: (v, force) => {
            if (force === undefined) {
                if (classes.has(v)) { classes.delete(v); return false; }
                classes.add(v); return true;
            }
            if (force) classes.add(v); else classes.delete(v);
            return !!force;
        },
        contains: v => classes.has(v),
        values: () => [...classes]
    };
}

function makeElement(overrides = {}) {
    const listeners = {};
    const attrs = {};
    const el = {
        listeners,
        attrs,
        dataset: {},
        style: {},
        classList: makeClassList(overrides.initialClasses || []),
        addEventListener(type, fn) {
            (listeners[type] ||= []).push(fn);
        },
        async dispatch(type, event = {}) {
            const evt = {
                target: el,
                currentTarget: el,
                preventDefault() {},
                stopPropagation() {},
                ...event
            };
            for (const fn of (listeners[type] || [])) {
                await fn(evt);
            }
        },
        setAttribute(k, v) { attrs[k] = String(v); },
        getAttribute(k) { return Object.hasOwn(attrs, k) ? attrs[k] : null; },
        removeAttribute(k) { delete attrs[k]; },
        querySelector() { return null; },
        querySelectorAll() { return []; },
        closest() { return null; },
        ...overrides
    };
    return el;
}

function loadScript(api = {}, elements = {}, opts = {}) {
    const pywebview = { api };
    const docListeners = {};
    const body = makeElement();
    const document = {
        hidden: false,
        readyState: opts.readyState || 'complete',
        body,
        addEventListener(type, fn) { (docListeners[type] ||= []).push(fn); },
        getElementById(id) { return elements[id]; },
        querySelector(sel) { return opts.querySelector ? opts.querySelector(sel) : null; },
        querySelectorAll(sel) { return opts.querySelectorAll ? opts.querySelectorAll(sel) : []; }
    };
    const context = vm.createContext({
        console,
        setTimeout,
        clearTimeout,
        setInterval,
        clearInterval,
        pywebview,
        localStorage: opts.localStorage,
        window: { pywebview, innerWidth: 1280, innerHeight: 800, addEventListener() {} },
        document,
        ...(opts.globals || {})
    });
    vm.runInContext(script, context);
    return code => vm.runInContext(code, context);
}

test('external firewall events refresh the lockdown button', async () => {
    const classes = new Set();
    const button = {
        classList: {
            add: value => classes.add(value),
            remove: value => classes.delete(value)
        },
        setAttribute() {}
    };
    const run = loadScript({ is_lockdown_active: async () => true }, { 'lockdown-btn': button });
    run('refreshProcesses = async () => {}; window.FlowGuard.onFirewallChanged();');
    await new Promise(resolve => setImmediate(resolve));
    assert.ok(classes.has('locked'));
});

test('older lockdown status responses cannot overwrite newer ones', async () => {
    const resolve = [];
    const classes = new Set();
    const button = {
        classList: {
            add: value => classes.add(value),
            remove: value => classes.delete(value)
        },
        setAttribute() {}
    };
    const api = { is_lockdown_active: () => new Promise(done => resolve.push(done)) };
    const run = loadScript(api, { 'lockdown-btn': button });
    const old = run('checkLockdownStatus()');
    const latest = run('checkLockdownStatus()');
    resolve[1](true);
    await latest;
    resolve[0](false);
    await old;
    assert.ok(classes.has('locked'));
});

test('one executable can have only one pending firewall change', async () => {
    let finish;
    let calls = 0;
    const userList = {};
    const api = {
        toggle_firewall() {
            calls++;
            return new Promise(resolve => { finish = resolve; });
        }
    };
    const run = loadScript(api, { 'user-process-list': userList, 'system-process-list': {} });
    run(`
        isAdmin = true;
        refreshProcesses = async () => {};
        activeProcesses = [
            { name: 'Example.exe', path: 'Example.exe', pid: 1, blocked: false },
            { name: 'EXAMPLE.EXE', path: 'EXAMPLE.EXE', pid: 2, blocked: false }
        ];
    `);
    const pending = run("toggleFirewall('Example.exe', 'Example.exe', true, 1)");
    const pendingControls = (userList.innerHTML.match(/<input[^>]*disabled[^>]*>/g) || []).length;
    run("toggleFirewall('EXAMPLE.EXE', 'EXAMPLE.EXE', false, 2)");
    finish({ success: false, error: 'failed' });
    run('renderProcesses()');
    assert.equal(calls, 1);
    await pending;
    assert.equal(pendingControls, 2);
    run('renderProcesses()');
    assert.equal((userList.innerHTML.match(/<input[^>]*checked[^>]*>/g) || []).length, 0);
});

test('failed cleanup scan clears the displayed selection and disables cleaning', async () => {
    const clean = {};
    const api = { scan_temp_files: async () => { throw Error('scan failed'); } };
    const run = loadScript(api, { 'cleaner-list': {}, 'btn-clean': clean });
    run("tempFilesCategories = [{ id: 'temp', checked: true, paths: [] }]");
    await run('scanTempFiles()');
    assert.equal(clean.disabled, true);
    assert.equal(run('tempFilesCategories.length'), 0);
});

test('sub-byte rates remain visible in bytes per second', () => {
    const run = loadScript();
    assert.equal(run('formatBytes(0.5)'), '0.5 B');
    assert.equal(run('formatBytes(0)'), '0 B');
    assert.equal(run('formatBytes(1024)'), '1 KB');
});

test('index.html and script.js enforce CSP and contain zero inline event attributes', () => {
    const cspMatch = indexHtml.match(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i);
    assert.ok(cspMatch, 'Missing CSP meta tag in index.html');
    const csp = cspMatch[1];
    assert.ok(csp.includes("default-src 'none'"));
    assert.ok(csp.includes("script-src 'self' 'unsafe-eval'"));
    assert.ok(csp.includes("style-src 'self'"));
    assert.ok(csp.includes("connect-src 'none'"));
    assert.ok(csp.includes("object-src 'none'"));
    assert.ok(csp.includes("base-uri 'none'"));
    assert.ok(csp.includes("form-action 'none'"));

    assert.equal(/\son[a-z]+\s*=/i.test(indexHtml), false, 'Found inline on* handler in index.html');
    assert.equal(/\son[a-z]+\s*=/i.test(script), false, 'Found inline on* handler in script.js');
    assert.equal(/\sstyle\s*=/i.test(indexHtml), false, 'Found inline style attribute in index.html');
    assert.equal(/\sstyle\s*=/i.test(script), false, 'Found inline style attribute in script.js');
});

test('attachStaticHandlers deduplicates listeners via bindOnce and handles mock elements', async () => {
    const refreshBtn = makeElement();
    const lockdownBtn = makeElement();
    const rateInput = makeElement({ value: '5' });
    const rateVal = makeElement();
    const mockWithoutListener = {};
    let refreshed = 0;

    const elements = {
        'btn-refresh-processes': refreshBtn,
        'lockdown-btn': lockdownBtn,
        'pref-refresh-rate': rateInput,
        'pref-refresh-val': rateVal,
        'btn-refresh-firewall': mockWithoutListener
    };
    const run = loadScript({ get_processes: async () => { refreshed++; return []; } }, elements);
    run('attachStaticHandlers(); attachStaticHandlers();');

    assert.equal(refreshBtn.listeners.click.length, 1);
    assert.equal(lockdownBtn.listeners.click.length, 1);
    assert.equal(rateInput.listeners.change.length, 1);
    assert.equal(rateInput.listeners.input.length, 1);

    await refreshBtn.dispatch('click');
    assert.equal(refreshed, 1);

    await rateInput.dispatch('input', { target: { value: '7' } });
    assert.equal(rateInput.attrs['aria-valuetext'], '7 seconds');
    assert.equal(rateVal.textContent, '7s');
});

test('loadPreferences prioritizes backend prefs, clamps bounds, and clears corrupt localStorage', async () => {
    const store = new Map([['flowguard_prefs', JSON.stringify({ refreshRateMs: 9000, lightMode: false })]]);
    const localStorageMock = {
        getItem: k => (store.has(k) ? store.get(k) : null),
        setItem: (k, v) => store.set(k, String(v)),
        removeItem: k => store.delete(k)
    };
    const rateEl = makeElement({ value: '2' });
    const rateVal = makeElement();
    const capEl = makeElement({ value: '0' });
    const lightEl = makeElement({ checked: false });
    const api = {
        get_prefs: async () => ({
            notifications: '0',
            lightMode: '1',
            refreshRateMs: '50000',
            dataCapGB: '-12',
            welcomeVersion: 'v1.2.34567890123456789'
        })
    };
    const elements = {
        'pref-refresh-rate': rateEl,
        'pref-refresh-val': rateVal,
        'pref-data-cap': capEl,
        'pref-light-mode': lightEl
    };
    const run = loadScript(api, elements, {
        localStorage: localStorageMock,
        globals: { getComputedStyle: () => ({ getPropertyValue: () => '' }) }
    });
    await run('loadPreferences()');

    assert.equal(run('prefs.notifications'), false);
    assert.equal(run('prefs.lightMode'), true);
    assert.equal(run('prefs.refreshRateMs'), 10000);
    assert.equal(run('prefs.dataCapGB'), 0);
    assert.equal(run('prefs.welcomeVersion').length, 16);
    assert.equal(rateEl.attrs['aria-valuetext'], '10 seconds');
    assert.equal(rateVal.textContent, '10s');
    assert.equal(JSON.parse(store.get('flowguard_prefs')).refreshRateMs, 10000);

    // Corrupt localStorage fallback when backend returns empty object
    store.set('flowguard_prefs', '["not-an-object"]');
    const runCorrupt = loadScript(
        { get_prefs: async () => ({}) },
        elements,
        { localStorage: localStorageMock, globals: { getComputedStyle: () => ({ getPropertyValue: () => '' }) } }
    );
    await runCorrupt('loadPreferences()');
    assert.equal(store.has('flowguard_prefs'), false);
    assert.equal(runCorrupt('prefs.refreshRateMs'), 2000);

    // Prototype pollution key ignored by sanitizePrefs
    const clean = runCorrupt('sanitizePrefs(JSON.parse(\'{"__proto__":{"polluted":true},"dataCapGB":"NaN"}\'))');
    assert.equal(clean.polluted, undefined);
    assert.equal(clean.dataCapGB, 0);
});

test('showToast suppresses passive notifications when disabled unless forced', () => {
    const toast = makeElement();
    const run = loadScript({}, { toast });
    run('prefs.notifications = false;');

    run("showToast('New App Detected: test.exe')");
    assert.equal(toast.classList.contains('show'), false);

    run("showToast('Error: permission denied', { force: true })");
    assert.equal(toast.classList.contains('show'), true);
    assert.equal(toast.textContent, 'Error: permission denied');
    run('if (toastTimeoutId) clearTimeout(toastTimeoutId);');
});

test('process rendering and kill_process include escaped name and create_time', async () => {
    const userList = makeElement();
    const sysList = makeElement();
    const runningList = makeElement();
    const modalOverlay = makeElement({ initialClasses: ['hidden'] });
    const modalTitle = makeElement();
    const modalBody = makeElement();
    const confirmBtn = makeElement();
    const toast = makeElement();
    const searchInput = makeElement({ value: 'evil' });
    const killCalls = [];
    const api = {
        kill_process: async (pid, name, ct) => {
            killCalls.push({ pid, name, ct });
            return { success: true };
        }
    };
    const elements = {
        'user-process-list': userList,
        'system-process-list': sysList,
        'running-procs-list': runningList,
        'modal-overlay': modalOverlay,
        'modal-title': modalTitle,
        'modal-body': modalBody,
        'confirm-end-task-btn': confirmBtn,
        'dashboard-process-search': searchInput,
        toast
    };
    const run = loadScript(api, elements);
    run(`
        refreshRunningProcesses = async () => {};
        refreshProcesses = async () => {};
        activeProcesses = [
            { name: '<evil>.exe', path: 'C:\\\\evil.exe', pid: 101, create_time: 1234.5, is_system: false, blocked: false },
            { name: 'benign.exe', path: 'C:\\\\benign.exe', pid: 202, create_time: 5678.0, is_system: false, blocked: false }
        ];
        runningProcessesList = activeProcesses;
        renderProcesses();
        renderRunningProcesses();
    `);

    // #dashboard-process-search filtered out benign.exe
    assert.ok(userList.innerHTML.includes('data-name="&lt;evil&gt;.exe"'));
    assert.ok(userList.innerHTML.includes('data-create-time="1234.5"'));
    assert.equal(userList.innerHTML.includes('benign.exe'), false);
    assert.ok(runningList.innerHTML.includes('data-name="&lt;evil&gt;.exe"'));
    assert.ok(runningList.innerHTML.includes('data-create-time="1234.5"'));

    run('confirmEndTask(101)');
    await confirmBtn.dispatch('click');
    assert.deepEqual(killCalls, [{ pid: 101, name: '<evil>.exe', ct: 1234.5 }]);
    run('if (toastTimeoutId) clearTimeout(toastTimeoutId);');
});

test('cleaner markup avoids nested interactive roles and guards prototype icon keys', async () => {
    const cleanerList = makeElement();
    const estSize = makeElement();
    const estCount = makeElement();
    const btnClean = makeElement();
    const btnSelectAll = makeElement();
    const elements = {
        'cleaner-list': cleanerList,
        'estimated-clean-size': estSize,
        'estimated-clean-count': estCount,
        'btn-clean': btnClean,
        'btn-select-all': btnSelectAll
    };
    const run = loadScript({}, elements);
    run(`
        tempFilesCategories = [
            { id: 'user_temp', name: 'User Temp', size_bytes: 2048, file_count: 2, checked: true },
            { id: 'constructor', name: 'Weird Category', size_bytes: 512, file_count: 1, checked: false }
        ];
        renderTempFiles();
    `);

    assert.equal(cleanerList.innerHTML.includes('role="checkbox"'), false);
    assert.equal(cleanerList.innerHTML.includes('aria-checked='), false);
    assert.equal(cleanerList.innerHTML.includes('tabindex="-1"'), false);
    assert.ok(cleanerList.innerHTML.includes('fa-file-alt'), 'Prototype key must fall back to fa-file-alt');

    const box = makeElement({ checked: false });
    const row = makeElement({
        dataset: { cat: 'user_temp' },
        querySelector: () => box
    });
    cleanerList.querySelectorAll = () => [row];
    await cleanerList.dispatch('click', {
        target: makeElement({
            closest: sel => (sel === '.cleaner-item' ? row : null)
        })
    });
    assert.equal(box.checked, true);
    assert.equal(row.classList.contains('selected'), true);
});

test('firewall health banners escape HTML warnings and surface during lockdown', async () => {
    const dashBanner = makeElement({ initialClasses: ['hidden'] });
    const fwBanner = makeElement({ initialClasses: ['hidden'] });
    const lockdownBtn = makeElement();
    const toast = makeElement();
    const api = {
        toggle_lockdown: async () => ({
            success: true,
            lockdown: true,
            warnings: ['<img src=x onerror=alert(1)>', 'Public profile disabled']
        }),
        is_lockdown_active: async () => true
    };
    const run = loadScript(api, {
        'dashboard-firewall-warnings': dashBanner,
        'firewall-health-warnings': fwBanner,
        'lockdown-btn': lockdownBtn,
        toast
    });
    run('isAdmin = true; prefs.notifications = false;');
    await run('toggleLockdown()');

    assert.equal(dashBanner.classList.contains('hidden'), false);
    assert.equal(fwBanner.classList.contains('hidden'), false);
    assert.ok(dashBanner.innerHTML.includes('&lt;img src=x onerror=alert(1)&gt;'));
    assert.equal(dashBanner.innerHTML.includes('<img'), false);
    assert.equal(toast.classList.contains('show'), true);

    run('renderFirewallWarnings([])');
    assert.equal(dashBanner.classList.contains('hidden'), true);
    assert.equal(dashBanner.innerHTML, '');
    run('if (toastTimeoutId) clearTimeout(toastTimeoutId);');
});

test('escapeSelector escapes special characters without CSS.escape', () => {
    const run = loadScript();
    const escaped = run("escapeSelector('C:\\\\Program Files\\\\App (1).exe')");
    assert.ok(escaped.includes('\\ '));
    assert.ok(escaped.includes('\\('));
});

test('showToast sets semantic dataset.type and forces errors when alerts are disabled', () => {
    const toast = makeElement();
    const run = loadScript({}, { toast });
    run('prefs.notifications = false;');
    run("showToast('Background alert', { type: 'info' })");
    assert.equal(toast.classList.contains('show'), false);

    run("showToast('Critical error', { type: 'error' })");
    assert.equal(toast.classList.contains('show'), true);
    assert.equal(toast.textContent, 'Critical error');
    assert.equal(toast.dataset.type, 'error');

    toast.classList.remove('show');
    run("showToast('Settings saved', { type: 'success', force: true })");
    assert.equal(toast.classList.contains('show'), true);
    assert.equal(toast.textContent, 'Settings saved');
    assert.equal(toast.dataset.type, 'success');
    run('if (toastTimeoutId) clearTimeout(toastTimeoutId);');
});

test('updateUsageCapBar updates percentage and hides when cap is disabled', () => {
    const card = makeElement();
    const fill = makeElement();
    const meta = makeElement();
    const track = makeElement();
    const run = loadScript({}, {
        'usage-cap-card': card,
        'usage-cap-bar-fill': fill,
        'usage-cap-meta': meta,
        'usage-cap-bar-track': track
    });
    run('prefs.dataCapGB = 0; updateUsageCapBar({ sent: 100, recv: 100 });');
    assert.equal(card.classList.contains('hidden'), true);

    run('prefs.dataCapGB = 1; updateUsageCapBar({ sent: 0, recv: 1.5 * 1073741824 });');
    assert.equal(card.classList.contains('hidden'), false);
    assert.equal(fill.style.width, '100%');
    assert.equal(fill.classList.contains('danger'), true);
    assert.equal(track.attrs['aria-valuenow'], '100');
});

test('toggleLockdown prompts CSP-safe confirmation modal when enabling and disables immediately', async () => {
    const toggleCalls = [];
    const btn = makeElement({ disabled: false });
    const modalOverlay = makeElement({ initialClasses: ['hidden'] });
    const modalTitle = makeElement();
    const modalBody = makeElement();
    const confirmBtn = makeElement();
    const api = {
        is_lockdown_active: async () => false,
        toggle_lockdown: async (enable) => {
            toggleCalls.push(enable);
            return { success: true, lockdown: enable };
        }
    };
    const run = loadScript(api, {
        'lockdown-btn': btn,
        'modal-overlay': modalOverlay,
        'modal-title': modalTitle,
        'modal-body': modalBody,
        'confirm-lockdown-btn': confirmBtn
    });
    run('isAdmin = true;');
    await run('toggleLockdown()');
    assert.equal(toggleCalls.length, 0);
    assert.equal(modalOverlay.classList.contains('hidden'), false);
    assert.equal(modalTitle.textContent, 'Enable Global Lockdown');
    assert.ok(modalBody.innerHTML.includes('data-modal-close'));
    assert.equal(/\son[a-z]+\s*=|\sstyle\s*=/i.test(modalBody.innerHTML), false);

    btn.classList.add('locked');
    await run('toggleLockdown()');
    assert.deepEqual(toggleCalls, [false]);
});

test('renderProcesses diffs unchanged markup and renders socket count, blocked status, and row menu', () => {
    let userWrites = 0;
    let userHtml = '';
    const userList = makeElement();
    Object.defineProperty(userList, 'innerHTML', {
        get: () => userHtml,
        set: (v) => { userWrites++; userHtml = v; }
    });
    const sysList = makeElement();
    const run = loadScript({}, { 'user-process-list': userList, 'system-process-list': sysList });
    run(`
        activeProcesses = [
            { name: 'browser.exe', path: 'C:\\\\browser.exe', pid: 42, create_time: 99.5, is_system: false, blocked: true, connections: 7 }
        ];
        renderProcesses();
        renderProcesses();
    `);
    assert.equal(userWrites, 1);
    assert.ok(userHtml.includes('conn-pill'));
    assert.ok(userHtml.includes('status-blocked'));
    assert.ok(userHtml.includes('data-row-menu'));
    assert.ok(userHtml.includes('data-system="0"'));
    assert.ok(userHtml.includes('data-create-time="99.5"'));
});

test('context menu disables End Task for protected system processes', async () => {
    const endBtn = makeElement({ disabled: false });
    const endLabel = makeElement();
    const connBtn = makeElement();
    const locBtn = makeElement();
    const contextMenu = makeElement({ attrs: { 'aria-hidden': 'true' } });
    let killed = 0;
    const api = { kill_process: async () => { killed++; return { success: true }; } };
    const run = loadScript(api, {
        'context-menu': contextMenu,
        'ctx-end-task': endBtn,
        'ctx-end-task-label': endLabel,
        'ctx-view-connections': connBtn,
        'ctx-open-location': locBtn
    });
    run('attachStaticHandlers();');
    run("showProcessContextMenu({ preventDefault() {}, clientX: 10, clientY: 10 }, 'C:\\\\Windows\\\\lsass.exe', '500', 'lsass.exe', 12.3, true);");
    assert.equal(endBtn.disabled, true);
    assert.equal(endLabel.textContent, 'Protected system process');

    await endBtn.dispatch('click');
    await endBtn.dispatch('click');
    assert.equal(killed, 0);
});

test('refreshFirewall populates nav badge, counts, and search filter', async () => {
    const list = makeElement();
    const count = makeElement();
    const pageCount = makeElement();
    const navBadge = makeElement({ initialClasses: ['hidden'] });
    const fwSearch = makeElement({ value: 'curl' });
    const api = {
        get_firewall_rules: async () => [
            { app: 'curl.exe', name: 'FlowGuard_Block_curl.exe[0123456789abcdef]', path: 'C:\\Windows\\curl.exe' },
            { app: 'app.exe', name: 'FlowGuard_Block_app.exe[fedcba9876543210]', path: 'C:\\Apps\\app.exe' }
        ]
    };
    const run = loadScript(api, {
        'rules-list': list,
        'dashboard-rule-count': count,
        'firewall-rule-count': pageCount,
        'nav-rule-badge': navBadge,
        'firewall-rule-search': fwSearch
    });
    await run('refreshFirewall()');
    assert.equal(count.textContent, '2');
    assert.equal(pageCount.textContent, '2');
    assert.equal(navBadge.textContent, '2');
    assert.equal(navBadge.classList.contains('hidden'), false);
    assert.ok(list.innerHTML.includes('curl.exe'));
    assert.equal(list.innerHTML.includes('app.exe'), false);
});

test('mem-mini-bar avoids inline style attributes and updates width via CSSOM', () => {
    const bars = [{ dataset: { barPct: '100' }, style: {} }, { dataset: { barPct: '25' }, style: {} }];
    const runningList = makeElement({
        querySelectorAll: (sel) => (sel === '.mem-mini-bar > span[data-bar-pct]' ? bars : [])
    });
    const run = loadScript({}, { 'running-procs-list': runningList });
    run(`
        runningProcessesList = [
            { name: 'heavy.exe', path: 'C:\\\\heavy.exe', pid: 1, memory_mb: 600, is_system: false },
            { name: 'light.exe', path: 'C:\\\\light.exe', pid: 2, memory_mb: 150, is_system: false }
        ];
        renderRunningProcesses();
    `);
    assert.equal(runningList.innerHTML.includes('style='), false);
    assert.ok(runningList.innerHTML.includes('data-bar-pct="100"'));
    assert.equal(bars[0].style.width, '100%');
    assert.equal(bars[1].style.width, '25%');
});

test('checkDataCap does not consume daily alert flag when notifications are disabled', () => {
    const store = new Map();
    const localStorageMock = {
        getItem: k => (store.has(k) ? store.get(k) : null),
        setItem: (k, v) => store.set(k, String(v)),
        removeItem: k => store.delete(k)
    };
    const toast = makeElement();
    const run = loadScript({}, { toast }, { localStorage: localStorageMock });
    run('prefs.dataCapGB = 1; prefs.notifications = false;');
    run('checkDataCap({ sent: 0, recv: 1.1 * 1073741824 });');
    assert.equal(toast.classList.contains('show'), false);
    assert.equal(store.size, 0);

    run('prefs.notifications = true;');
    run('checkDataCap({ sent: 0, recv: 1.1 * 1073741824 });');
    assert.equal(toast.classList.contains('show'), true);
    assert.equal(store.size, 1);
    run('if (toastTimeoutId) clearTimeout(toastTimeoutId);');
});
