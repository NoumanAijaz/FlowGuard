const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const script = fs.readFileSync(path.join(__dirname, '..', 'script.js'), 'utf8');

function loadScript(api = {}, elements = {}) {
    const pywebview = { api };
    const context = vm.createContext({
        console,
        pywebview,
        window: { pywebview, addEventListener() {} },
        document: {
            addEventListener() {},
            getElementById(id) { return elements[id]; },
            querySelector() { return null; }
        }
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
