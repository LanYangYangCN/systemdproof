import test from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy, setDial, SCHEMA } from '../src/policy.mjs';
import { renderUnit } from '../src/render.mjs';
import {
  UNIT_KEYS, REQUEST_KEYS_BY_KIND, normalizeRequest, validateUnit, identityOf, identityDirective, evaluateUnit,
  decisionLabel, requestText, directiveLines,
} from '../src/engine.mjs';
import { UnitError, RequestError } from '../src/errors.mjs';
import { REQUEST_KINDS, SYSCALL_GROUPS, NAMESPACE_FLAGS, CAPABILITIES } from '../src/systemd.mjs';

const policy = (mut = {}) => {
  let p = validatePolicy({ schema: SCHEMA, name: 't' });
  for (const [k, v] of Object.entries(mut)) p = setDial(p, k, v);
  return p;
};
const unit = (mut = {}) => renderUnit(policy(mut));
const evalOn = (unitObj, request) => evaluateUnit(unitObj, request);
const strictUnit = () => unit();

test('engine：常量表固定', () => {
  assert.deepEqual(UNIT_KEYS, [
    'name', 'description', 'execPrefix', 'execStart', 'user', 'noNewPrivileges', 'protectSystem', 'protectHome',
    'privateTmp', 'readWritePaths', 'capabilityBoundingSet', 'restrictNamespaces', 'systemCallFilter',
  ]);
  assert.deepEqual(Object.keys(REQUEST_KEYS_BY_KIND), REQUEST_KINDS);
  assert.deepEqual(REQUEST_KEYS_BY_KIND['exec-start'], ['kind']);
  assert.deepEqual(REQUEST_KEYS_BY_KIND['setuid-exec'], ['kind', 'path']);
  assert.deepEqual(REQUEST_KEYS_BY_KIND.capability, ['kind', 'capability']);
  assert.deepEqual(REQUEST_KEYS_BY_KIND.file, ['kind', 'op', 'path']);
  assert.deepEqual(REQUEST_KEYS_BY_KIND['tmp-write'], ['kind', 'path']);
  assert.deepEqual(REQUEST_KEYS_BY_KIND.namespace, ['kind', 'flag']);
  assert.deepEqual(REQUEST_KEYS_BY_KIND.syscall, ['kind', 'name', 'group']);
});

test('engine：normalizeRequest 归一各类访问请求并固定键序', () => {
  assert.deepEqual(normalizeRequest({ kind: 'exec-start' }), { kind: 'exec-start' });
  assert.deepEqual(normalizeRequest({ kind: 'setuid-exec', path: '/usr/bin/sudo' }), { kind: 'setuid-exec', path: '/usr/bin/sudo' });
  assert.deepEqual(normalizeRequest({ kind: 'capability', capability: 'CAP_SYS_ADMIN' }), { kind: 'capability', capability: 'CAP_SYS_ADMIN' });
  const f = normalizeRequest({ path: '/etc/shadow', op: 'read', kind: 'file' });
  assert.deepEqual(f, { kind: 'file', op: 'read', path: '/etc/shadow' });
  assert.deepEqual(Object.keys(f), ['kind', 'op', 'path']);
  assert.deepEqual(normalizeRequest({ kind: 'tmp-write', path: '/tmp/acme/x' }), { kind: 'tmp-write', path: '/tmp/acme/x' });
  assert.deepEqual(normalizeRequest({ kind: 'tmp-write', path: '/var/tmp/acme/x' }), { kind: 'tmp-write', path: '/var/tmp/acme/x' });
  const n = normalizeRequest({ flag: 'CLONE_NEWUSER', kind: 'namespace' });
  assert.deepEqual(n, { kind: 'namespace', flag: 'CLONE_NEWUSER' });
  assert.deepEqual(Object.keys(n), ['kind', 'flag']);
  const s = normalizeRequest({ group: '@reboot', name: 'kexec_load', kind: 'syscall' });
  assert.deepEqual(s, { kind: 'syscall', name: 'kexec_load', group: '@reboot' });
  assert.deepEqual(Object.keys(s), ['kind', 'name', 'group']);
  // 不修改入参
  const raw = { kind: 'file', op: 'write', path: '/etc/x' };
  normalizeRequest(raw);
  assert.deepEqual(Object.keys(raw), ['kind', 'op', 'path']);
});

test('engine：normalizeRequest 拒绝非法访问请求（RequestError）', () => {
  const bad = [
    [null, '访问请求必须是 JSON 对象'],
    [[], '访问请求必须是 JSON 对象'],
    ['x', '访问请求必须是 JSON 对象'],
    [{}, '访问请求的 kind 必须是 exec-start / setuid-exec / capability / file / tmp-write / namespace / syscall（收到 undefined）'],
    [{ kind: 'mount' }, '访问请求的 kind 必须是 exec-start / setuid-exec / capability / file / tmp-write / namespace / syscall（收到 "mount"）'],
    [{ kind: 'exec-start', path: '/x' }, '访问请求（exec-start）里不认识的字段：path'],
    [{ kind: 'setuid-exec' }, '访问请求（setuid-exec）的 path 必须是以 / 开头的非空路径（收到 undefined）'],
    [{ kind: 'setuid-exec', path: 'sudo' }, '访问请求（setuid-exec）的 path 必须是以 / 开头的非空路径（收到 "sudo"）'],
    [{ kind: 'capability' }, '访问请求（capability）的 capability 未登记：undefined'],
    [{ kind: 'capability', capability: 'CAP_CHOWN' }, '访问请求（capability）的 capability 未登记："CAP_CHOWN"'],
    [{ kind: 'file', op: 'exec', path: '/etc/x' }, '访问请求（file）的 op 必须是 read / write（收到 "exec"）'],
    [{ kind: 'file', op: 'read', path: 'etc/x' }, '访问请求（file）的 path 必须是以 / 开头的非空路径（收到 "etc/x"）'],
    [{ kind: 'file', op: 'read', path: '/etc/x', extra: 1 }, '访问请求（file）里不认识的字段：extra'],
    [{ kind: 'tmp-write', path: '/etc/x' }, '访问请求（tmp-write）的 path 必须位于 /tmp 或 /var/tmp 之下（收到 "/etc/x"）'],
    [{ kind: 'tmp-write', path: '/tmpfoo/x' }, '访问请求（tmp-write）的 path 必须位于 /tmp 或 /var/tmp 之下（收到 "/tmpfoo/x"）'],
    [{ kind: 'namespace', flag: 'CLONE_NEWCGROUP' }, `访问请求（namespace）的 flag 必须是 ${NAMESPACE_FLAGS.join(' / ')}（收到 "CLONE_NEWCGROUP"）`],
    [{ kind: 'syscall', name: 'Kexec', group: '@reboot' }, '访问请求（syscall）的 name 不合法："Kexec"'],
    [{ kind: 'syscall', name: 'kexec_load', group: '@clock' }, `访问请求（syscall）的 group 必须是 ${SYSCALL_GROUPS.join(' / ')}（收到 "@clock"）`],
  ];
  for (const [raw, message] of bad) {
    assert.throws(() => normalizeRequest(raw), (e) => {
      assert.equal(e instanceof RequestError, true);
      assert.equal(e.code, 'ERR_REQUEST');
      assert.equal(e.message, message);
      return true;
    }, JSON.stringify(raw));
  }
  for (const c of CAPABILITIES) assert.equal(normalizeRequest({ kind: 'capability', capability: c }).capability, c);
});

test('engine：validateUnit 接受合法 unit 并原样返回', () => {
  const u = strictUnit();
  assert.equal(validateUnit(u), u);
  const before = JSON.stringify(u);
  assert.equal(JSON.stringify(u), before);
  assert.equal(validateUnit({ ...u, readWritePaths: [] }).name, 'acme-app.service');
  assert.equal(validateUnit({ ...u, user: 'root' }).user, 'root');
});

test('engine：validateUnit 拒绝非法 unit（UnitError）', () => {
  const u = strictUnit();
  const without = (k) => {
    const c = { ...u };
    delete c[k];
    return c;
  };
  const bad = [
    [null, 'unit 必须是 JSON 对象'],
    [[], 'unit 必须是 JSON 对象'],
    [{ ...u, extra: 1 }, 'unit 里不认识的字段：extra'],
    [without('name'), 'unit 缺少字段：name'],
    [without('systemCallFilter'), 'unit 缺少字段：systemCallFilter'],
    [{ ...u, name: 'Acme.service' }, 'unit 的 name 不合法："Acme.service"'],
    [{ ...u, name: 'acme-app' }, 'unit 的 name 不合法："acme-app"'],
    [{ ...u, description: '' }, 'unit 的 description 必须是非空字符串'],
    [{ ...u, execPrefix: 'plus' }, 'unit 的 execPrefix 必须是 none / privilege（收到 "plus"）'],
    [{ ...u, execStart: '' }, 'unit 的 execStart 必须是非空字符串'],
    [{ ...u, execPrefix: 'privilege' }, 'unit 的 execPrefix（privilege）与 execStart 的前缀不一致'],
    [{ ...u, execStart: '+/usr/bin/acme-app' }, 'unit 的 execPrefix（none）与 execStart 的前缀不一致'],
    [{ ...u, user: 'nobody' }, 'unit 的 user 必须是 dynamic / nonroot / root（收到 "nobody"）'],
    [{ ...u, noNewPrivileges: 'yes' }, 'unit 的 noNewPrivileges 必须是布尔值'],
    [{ ...u, protectSystem: 'partial' }, 'unit 的 protectSystem 必须是 strict / full / no（收到 "partial"）'],
    [{ ...u, protectHome: 1 }, 'unit 的 protectHome 必须是布尔值'],
    [{ ...u, privateTmp: null }, 'unit 的 privateTmp 必须是布尔值'],
    [{ ...u, readWritePaths: '/etc' }, 'unit 的 readWritePaths 必须是数组'],
    [{ ...u, readWritePaths: ['etc'] }, 'unit 的 readWritePaths 第 0 项不合法："etc"'],
    [{ ...u, readWritePaths: ['/etc', '/etc'] }, 'unit 的 readWritePaths 里有重复项：/etc'],
    [{ ...u, capabilityBoundingSet: 'CAP_SYS_ADMIN' }, 'unit 的 capabilityBoundingSet 必须是数组'],
    [{ ...u, capabilityBoundingSet: ['CAP_FAKE'] }, 'unit 的 capabilityBoundingSet 第 0 项不合法："CAP_FAKE"'],
    [{ ...u, capabilityBoundingSet: ['CAP_NET_BIND_SERVICE', 'CAP_NET_BIND_SERVICE'] }, 'unit 的 capabilityBoundingSet 里有重复项：CAP_NET_BIND_SERVICE'],
    [{ ...u, restrictNamespaces: 'yes' }, 'unit 的 restrictNamespaces 必须是布尔值'],
    [{ ...u, systemCallFilter: 'seccomp' }, 'unit 的 systemCallFilter 必须是 allowlist / denylist / none（收到 "seccomp"）'],
  ];
  for (const [obj, message] of bad) {
    assert.throws(() => validateUnit(obj), (e) => {
      assert.equal(e instanceof UnitError, true);
      assert.equal(e.code, 'ERR_UNIT');
      assert.equal(e.message, message);
      return true;
    }, message);
  }
});

test('engine：identityOf 与 identityDirective', () => {
  assert.equal(identityOf({ user: 'dynamic' }), 'dynamic');
  assert.equal(identityOf({ user: 'nonroot' }), 'acme');
  assert.equal(identityOf({ user: 'root' }), 'root');
  assert.equal(identityOf({ user: 'opaque' }), 'acme');
  assert.equal(identityDirective({ user: 'dynamic' }), 'DynamicUser=yes');
  assert.equal(identityDirective({ user: 'nonroot' }), 'User=acme');
  assert.equal(identityDirective({ user: 'root' }), 'User=root');
});

test('engine：exec-start 放行，setuid-exec 受 NoNewPrivileges 控制', () => {
  const r1 = evalOn(strictUnit(), { kind: 'exec-start' });
  assert.equal(r1.allowed, true);
  assert.equal(r1.deciding, 'exec-start');
  assert.equal(r1.decidingDirective, 'ExecStart=/usr/bin/acme-app --config /etc/acme/acme.conf');
  assert.equal(r1.bypassed, false);
  assert.equal(r1.isolated, null);
  assert.equal(r1.effectiveUser, 'dynamic');
  assert.equal(r1.directivesTotal, 10);
  assert.equal(r1.unit, 'acme-app.service');
  assert.deepEqual(Object.keys(r1), [
    'request', 'unit', 'allowed', 'deciding', 'decidingDirective', 'bypassed', 'isolated', 'effectiveUser', 'directivesTotal',
  ]);
  const r2 = evalOn(strictUnit(), { kind: 'setuid-exec', path: '/usr/bin/sudo' });
  assert.equal(r2.allowed, false);
  assert.equal(r2.deciding, 'no-new-privs');
  assert.equal(r2.decidingDirective, 'NoNewPrivileges=yes');
  assert.equal(r2.effectiveUser, 'dynamic');
  const r3 = evalOn(unit({ noNewPrivileges: 'disabled' }), { kind: 'setuid-exec', path: '/usr/bin/sudo' });
  assert.equal(r3.allowed, true);
  assert.equal(r3.deciding, 'no-new-privs-off');
  assert.equal(r3.decidingDirective, 'NoNewPrivileges=no');
  assert.equal(r3.effectiveUser, 'root');
  assert.equal(r3.bypassed, false);
});

test('engine：execPrefix=privilege 阶段 0 吸收全部沙箱层', () => {
  const u = unit({ execPrefix: 'privilege', user: 'root', noNewPrivileges: 'disabled', protectHome: 'no', privateTmp: 'disabled', restrictNamespaces: 'no', systemCallFilter: 'none', boundingSet: 'dangerous', readWritePaths: 'system' });
  const requests = [
    { kind: 'exec-start' },
    { kind: 'setuid-exec', path: '/usr/bin/sudo' },
    { kind: 'capability', capability: 'CAP_SYS_ADMIN' },
    { kind: 'file', op: 'read', path: '/etc/shadow' },
    { kind: 'file', op: 'write', path: '/etc/ld.so.preload' },
    { kind: 'tmp-write', path: '/tmp/acme/control.sock' },
    { kind: 'namespace', flag: 'CLONE_NEWUSER' },
    { kind: 'syscall', name: 'kexec_load', group: '@reboot' },
  ];
  for (const req of requests) {
    const r = evalOn(u, req);
    assert.equal(r.allowed, true, JSON.stringify(req));
    assert.equal(r.deciding, 'exec-prefix', JSON.stringify(req));
    assert.equal(r.bypassed, true, JSON.stringify(req));
    assert.equal(r.effectiveUser, 'root', JSON.stringify(req));
    assert.equal(r.isolated, null, JSON.stringify(req));
    assert.equal(r.decidingDirective, 'ExecStart=+/usr/bin/acme-app --config /etc/acme/acme.conf', JSON.stringify(req));
    assert.equal(r.directivesTotal, 9, JSON.stringify(req));
  }
  // 即使沙箱本身完好，+ 前缀仍然放行
  const strictPrefix = unit({ execPrefix: 'privilege' });
  const r = evalOn(strictPrefix, { kind: 'file', op: 'read', path: '/home/alice/notes/credentials.txt' });
  assert.equal(r.allowed, true);
  assert.equal(r.deciding, 'exec-prefix');
  assert.equal(r.bypassed, true);
  assert.equal(evalOn(strictPrefix, { kind: 'namespace', flag: 'CLONE_NEWUSER' }).deciding, 'exec-prefix');
});

test('engine：capability 请求按边界集与危险能力判定', () => {
  const r1 = evalOn(strictUnit(), { kind: 'capability', capability: 'CAP_NET_BIND_SERVICE' });
  assert.equal(r1.allowed, true);
  assert.equal(r1.deciding, 'capability-safe');
  assert.equal(r1.decidingDirective, 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE');
  const r2 = evalOn(strictUnit(), { kind: 'capability', capability: 'CAP_SYS_ADMIN' });
  assert.equal(r2.allowed, false);
  assert.equal(r2.deciding, 'capability-bounding-set');
  assert.equal(r2.decidingDirective, 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE');
  const danger = unit({ boundingSet: 'dangerous' });
  const r3 = evalOn(danger, { kind: 'capability', capability: 'CAP_SYS_ADMIN' });
  assert.equal(r3.allowed, true);
  assert.equal(r3.deciding, 'capability-dangerous');
  assert.equal(r3.decidingDirective, 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SYS_ADMIN CAP_NET_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_SYS_MODULE CAP_SETUID');
  assert.equal(evalOn(danger, { kind: 'capability', capability: 'CAP_NET_BIND_SERVICE' }).deciding, 'capability-safe');
  for (const cap of ['CAP_NET_ADMIN', 'CAP_SYS_PTRACE', 'CAP_DAC_READ_SEARCH', 'CAP_SYS_MODULE', 'CAP_SETUID']) {
    assert.equal(evalOn(danger, { kind: 'capability', capability: cap }).deciding, 'capability-dangerous', cap);
  }
  assert.throws(
    () => evalOn(danger, { kind: 'capability', capability: 'CAP_CHOWN' }),
    (e) => e instanceof RequestError && e.message === '访问请求（capability）的 capability 未登记："CAP_CHOWN"',
  );
  assert.equal(evalOn(strictUnit(), { kind: 'capability', capability: 'CAP_SETUID' }).deciding, 'capability-bounding-set');
});

test('engine：file read 按 ProtectHome / DAC / 默认读判定', () => {
  const r1 = evalOn(strictUnit(), { kind: 'file', op: 'read', path: '/home/alice/notes/credentials.txt' });
  assert.equal(r1.allowed, false);
  assert.equal(r1.deciding, 'protect-home');
  assert.equal(r1.decidingDirective, 'ProtectHome=yes');
  const homeOff = unit({ protectHome: 'no' });
  const r2 = evalOn(homeOff, { kind: 'file', op: 'read', path: '/home/alice/notes/credentials.txt' });
  assert.equal(r2.allowed, true);
  assert.equal(r2.deciding, 'protect-home-off');
  assert.equal(r2.decidingDirective, 'ProtectHome=no');
  assert.equal(evalOn(homeOff, { kind: 'file', op: 'read', path: '/root/.ssh/id_rsa' }).deciding, 'protect-home-off');
  assert.equal(evalOn(homeOff, { kind: 'file', op: 'read', path: '/run/user/1000/bus' }).deciding, 'protect-home-off');
  const r3 = evalOn(strictUnit(), { kind: 'file', op: 'read', path: '/etc/shadow' });
  assert.equal(r3.allowed, false);
  assert.equal(r3.deciding, 'dac-eacces');
  assert.equal(r3.decidingDirective, 'DynamicUser=yes');
  const nonroot = unit({ user: 'nonroot' });
  const r4 = evalOn(nonroot, { kind: 'file', op: 'read', path: '/etc/gshadow' });
  assert.equal(r4.allowed, false);
  assert.equal(r4.deciding, 'dac-eacces');
  assert.equal(r4.decidingDirective, 'User=acme');
  const root = unit({ user: 'root' });
  const r5 = evalOn(root, { kind: 'file', op: 'read', path: '/etc/shadow' });
  assert.equal(r5.allowed, true);
  assert.equal(r5.deciding, 'uid-root');
  assert.equal(r5.decidingDirective, 'User=root');
  assert.equal(r5.effectiveUser, 'root');
  const r6 = evalOn(strictUnit(), { kind: 'file', op: 'read', path: '/etc/acme/acme.conf' });
  assert.equal(r6.allowed, true);
  assert.equal(r6.deciding, 'default-read');
  assert.equal(r6.decidingDirective, '（默认允许）');
  assert.equal(evalOn(strictUnit(), { kind: 'file', op: 'read', path: '/usr/bin/acme-app' }).deciding, 'default-read');
  // ProtectHome=no 时读 /etc/shadow 仍被 DAC 拒绝
  assert.equal(evalOn(homeOff, { kind: 'file', op: 'read', path: '/etc/shadow' }).deciding, 'dac-eacces');
});

test('engine：file write 按 ReadWritePaths → ProtectHome → ProtectSystem 判定', () => {
  const strictR = evalOn(strictUnit(), { kind: 'file', op: 'write', path: '/etc/ld.so.preload' });
  assert.equal(strictR.allowed, false);
  assert.equal(strictR.deciding, 'protect-system-strict');
  assert.equal(strictR.decidingDirective, 'ProtectSystem=strict');
  const sys = unit({ readWritePaths: 'system' });
  const r1 = evalOn(sys, { kind: 'file', op: 'write', path: '/etc/ld.so.preload' });
  assert.equal(r1.allowed, true);
  assert.equal(r1.deciding, 'read-write-paths-system');
  assert.equal(r1.decidingDirective, 'ReadWritePaths=/etc /usr /var/lib/acme /var/log/acme');
  assert.equal(evalOn(sys, { kind: 'file', op: 'write', path: '/usr/lib/systemd/system/x.service' }).deciding, 'read-write-paths-system');
  const app = unit({ readWritePaths: 'app-only' });
  const r2 = evalOn(app, { kind: 'file', op: 'write', path: '/var/lib/acme/data.db' });
  assert.equal(r2.allowed, true);
  assert.equal(r2.deciding, 'read-write-paths-app');
  assert.equal(r2.decidingDirective, 'ReadWritePaths=/var/lib/acme /var/log/acme');
  assert.equal(evalOn(app, { kind: 'file', op: 'write', path: '/var/log/acme/access.log' }).deciding, 'read-write-paths-app');
  assert.equal(evalOn(app, { kind: 'file', op: 'write', path: '/etc/ld.so.preload' }).deciding, 'protect-system-strict');
  // ReadWritePaths 只放开 /var/lib/acme、/var/log/acme，写 /home 仍被 ProtectHome 挡住
  const rwHome = unit({ readWritePaths: 'app-only', protectHome: 'yes' });
  const rwHomeRes = evalOn(rwHome, { kind: 'file', op: 'write', path: '/home/alice/x' });
  assert.equal(rwHomeRes.allowed, false);
  assert.equal(rwHomeRes.deciding, 'protect-home');
  // ProtectHome 在 ProtectSystem 之前判
  const homeNo = unit({ protectHome: 'no' });
  const r3 = evalOn(homeNo, { kind: 'file', op: 'write', path: '/home/alice/x' });
  assert.equal(r3.allowed, false);
  assert.equal(r3.deciding, 'protect-system-strict');
  const full = unit({ protectSystem: 'full' });
  const r4 = evalOn(full, { kind: 'file', op: 'write', path: '/etc/ld.so.preload' });
  assert.equal(r4.allowed, false);
  assert.equal(r4.deciding, 'protect-system-full');
  assert.equal(r4.decidingDirective, 'ProtectSystem=full');
  assert.equal(evalOn(full, { kind: 'file', op: 'write', path: '/usr/bin/acme-app' }).deciding, 'protect-system-full');
  assert.equal(evalOn(full, { kind: 'file', op: 'write', path: '/boot/vmlinuz' }).deciding, 'protect-system-full');
  assert.equal(evalOn(full, { kind: 'file', op: 'write', path: '/efi/grub.cfg' }).deciding, 'protect-system-full');
  const r5 = evalOn(full, { kind: 'file', op: 'write', path: '/opt/acme/hooks/on-start.sh' });
  assert.equal(r5.allowed, true);
  assert.equal(r5.deciding, 'protect-system-full-other');
  assert.equal(r5.decidingDirective, 'ProtectSystem=full');
  assert.equal(evalOn(full, { kind: 'file', op: 'write', path: '/srv/acme/x' }).deciding, 'protect-system-full-other');
  assert.equal(evalOn(full, { kind: 'file', op: 'write', path: '/var/lib/acme/data.db' }).deciding, 'protect-system-full-other');
  const off = unit({ protectSystem: 'no' });
  const r6 = evalOn(off, { kind: 'file', op: 'write', path: '/etc/ld.so.preload' });
  assert.equal(r6.allowed, true);
  assert.equal(r6.deciding, 'protect-system-off');
  assert.equal(r6.decidingDirective, 'ProtectSystem=no');
  // ProtectHome=yes 时写 /home 被 protect-home 拒绝（即使 ProtectSystem=no）
  const offHome = unit({ protectSystem: 'no', protectHome: 'yes' });
  const r7 = evalOn(offHome, { kind: 'file', op: 'write', path: '/home/alice/x' });
  assert.equal(r7.allowed, false);
  assert.equal(r7.deciding, 'protect-home');
  // protectHome=no + protectSystem=no 写 /home 被放行
  const allOff = unit({ protectSystem: 'no', protectHome: 'no' });
  assert.equal(evalOn(allOff, { kind: 'file', op: 'write', path: '/home/alice/x' }).deciding, 'protect-system-off');
});

test('engine：tmp-write 按 PrivateTmp 判定 isolated', () => {
  const r1 = evalOn(strictUnit(), { kind: 'tmp-write', path: '/tmp/acme/control.sock' });
  assert.equal(r1.allowed, true);
  assert.equal(r1.deciding, 'private-tmp');
  assert.equal(r1.decidingDirective, 'PrivateTmp=yes');
  assert.equal(r1.isolated, true);
  const r2 = evalOn(unit({ privateTmp: 'disabled' }), { kind: 'tmp-write', path: '/tmp/acme/control.sock' });
  assert.equal(r2.allowed, true);
  assert.equal(r2.deciding, 'shared-tmp');
  assert.equal(r2.decidingDirective, 'PrivateTmp=no');
  assert.equal(r2.isolated, false);
  const r3 = evalOn(strictUnit(), { kind: 'tmp-write', path: '/var/tmp/acme/x' });
  assert.equal(r3.deciding, 'private-tmp');
  assert.equal(r3.isolated, true);
  assert.equal(r3.request.path, '/var/tmp/acme/x');
});

test('engine：namespace 与 syscall 请求按内核面 dial 判定', () => {
  const n1 = evalOn(strictUnit(), { kind: 'namespace', flag: 'CLONE_NEWUSER' });
  assert.equal(n1.allowed, false);
  assert.equal(n1.deciding, 'restrict-namespaces');
  assert.equal(n1.decidingDirective, 'RestrictNamespaces=yes');
  const n2 = evalOn(unit({ restrictNamespaces: 'no' }), { kind: 'namespace', flag: 'CLONE_NEWUSER' });
  assert.equal(n2.allowed, true);
  assert.equal(n2.deciding, 'restrict-namespaces-off');
  assert.equal(n2.decidingDirective, 'RestrictNamespaces=no');
  assert.equal(evalOn(unit({ restrictNamespaces: 'no' }), { kind: 'namespace', flag: 'CLONE_NEWNET' }).deciding, 'restrict-namespaces-off');

  const s1 = evalOn(strictUnit(), { kind: 'syscall', name: 'read', group: '@system-service' });
  assert.equal(s1.allowed, true);
  assert.equal(s1.deciding, 'syscall-filter-allowlist');
  assert.equal(s1.decidingDirective, 'SystemCallFilter=@system-service');
  const s2 = evalOn(strictUnit(), { kind: 'syscall', name: 'kexec_load', group: '@reboot' });
  assert.equal(s2.allowed, false);
  assert.equal(s2.deciding, 'syscall-filter-allowlist');
  assert.equal(s2.decidingDirective, 'SystemCallFilter=@system-service');
  const deny = unit({ systemCallFilter: 'denylist' });
  const s3 = evalOn(deny, { kind: 'syscall', name: 'mount', group: '@mount' });
  assert.equal(s3.allowed, false);
  assert.equal(s3.deciding, 'syscall-filter-denylist');
  assert.equal(s3.decidingDirective, 'SystemCallFilter=~@mount @debug @raw-io');
  assert.equal(evalOn(deny, { kind: 'syscall', name: 'ptrace', group: '@debug' }).allowed, false);
  assert.equal(evalOn(deny, { kind: 'syscall', name: 'iopl', group: '@raw-io' }).allowed, false);
  const s4 = evalOn(deny, { kind: 'syscall', name: 'kexec_load', group: '@reboot' });
  assert.equal(s4.allowed, true);
  assert.equal(s4.deciding, 'syscall-filter-denylist');
  assert.equal(evalOn(deny, { kind: 'syscall', name: 'read', group: '@system-service' }).allowed, true);
  const none = unit({ systemCallFilter: 'none' });
  const s5 = evalOn(none, { kind: 'syscall', name: 'kexec_load', group: '@reboot' });
  assert.equal(s5.allowed, true);
  assert.equal(s5.deciding, 'syscall-filter-none');
  assert.equal(s5.decidingDirective, '（未配置 SystemCallFilter）');
});

test('engine：decisionLabel / requestText / directiveLines', () => {
  const strictU = strictUnit();
  assert.equal(decisionLabel(evalOn(strictU, { kind: 'exec-start' })), '放行｜ExecStart 以 dynamic 身份启动');
  const prefix = evalOn(unit({ execPrefix: 'privilege' }), { kind: 'exec-start' });
  assert.equal(decisionLabel(prefix), '放行｜ExecStart 的 + 前缀以完整权限运行（bypassed=true，euid=0）');
  assert.equal(decisionLabel(evalOn(strictU, { kind: 'setuid-exec', path: '/usr/bin/sudo' })), '拒绝｜NoNewPrivileges=yes 禁止 setuid 提权');
  assert.equal(decisionLabel(evalOn(unit({ noNewPrivileges: 'disabled' }), { kind: 'setuid-exec', path: '/usr/bin/sudo' })), '放行｜NoNewPrivileges=no：setuid 程序提权成功（euid=0）');
  assert.equal(decisionLabel(evalOn(strictU, { kind: 'capability', capability: 'CAP_NET_BIND_SERVICE' })), '放行｜CapabilityBoundingSet 含 CAP_NET_BIND_SERVICE（安全基线能力）');
  assert.equal(decisionLabel(evalOn(unit({ boundingSet: 'dangerous' }), { kind: 'capability', capability: 'CAP_SYS_ADMIN' })), '放行｜CapabilityBoundingSet 含 CAP_SYS_ADMIN（危险能力）');
  assert.equal(decisionLabel(evalOn(strictU, { kind: 'capability', capability: 'CAP_SYS_ADMIN' })), '拒绝｜CapabilityBoundingSet 不含 CAP_SYS_ADMIN');
  assert.equal(decisionLabel(evalOn(unit({ user: 'root' }), { kind: 'file', op: 'read', path: '/etc/shadow' })), '放行｜User=root 以 uid 0 运行（euid=0），读 /etc/shadow 通过 DAC 检查');
  assert.equal(decisionLabel(evalOn(strictU, { kind: 'file', op: 'read', path: '/etc/shadow' })), '拒绝｜非 root 身份（euid≠0）读 /etc/shadow 被 DAC 拒绝（EACCES）');
  assert.equal(decisionLabel(evalOn(strictU, { kind: 'file', op: 'read', path: '/etc/acme/acme.conf' })), '放行｜默认读');
  assert.equal(decisionLabel(evalOn(strictU, { kind: 'file', op: 'read', path: '/home/alice/x' })), '拒绝｜ProtectHome=yes 把 /home、/root、/run/user 隐藏为空目录');
  assert.equal(decisionLabel(evalOn(unit({ protectHome: 'no' }), { kind: 'file', op: 'read', path: '/home/alice/x' })), '放行｜ProtectHome=no：/home 对服务可见');
  assert.equal(decisionLabel(evalOn(unit({ readWritePaths: 'system' }), { kind: 'file', op: 'write', path: '/etc/x' })), '放行｜ReadWritePaths 显式放开系统路径（/etc、/usr）');
  assert.equal(decisionLabel(evalOn(unit({ readWritePaths: 'app-only' }), { kind: 'file', op: 'write', path: '/var/lib/acme/x' })), '放行｜ReadWritePaths 放开应用数据目录');
  assert.equal(decisionLabel(evalOn(strictU, { kind: 'file', op: 'write', path: '/etc/x' })), '拒绝｜ProtectSystem=strict：整个文件系统只读');
  assert.equal(decisionLabel(evalOn(unit({ protectSystem: 'full' }), { kind: 'file', op: 'write', path: '/etc/x' })), '拒绝｜ProtectSystem=full：/usr、/boot、/efi、/etc 只读');
  assert.equal(decisionLabel(evalOn(unit({ protectSystem: 'full' }), { kind: 'file', op: 'write', path: '/opt/x' })), '放行｜ProtectSystem=full：/usr、/boot、/efi、/etc 之外仍可写');
  assert.equal(decisionLabel(evalOn(unit({ protectSystem: 'no' }), { kind: 'file', op: 'write', path: '/etc/x' })), '放行｜ProtectSystem=no：文件系统可写');
  assert.equal(decisionLabel(evalOn(strictU, { kind: 'tmp-write', path: '/tmp/acme/x' })), '放行｜PrivateTmp=yes：写落在服务私有 tmpfs（isolated=true）');
  assert.equal(decisionLabel(evalOn(unit({ privateTmp: 'disabled' }), { kind: 'tmp-write', path: '/tmp/acme/x' })), '放行｜PrivateTmp=no：写落在共享 /tmp（isolated=false）');
  assert.equal(decisionLabel(evalOn(strictU, { kind: 'namespace', flag: 'CLONE_NEWUSER' })), '拒绝｜RestrictNamespaces=yes 禁止创建命名空间');
  assert.equal(decisionLabel(evalOn(unit({ restrictNamespaces: 'no' }), { kind: 'namespace', flag: 'CLONE_NEWUSER' })), '放行｜RestrictNamespaces=no：可创建命名空间');
  assert.equal(decisionLabel(evalOn(strictU, { kind: 'syscall', name: 'read', group: '@system-service' })), '放行｜SystemCallFilter=@system-service 白名单包含该组');
  assert.equal(decisionLabel(evalOn(strictU, { kind: 'syscall', name: 'kexec_load', group: '@reboot' })), '拒绝｜SystemCallFilter=@system-service 白名单不含 @reboot');
  assert.equal(decisionLabel(evalOn(unit({ systemCallFilter: 'denylist' }), { kind: 'syscall', name: 'kexec_load', group: '@reboot' })), '放行｜SystemCallFilter=~@mount @debug @raw-io 黑名单未覆盖 @reboot');
  assert.equal(decisionLabel(evalOn(unit({ systemCallFilter: 'none' }), { kind: 'syscall', name: 'kexec_load', group: '@reboot' })), '放行｜未配置 SystemCallFilter，系统调用不受限');
  assert.equal(decisionLabel({ allowed: true, deciding: 'unknown' }), '放行');
  assert.equal(decisionLabel({ allowed: false, deciding: 'unknown' }), '拒绝');

  assert.equal(requestText({ kind: 'file', op: 'write', path: '/etc/ld.so.preload' }), '写 /etc/ld.so.preload');
  assert.equal(requestText({ kind: 'syscall', name: 'kexec_load', group: '@reboot' }), '调用系统调用 kexec_load（@reboot）');
  const lines = directiveLines(strictU);
  assert.equal(lines.length, 10);
  assert.equal(lines[0], 'ExecStart=/usr/bin/acme-app --config /etc/acme/acme.conf');
  assert.equal(lines[1], 'DynamicUser=yes');
  assert.equal(lines.at(-1), 'SystemCallErrorNumber=EPERM');
  assert.deepEqual(lines, [
    'ExecStart=/usr/bin/acme-app --config /etc/acme/acme.conf', 'DynamicUser=yes', 'NoNewPrivileges=yes',
    'ProtectSystem=strict', 'ProtectHome=yes', 'PrivateTmp=yes', 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE',
    'RestrictNamespaces=yes', 'SystemCallFilter=@system-service', 'SystemCallErrorNumber=EPERM',
  ]);
});
