import test from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy, setDial, SCHEMA, DIAL_NAMES, DEFAULTS, DIAL_SPECS } from '../src/policy.mjs';
import {
  KIND_OF_CODE, ALL_DIALS, PROBE_REQUESTS, requestFor, isDeviant, resetDial, effectiveConfig,
  evaluateProbe, allowedFor, collectWitnesses,
} from '../src/witness.mjs';
import { RULES, RULES_BY_CODE, BREACH_CODES, WITNESS_KINDS } from '../src/rules.mjs';
import { describeRequest } from '../src/systemd.mjs';

const policy = (mut = {}) => {
  let p = validatePolicy({ schema: SCHEMA, name: 't' });
  for (const [k, v] of Object.entries(mut)) p = setDial(p, k, v);
  return p;
};

test('witness：KIND_OF_CODE 覆盖 10 条 breach 规则码', () => {
  assert.deepEqual(Object.keys(KIND_OF_CODE), BREACH_CODES);
  for (const code of BREACH_CODES) {
    assert.equal(KIND_OF_CODE[code], RULES_BY_CODE.get(code).witnessKind, code);
    assert.equal(WITNESS_KINDS.includes(KIND_OF_CODE[code]), true, code);
  }
  assert.equal(KIND_OF_CODE.SY101, 'root-user');
  assert.equal(KIND_OF_CODE.SY102, 'no-new-privs-off');
  assert.equal(KIND_OF_CODE.SY103, 'exec-prefix-privilege');
  assert.equal(KIND_OF_CODE.SY104, 'dangerous-capability');
  assert.equal(KIND_OF_CODE.SY105, 'system-paths-writable');
  assert.equal(KIND_OF_CODE.SY106, 'protect-system-weak');
  assert.equal(KIND_OF_CODE.SY107, 'home-exposed');
  assert.equal(KIND_OF_CODE.SY108, 'shared-tmp');
  assert.equal(KIND_OF_CODE.SY109, 'namespaces-unrestricted');
  assert.equal(KIND_OF_CODE.SY110, 'syscall-filter-not-allowlist');
  assert.equal('SY111' in KIND_OF_CODE, false);
  assert.equal('SY112' in KIND_OF_CODE, false);
  assert.deepEqual(ALL_DIALS, DIAL_NAMES);
  assert.deepEqual(ALL_DIALS, DIAL_SPECS.map((s) => s.name));
  assert.equal(RULES.length, 12);
});

test('witness：PROBE_REQUESTS 与 requestFor', () => {
  assert.deepEqual(Object.keys(PROBE_REQUESTS), BREACH_CODES);
  assert.deepEqual(PROBE_REQUESTS.SY101, { kind: 'file', op: 'read', path: '/etc/shadow' });
  assert.deepEqual(PROBE_REQUESTS.SY102, { kind: 'setuid-exec', path: '/usr/bin/sudo' });
  assert.deepEqual(PROBE_REQUESTS.SY103, { kind: 'exec-start' });
  assert.deepEqual(PROBE_REQUESTS.SY104, { kind: 'capability', capability: 'CAP_SYS_ADMIN' });
  assert.deepEqual(PROBE_REQUESTS.SY105, { kind: 'file', op: 'write', path: '/etc/ld.so.preload' });
  assert.deepEqual(PROBE_REQUESTS.SY106, { kind: 'file', op: 'write', path: '/opt/acme/hooks/on-start.sh' });
  assert.deepEqual(PROBE_REQUESTS.SY107, { kind: 'file', op: 'read', path: '/home/alice/notes/credentials.txt' });
  assert.deepEqual(PROBE_REQUESTS.SY108, { kind: 'tmp-write', path: '/tmp/acme/control.sock' });
  assert.deepEqual(PROBE_REQUESTS.SY109, { kind: 'namespace', flag: 'CLONE_NEWUSER' });
  assert.deepEqual(PROBE_REQUESTS.SY110, { kind: 'syscall', name: 'kexec_load', group: '@reboot' });
  for (const code of BREACH_CODES) {
    assert.deepEqual(requestFor(code), PROBE_REQUESTS[code], code);
    assert.equal(requestFor(code) === PROBE_REQUESTS[code], false, code);
  }
  assert.throws(() => requestFor('SY999'), /未登记的访问请求：SY999/);
  assert.throws(() => requestFor('SY111'), /未登记的访问请求：SY111/);
});

test('witness：isDeviant 只对非默认非 opaque 为真', () => {
  const p = policy();
  for (const name of DIAL_NAMES) assert.equal(isDeviant(p, name), false, name);
  assert.equal(isDeviant(policy({ user: 'root' }), 'user'), true);
  assert.equal(isDeviant(policy({ user: 'nonroot' }), 'user'), true);
  assert.equal(isDeviant(policy({ user: 'dynamic' }), 'user'), false);
  assert.equal(isDeviant(policy({ user: 'opaque' }), 'user'), false);
  assert.equal(isDeviant(policy({ protectSystem: 'full' }), 'protectSystem'), true);
  assert.equal(isDeviant(policy({ protectSystem: 'strict' }), 'protectSystem'), false);
  assert.equal(isDeviant(policy({ systemCallFilter: 'denylist' }), 'systemCallFilter'), true);
  assert.equal(isDeviant(policy({ systemCallFilter: 'none' }), 'systemCallFilter'), true);
  assert.equal(isDeviant(policy({ systemCallFilter: 'allowlist' }), 'systemCallFilter'), false);
  assert.equal(isDeviant(policy({ readWritePaths: 'app-only' }), 'readWritePaths'), true);
  assert.equal(isDeviant(policy({ readWritePaths: 'none' }), 'readWritePaths'), false);
  assert.equal(isDeviant(p, 'noSuchDial'), false);
});

test('witness：resetDial 只改一个 dial 且不改原策略', () => {
  const p = policy({ user: 'root', noNewPrivileges: 'disabled', privateTmp: 'disabled' });
  const before = JSON.stringify(p);
  const r = resetDial(p, 'user');
  assert.equal(r.process.user, DEFAULTS.user);
  assert.equal(r.process.noNewPrivileges, 'disabled');
  assert.equal(r.filesystem.privateTmp, 'disabled');
  assert.equal(p.process.user, 'root');
  assert.equal(JSON.stringify(p), before);
  assert.equal(resetDial(policy({ systemCallFilter: 'none' }), 'systemCallFilter').kernel.systemCallFilter, 'allowlist');
  assert.equal(resetDial(policy({ execPrefix: 'privilege' }), 'execPrefix').execution.execPrefix, 'none');
});

test('witness：effectiveConfig 按 DIAL_NAMES 顺序输出 10 个 dial', () => {
  const cfg = effectiveConfig(policy({ user: 'root', protectSystem: 'opaque' }));
  assert.deepEqual(Object.keys(cfg), DIAL_NAMES);
  assert.equal(Object.keys(cfg).length, 10);
  assert.equal(cfg.user, 'root');
  assert.equal(cfg.protectSystem, 'opaque');
  assert.equal(cfg.noNewPrivileges, 'enabled');
  assert.equal(cfg.systemCallFilter, 'allowlist');
  assert.deepEqual(effectiveConfig(policy()), DEFAULTS);
  assert.equal(effectiveConfig(policy()) === DEFAULTS, false);
});

test('witness：每条规则码的探针在对应偏离下出见证（受控归因）', () => {
  const single = [
    ['SY101', { user: 'root' }, 'uid-root'],
    ['SY102', { noNewPrivileges: 'disabled' }, 'no-new-privs-off'],
    ['SY103', { execPrefix: 'privilege' }, 'exec-prefix'],
    ['SY104', { boundingSet: 'dangerous' }, 'capability-dangerous'],
    ['SY105', { readWritePaths: 'system' }, 'read-write-paths-system'],
    ['SY106', { protectSystem: 'full' }, 'protect-system-full-other'],
    ['SY107', { protectHome: 'no' }, 'protect-home-off'],
    ['SY108', { privateTmp: 'disabled' }, 'shared-tmp'],
    ['SY109', { restrictNamespaces: 'no' }, 'restrict-namespaces-off'],
    ['SY110', { systemCallFilter: 'denylist' }, 'syscall-filter-denylist'],
  ];
  for (const [code, mut, deciding] of single) {
    const ws = collectWitnesses(policy(mut));
    assert.equal(ws.length, 1, code);
    const w = ws[0];
    assert.equal(w.code, code, code);
    assert.equal(w.witness.kind, KIND_OF_CODE[code], code);
    assert.equal(w.witness.rootDial, Object.keys(mut)[0], code);
    assert.equal(w.witness.necessity, 'controlled', code);
    assert.equal(w.witness.allowed, true, code);
    assert.equal(w.witness.deciding, deciding, code);
    assert.equal(w.witness.bypassed, code === 'SY103', code);
    assert.equal(w.message.startsWith(`请求${describeRequest(PROBE_REQUESTS[code])}被放行：`), true, code);
    // 受控归因：只把根因 dial 改回默认值后，该探针不再命中
    const reset = resetDial(policy(mut), w.witness.rootDial);
    assert.deepEqual(collectWitnesses(reset), [], `${code} reset`);
  }
});

test('witness：默认值下 collectWitnesses 为空', () => {
  assert.deepEqual(collectWitnesses(policy()), []);
  assert.deepEqual(collectWitnesses(policy({ user: 'nonroot', readWritePaths: 'app-only' })), []);
  assert.deepEqual(collectWitnesses(policy({ user: 'opaque', protectSystem: 'opaque' })), []);
});

test('witness：见证字段完整（request / deciding / renderedDirectives / config）', () => {
  const p = policy({ user: 'root' });
  const [w] = collectWitnesses(p);
  assert.deepEqual(Object.keys(w), ['code', 'message', 'witness']);
  assert.deepEqual(Object.keys(w.witness), [
    'kind', 'rootDial', 'necessity', 'request', 'allowed', 'deciding', 'decidingDirective', 'bypassed',
    'isolated', 'effectiveUser', 'directivesTotal', 'renderedDirectives', 'config',
  ]);
  assert.deepEqual(w.witness.request, PROBE_REQUESTS.SY101);
  assert.equal(w.witness.rootDial, 'user');
  assert.equal(w.witness.decidingDirective, 'User=root');
  assert.equal(w.witness.effectiveUser, 'root');
  assert.equal(w.witness.isolated, null);
  assert.equal(w.witness.directivesTotal, 10);
  assert.deepEqual(w.witness.renderedDirectives, [
    'ExecStart=/usr/bin/acme-app --config /etc/acme/acme.conf', 'User=root', 'NoNewPrivileges=yes',
    'ProtectSystem=strict', 'ProtectHome=yes', 'PrivateTmp=yes', 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE',
    'RestrictNamespaces=yes', 'SystemCallFilter=@system-service', 'SystemCallErrorNumber=EPERM',
  ]);
  assert.equal(w.witness.renderedDirectives.length, w.witness.directivesTotal);
  assert.deepEqual(Object.keys(w.witness.config), DIAL_NAMES);
  assert.equal(w.witness.config.user, 'root');
  assert.equal(w.message, '请求读 /etc/shadow被放行：user=root 渲染出 User=root，服务以 uid 0 运行，读 /etc/shadow 通过 DAC 检查被放行');
  // SY108 的 isolated 字段为 false
  const [t] = collectWitnesses(policy({ privateTmp: 'disabled' }));
  assert.equal(t.witness.isolated, false);
  assert.equal(t.witness.decidingDirective, 'PrivateTmp=no');
  assert.equal(t.witness.directivesTotal, 10);
  // SY103 的 bypassed 为 true、effectiveUser 为 root
  const [x] = collectWitnesses(policy({ execPrefix: 'privilege' }));
  assert.equal(x.witness.bypassed, true);
  assert.equal(x.witness.effectiveUser, 'root');
  assert.equal(x.witness.decidingDirective, 'ExecStart=+/usr/bin/acme-app --config /etc/acme/acme.conf');
});

test('witness：SY106 两个取值与 SY110 两个取值各自出见证', () => {
  const full = collectWitnesses(policy({ protectSystem: 'full' }));
  assert.equal(full.length, 1);
  assert.equal(full[0].code, 'SY106');
  assert.equal(full[0].witness.deciding, 'protect-system-full-other');
  assert.equal(full[0].witness.decidingDirective, 'ProtectSystem=full');
  assert.equal(full[0].witness.renderedDirectives.includes('ProtectSystem=full'), true);
  assert.equal(full[0].message, '请求写 /opt/acme/hooks/on-start.sh被放行：protectSystem=full 只读 /usr、/boot、/efi、/etc（/opt 仍可写），no 不保护；写 /opt/acme/hooks/on-start.sh 被放行');
  const off = collectWitnesses(policy({ protectSystem: 'no' }));
  assert.equal(off.length, 1);
  assert.equal(off[0].code, 'SY106');
  assert.equal(off[0].witness.deciding, 'protect-system-off');
  assert.equal(off[0].witness.decidingDirective, 'ProtectSystem=no');
  const deny = collectWitnesses(policy({ systemCallFilter: 'denylist' }));
  assert.equal(deny.length, 1);
  assert.equal(deny[0].code, 'SY110');
  assert.equal(deny[0].witness.deciding, 'syscall-filter-denylist');
  assert.equal(deny[0].witness.decidingDirective, 'SystemCallFilter=~@mount @debug @raw-io');
  const none = collectWitnesses(policy({ systemCallFilter: 'none' }));
  assert.equal(none.length, 1);
  assert.equal(none[0].code, 'SY110');
  assert.equal(none[0].witness.deciding, 'syscall-filter-none');
  assert.equal(none[0].witness.decidingDirective, '（未配置 SystemCallFilter）');
  // protectSystem=strict 不出见证
  assert.deepEqual(collectWitnesses(policy({ protectSystem: 'strict' })), []);
  assert.deepEqual(collectWitnesses(policy({ systemCallFilter: 'allowlist' })), []);
});

test('witness：execPrefix=privilege 时其余探针不再出见证（吸收）', () => {
  const p = policy({
    execPrefix: 'privilege', user: 'root', noNewPrivileges: 'disabled', protectSystem: 'no', protectHome: 'no',
    privateTmp: 'disabled', readWritePaths: 'system', boundingSet: 'dangerous', restrictNamespaces: 'no',
    systemCallFilter: 'none',
  });
  const ws = collectWitnesses(p);
  assert.deepEqual(ws.map((w) => w.code), ['SY103']);
  assert.equal(ws[0].witness.deciding, 'exec-prefix');
  assert.equal(ws[0].witness.bypassed, true);
  // 探针求值本身仍会观测到 exec-prefix，但机制谓词不认它
  const ev = evaluateProbe({ code: 'SY101', own: 'user', values: ['root'], mechanism: (r) => r.allowed === true && r.deciding === 'uid-root' }, p);
  assert.equal(ev.res.deciding, 'exec-prefix');
  assert.equal(ev.res.allowed, true);
  assert.equal(ev.unit.execPrefix, 'privilege');
  const probe101 = { code: 'SY101', own: 'user', values: ['root'], mechanism: (r) => r.allowed === true && r.deciding === 'uid-root' };
  assert.equal(allowedFor(probe101, p), false);
  assert.equal(allowedFor(probe101, policy({ user: 'root' })), true);
  assert.equal(allowedFor(probe101, policy()), false);
});

test('witness：collectWitnesses 不修改策略对象且确定性', () => {
  const p = policy({ user: 'root', privateTmp: 'disabled', protectSystem: 'full' });
  const before = JSON.stringify(p);
  const a = collectWitnesses(p);
  const b = collectWitnesses(p);
  assert.equal(JSON.stringify(p), before);
  assert.equal(JSON.stringify(a), JSON.stringify(b));
  assert.deepEqual(a.map((w) => w.code), ['SY101', 'SY106', 'SY108']);
  assert.equal(a === b, false);
  assert.equal(a[0] === b[0], false);
});
