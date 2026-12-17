import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SCHEMA, SECTIONS, OPAQUE, DIAL_SPECS, DEFAULTS, DIAL_NAMES, ENUM_DIAL_NAMES, validatePolicy,
  opaqueDials, getDial, clonePolicy, setDial,
} from '../src/policy.mjs';
import { PolicyError } from '../src/errors.mjs';

const base = (extra = {}) => ({ schema: SCHEMA, name: 't', ...extra });

test('policy：SCHEMA / SECTIONS / DIAL_SPECS 与默认值', () => {
  assert.equal(SCHEMA, 'systemdproof.policy.v1');
  assert.deepEqual(SECTIONS, ['process', 'filesystem', 'capabilities', 'kernel', 'execution']);
  assert.equal(OPAQUE, 'opaque');
  assert.equal(DIAL_SPECS.length, 10);
  assert.deepEqual(DIAL_SPECS.map((s) => s.name), [
    'user', 'noNewPrivileges', 'protectSystem', 'protectHome', 'privateTmp',
    'readWritePaths', 'boundingSet', 'restrictNamespaces', 'systemCallFilter', 'execPrefix',
  ]);
  assert.deepEqual(DIAL_SPECS.map((s) => s.section), [
    'process', 'process', 'filesystem', 'filesystem', 'filesystem',
    'filesystem', 'capabilities', 'kernel', 'kernel', 'execution',
  ]);
  assert.deepEqual(DEFAULTS, {
    user: 'dynamic', noNewPrivileges: 'enabled', protectSystem: 'strict', protectHome: 'yes',
    privateTmp: 'enabled', readWritePaths: 'none', boundingSet: 'safe', restrictNamespaces: 'yes',
    systemCallFilter: 'allowlist', execPrefix: 'none',
  });
  assert.deepEqual(DIAL_NAMES, DIAL_SPECS.map((s) => s.name));
  assert.deepEqual(ENUM_DIAL_NAMES, DIAL_NAMES);
  for (const spec of DIAL_SPECS) {
    assert.equal(spec.type, 'enum', spec.name);
    assert.equal(spec.values.includes(spec.default), true, spec.name);
    assert.deepEqual(Object.keys(spec), ['name', 'section', 'key', 'type', 'values', 'default'], spec.name);
  }
  assert.deepEqual(DIAL_SPECS.find((s) => s.name === 'user').values, ['dynamic', 'nonroot', 'root']);
  assert.deepEqual(DIAL_SPECS.find((s) => s.name === 'protectSystem').values, ['strict', 'full', 'no']);
  assert.deepEqual(DIAL_SPECS.find((s) => s.name === 'systemCallFilter').values, ['allowlist', 'denylist', 'none']);
});

test('policy：validatePolicy 缺省字段取默认值并固定键序', () => {
  const p = validatePolicy({ schema: SCHEMA });
  assert.equal(p.schema, SCHEMA);
  assert.equal(p.name, 'unnamed');
  assert.deepEqual(Object.keys(p), ['schema', 'name', ...SECTIONS]);
  assert.deepEqual(Object.keys(p.process), ['user', 'noNewPrivileges']);
  assert.deepEqual(Object.keys(p.filesystem), ['protectSystem', 'protectHome', 'privateTmp', 'readWritePaths']);
  assert.deepEqual(Object.keys(p.capabilities), ['boundingSet']);
  assert.deepEqual(Object.keys(p.kernel), ['restrictNamespaces', 'systemCallFilter']);
  assert.deepEqual(Object.keys(p.execution), ['execPrefix']);
  for (const name of DIAL_NAMES) assert.equal(getDial(p, name), DEFAULTS[name], name);
  assert.deepEqual(opaqueDials(p), []);
});

test('policy：validatePolicy 归一显式字段与 opaque', () => {
  const p = validatePolicy(base({
    process: { user: 'root', noNewPrivileges: 'disabled' },
    filesystem: { protectSystem: 'opaque', protectHome: 'no', privateTmp: 'disabled', readWritePaths: 'system' },
    capabilities: { boundingSet: 'dangerous' },
    kernel: { restrictNamespaces: 'no', systemCallFilter: 'opaque' },
    execution: { execPrefix: 'privilege' },
  }));
  assert.equal(p.name, 't');
  assert.equal(p.process.user, 'root');
  assert.equal(p.process.noNewPrivileges, 'disabled');
  assert.equal(p.filesystem.protectSystem, 'opaque');
  assert.equal(p.filesystem.protectHome, 'no');
  assert.equal(p.filesystem.privateTmp, 'disabled');
  assert.equal(p.filesystem.readWritePaths, 'system');
  assert.equal(p.capabilities.boundingSet, 'dangerous');
  assert.equal(p.kernel.restrictNamespaces, 'no');
  assert.equal(p.kernel.systemCallFilter, 'opaque');
  assert.equal(p.execution.execPrefix, 'privilege');
  assert.deepEqual(opaqueDials(p), ['protectSystem', 'systemCallFilter']);
  // 部分 section 显式给出时，其余 dial 仍取默认值
  const q = validatePolicy(base({ process: { user: 'nonroot' } }));
  assert.equal(q.process.user, 'nonroot');
  assert.equal(q.process.noNewPrivileges, 'enabled');
  assert.equal(q.filesystem.protectSystem, 'strict');
  assert.equal(q.execution.execPrefix, 'none');
});

test('policy：validatePolicy 拒绝非法策略（PolicyError）', () => {
  const bad = [
    [[], '策略必须是 JSON 对象'],
    ['x', '策略必须是 JSON 对象'],
    [null, '策略必须是 JSON 对象'],
    [{ name: 'x' }, 'schema 必须是 "systemdproof.policy.v1"（收到 undefined）'],
    [{ schema: 'systemdproof.policy.v2', name: 'x' }, 'schema 必须是 "systemdproof.policy.v1"（收到 "systemdproof.policy.v2"）'],
    [{ schema: SCHEMA, name: 'x', extra: 1 }, '策略里不认识的字段：extra'],
    [{ schema: SCHEMA, name: '' }, 'name 必须是非空字符串'],
    [{ schema: SCHEMA, name: 123 }, 'name 必须是非空字符串'],
    [{ schema: SCHEMA, name: 'x', process: [] }, 'process 必须是 JSON 对象'],
    [{ schema: SCHEMA, name: 'x', process: { userName: 'root' } }, 'process 里不认识的字段：userName'],
    [{ schema: SCHEMA, name: 'x', filesystem: { tmp: 'yes' } }, 'filesystem 里不认识的字段：tmp'],
    [{ schema: SCHEMA, name: 'x', process: { user: 'nobody' } }, 'user 必须是 dynamic / nonroot / root 或 "opaque"（收到 "nobody"）'],
    [{ schema: SCHEMA, name: 'x', process: { user: 'OPAQUE' } }, 'user 必须是 dynamic / nonroot / root 或 "opaque"（收到 "OPAQUE"）'],
    [{ schema: SCHEMA, name: 'x', process: { noNewPrivileges: true } }, 'noNewPrivileges 必须是 enabled / disabled 或 "opaque"（收到 true）'],
    [{ schema: SCHEMA, name: 'x', filesystem: { protectSystem: 'partial' } }, 'protectSystem 必须是 strict / full / no 或 "opaque"（收到 "partial"）'],
    [{ schema: SCHEMA, name: 'x', filesystem: { protectHome: 'true' } }, 'protectHome 必须是 yes / no 或 "opaque"（收到 "true"）'],
    [{ schema: SCHEMA, name: 'x', filesystem: { privateTmp: 'on' } }, 'privateTmp 必须是 enabled / disabled 或 "opaque"（收到 "on"）'],
    [{ schema: SCHEMA, name: 'x', filesystem: { readWritePaths: 'all' } }, 'readWritePaths 必须是 none / app-only / system 或 "opaque"（收到 "all"）'],
    [{ schema: SCHEMA, name: 'x', capabilities: { boundingSet: 'all' } }, 'boundingSet 必须是 safe / dangerous 或 "opaque"（收到 "all"）'],
    [{ schema: SCHEMA, name: 'x', kernel: { restrictNamespaces: 'maybe' } }, 'restrictNamespaces 必须是 yes / no 或 "opaque"（收到 "maybe"）'],
    [{ schema: SCHEMA, name: 'x', kernel: { systemCallFilter: 'seccomp' } }, 'systemCallFilter 必须是 allowlist / denylist / none 或 "opaque"（收到 "seccomp"）'],
    [{ schema: SCHEMA, name: 'x', execution: { execPrefix: 'plus' } }, 'execPrefix 必须是 none / privilege 或 "opaque"（收到 "plus"）'],
  ];
  for (const [raw, message] of bad) {
    assert.throws(() => validatePolicy(raw), (e) => {
      assert.equal(e instanceof PolicyError, true);
      assert.equal(e.code, 'ERR_POLICY');
      assert.equal(e.message, message);
      return true;
    }, JSON.stringify(raw));
  }
});

test('policy：opaqueDials 按 DIAL_SPECS 顺序', () => {
  const p = validatePolicy(base({
    process: { user: 'opaque' },
    filesystem: { protectHome: 'opaque' },
    kernel: { systemCallFilter: 'opaque' },
  }));
  assert.deepEqual(opaqueDials(p), ['user', 'protectHome', 'systemCallFilter']);
  assert.deepEqual(opaqueDials(validatePolicy(base())), []);
});

test('policy：getDial / clonePolicy / setDial', () => {
  const p = validatePolicy(base({ process: { user: 'root' } }));
  assert.equal(getDial(p, 'user'), 'root');
  assert.equal(getDial(p, 'execPrefix'), 'none');
  assert.throws(() => getDial(p, 'nope'), (e) => e instanceof PolicyError && e.message === '未登记的 dial：nope');
  const c = clonePolicy(p);
  assert.deepEqual(c, p);
  assert.equal(c === p, false);
  assert.equal(c.process === p.process, false);
  const q = setDial(p, 'user', 'nonroot');
  assert.equal(q.process.user, 'nonroot');
  assert.equal(p.process.user, 'root');
  assert.equal(q.schema, SCHEMA);
  assert.equal(q.name, 't');
  assert.equal(setDial(p, 'systemCallFilter', 'opaque').kernel.systemCallFilter, 'opaque');
  assert.throws(() => setDial(p, 'nope', 'x'), (e) => e instanceof PolicyError && e.message === '未登记的 dial：nope');
  // clonePolicy 不改原对象；setDial 在部分 section 上也保持全部 dial
  assert.equal(p.process.user, 'root');
  assert.deepEqual(Object.keys(q.filesystem), ['protectSystem', 'protectHome', 'privateTmp', 'readWritePaths']);
});
