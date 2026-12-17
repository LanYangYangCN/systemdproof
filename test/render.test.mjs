import test from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy, setDial, SCHEMA } from '../src/policy.mjs';
import {
  UNIT_DESCRIPTION_TEXT, execStartFor, renderUnit, unitDirectives, renderedDirectiveCount, unitText,
} from '../src/render.mjs';
import {
  UNIT_NAME, UNIT_DESCRIPTION, EXEC_PATH, EXEC_ARGS, EXEC_PREFIX, SERVICE_USER, SERVICE_GROUP,
  SAFE_CAPABILITIES, DANGEROUS_CAPABILITIES, APP_WRITE_PATHS, SYSTEM_WRITE_PATHS,
} from '../src/systemd.mjs';

const policy = (mut = {}) => {
  let p = validatePolicy({ schema: SCHEMA, name: 't' });
  for (const [k, v] of Object.entries(mut)) p = setDial(p, k, v);
  return p;
};
const strict = () => renderUnit(policy());

test('render：renderUnit 按 dial 渲染规范 unit 结构', () => {
  const u = strict();
  assert.deepEqual(u, {
    name: UNIT_NAME,
    description: UNIT_DESCRIPTION_TEXT,
    execPrefix: 'none',
    execStart: `${EXEC_PATH} ${EXEC_ARGS.join(' ')}`,
    user: 'dynamic',
    noNewPrivileges: true,
    protectSystem: 'strict',
    protectHome: true,
    privateTmp: true,
    readWritePaths: [],
    capabilityBoundingSet: [...SAFE_CAPABILITIES],
    restrictNamespaces: true,
    systemCallFilter: 'allowlist',
  });
  assert.deepEqual(Object.keys(u), [
    'name', 'description', 'execPrefix', 'execStart', 'user', 'noNewPrivileges', 'protectSystem', 'protectHome',
    'privateTmp', 'readWritePaths', 'capabilityBoundingSet', 'restrictNamespaces', 'systemCallFilter',
  ]);
  assert.equal(UNIT_DESCRIPTION_TEXT, UNIT_DESCRIPTION);
});

test('render：unitDirectives 指令序固定', () => {
  assert.deepEqual(unitDirectives(strict()), [
    ['ExecStart', '/usr/bin/acme-app --config /etc/acme/acme.conf'],
    ['DynamicUser', 'yes'],
    ['NoNewPrivileges', 'yes'],
    ['ProtectSystem', 'strict'],
    ['ProtectHome', 'yes'],
    ['PrivateTmp', 'yes'],
    ['CapabilityBoundingSet', 'CAP_NET_BIND_SERVICE'],
    ['RestrictNamespaces', 'yes'],
    ['SystemCallFilter', '@system-service'],
    ['SystemCallErrorNumber', 'EPERM'],
  ]);
  assert.equal(renderedDirectiveCount(strict()), 10);
  const nonroot = unitDirectives(renderUnit(policy({ user: 'nonroot' })));
  assert.deepEqual(nonroot.slice(1, 3), [['User', SERVICE_USER], ['Group', SERVICE_GROUP]]);
  const root = unitDirectives(renderUnit(policy({ user: 'root' })));
  assert.deepEqual(root[1], ['User', 'root']);
  assert.equal(root.some(([k]) => k === 'DynamicUser'), false);
  assert.equal(root.some(([k]) => k === 'Group'), false);
  const priv = unitDirectives(renderUnit(policy({ execPrefix: 'privilege' })));
  assert.equal(priv[0][1], `${EXEC_PREFIX}${EXEC_PATH} ${EXEC_ARGS.join(' ')}`);
  assert.equal(priv[0][1].startsWith('+/usr/bin/acme-app --config /etc/acme/acme.conf'), true);
});

test('render：ReadWritePaths / CapabilityBoundingSet 按模式展开', () => {
  assert.deepEqual(strict().readWritePaths, []);
  assert.deepEqual(renderUnit(policy({ readWritePaths: 'app-only' })).readWritePaths, [...APP_WRITE_PATHS]);
  assert.deepEqual(renderUnit(policy({ readWritePaths: 'system' })).readWritePaths, [...SYSTEM_WRITE_PATHS, ...APP_WRITE_PATHS]);
  assert.deepEqual(strict().capabilityBoundingSet, ['CAP_NET_BIND_SERVICE']);
  assert.deepEqual(renderUnit(policy({ boundingSet: 'dangerous' })).capabilityBoundingSet, [
    ...SAFE_CAPABILITIES, ...DANGEROUS_CAPABILITIES,
  ]);
  const dirs = unitDirectives(renderUnit(policy({ readWritePaths: 'app-only', boundingSet: 'dangerous' })));
  assert.deepEqual(dirs.find(([k]) => k === 'ReadWritePaths'), ['ReadWritePaths', '/var/lib/acme /var/log/acme']);
  assert.deepEqual(dirs.find(([k]) => k === 'CapabilityBoundingSet'), [
    'CapabilityBoundingSet',
    'CAP_NET_BIND_SERVICE CAP_SYS_ADMIN CAP_NET_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_SYS_MODULE CAP_SETUID',
  ]);
  const sysDirs = unitDirectives(renderUnit(policy({ readWritePaths: 'system' })));
  assert.deepEqual(sysDirs.find(([k]) => k === 'ReadWritePaths'), ['ReadWritePaths', '/etc /usr /var/lib/acme /var/log/acme']);
  // none 不渲染 ReadWritePaths
  assert.equal(unitDirectives(strict()).some(([k]) => k === 'ReadWritePaths'), false);
});

test('render：SystemCallFilter 三种模式与 renderedDirectiveCount', () => {
  const allow = unitDirectives(strict());
  assert.deepEqual(allow.filter(([k]) => k.startsWith('SystemCall')), [
    ['SystemCallFilter', '@system-service'], ['SystemCallErrorNumber', 'EPERM'],
  ]);
  const deny = unitDirectives(renderUnit(policy({ systemCallFilter: 'denylist' })));
  assert.deepEqual(deny.filter(([k]) => k.startsWith('SystemCall')), [['SystemCallFilter', '~@mount @debug @raw-io']]);
  assert.equal(renderedDirectiveCount(renderUnit(policy({ systemCallFilter: 'denylist' }))), 9);
  const none = unitDirectives(renderUnit(policy({ systemCallFilter: 'none' })));
  assert.equal(none.some(([k]) => k.startsWith('SystemCall')), false);
  assert.equal(renderedDirectiveCount(renderUnit(policy({ systemCallFilter: 'none' }))), 8);
  const allDefects = policy({
    user: 'root', noNewPrivileges: 'disabled', protectSystem: 'no', protectHome: 'no', privateTmp: 'disabled',
    readWritePaths: 'system', boundingSet: 'dangerous', restrictNamespaces: 'no', systemCallFilter: 'none',
  });
  const dirs = unitDirectives(renderUnit(allDefects));
  assert.deepEqual(dirs.map(([k]) => k), [
    'ExecStart', 'User', 'NoNewPrivileges', 'ProtectSystem', 'ProtectHome', 'PrivateTmp', 'ReadWritePaths',
    'CapabilityBoundingSet', 'RestrictNamespaces',
  ]);
  assert.equal(renderedDirectiveCount(renderUnit(allDefects)), 9);
  // 布尔 dial 的渲染
  const flags = renderUnit(policy({ noNewPrivileges: 'disabled', protectHome: 'no', privateTmp: 'disabled', restrictNamespaces: 'no' }));
  assert.equal(flags.noNewPrivileges, false);
  assert.equal(flags.protectHome, false);
  assert.equal(flags.privateTmp, false);
  assert.equal(flags.restrictNamespaces, false);
  const flagDirs = unitDirectives(flags);
  assert.deepEqual(flagDirs.find(([k]) => k === 'NoNewPrivileges'), ['NoNewPrivileges', 'no']);
  assert.deepEqual(flagDirs.find(([k]) => k === 'ProtectHome'), ['ProtectHome', 'no']);
  assert.deepEqual(flagDirs.find(([k]) => k === 'PrivateTmp'), ['PrivateTmp', 'no']);
  assert.deepEqual(flagDirs.find(([k]) => k === 'RestrictNamespaces'), ['RestrictNamespaces', 'no']);
});

test('render：unitText 输出 [Unit] + [Service] 文本', () => {
  const text = unitText(strict());
  assert.equal(text, [
    '[Unit]',
    'Description=Acme App',
    '',
    '[Service]',
    'ExecStart=/usr/bin/acme-app --config /etc/acme/acme.conf',
    'DynamicUser=yes',
    'NoNewPrivileges=yes',
    'ProtectSystem=strict',
    'ProtectHome=yes',
    'PrivateTmp=yes',
    'CapabilityBoundingSet=CAP_NET_BIND_SERVICE',
    'RestrictNamespaces=yes',
    'SystemCallFilter=@system-service',
    'SystemCallErrorNumber=EPERM',
  ].join('\n'));
  assert.equal(text.split('\n').length, 14);
  const denyText = unitText(renderUnit(policy({ systemCallFilter: 'denylist', readWritePaths: 'app-only' })));
  assert.equal(denyText.includes('ReadWritePaths=/var/lib/acme /var/log/acme\n'), true);
  assert.equal(denyText.includes('SystemCallFilter=~@mount @debug @raw-io'), true);
  assert.equal(denyText.includes('SystemCallErrorNumber'), false);
});

test('render：execStartFor 与 UNIT_DESCRIPTION_TEXT', () => {
  assert.equal(execStartFor('none'), '/usr/bin/acme-app --config /etc/acme/acme.conf');
  assert.equal(execStartFor('privilege'), '+/usr/bin/acme-app --config /etc/acme/acme.conf');
  assert.equal(execStartFor('weird'), '/usr/bin/acme-app --config /etc/acme/acme.conf');
  assert.equal(UNIT_DESCRIPTION_TEXT, 'Acme App');
  assert.equal(renderUnit(policy({ execPrefix: 'privilege' })).execPrefix, 'privilege');
  assert.equal(renderUnit(policy({ execPrefix: 'privilege' })).execStart.startsWith('+'), true);
  assert.equal(renderUnit(policy()).execStart.startsWith('+'), false);
});

test('render：opaque dial 按默认值渲染', () => {
  const u = renderUnit(policy({ user: 'opaque', protectSystem: 'opaque', privateTmp: 'opaque', systemCallFilter: 'opaque' }));
  const d = strict();
  assert.equal(u.user, d.user);
  assert.equal(u.protectSystem, d.protectSystem);
  assert.equal(u.privateTmp, d.privateTmp);
  assert.equal(u.systemCallFilter, d.systemCallFilter);
  assert.deepEqual(u, d);
  // 显式默认值渲染与缺省一致
  const explicit = renderUnit(policy({
    user: 'dynamic', noNewPrivileges: 'enabled', protectSystem: 'strict', protectHome: 'yes', privateTmp: 'enabled',
    readWritePaths: 'none', boundingSet: 'safe', restrictNamespaces: 'yes', systemCallFilter: 'allowlist', execPrefix: 'none',
  }));
  assert.deepEqual(explicit, d);
  // 合法非默认取值
  assert.equal(renderUnit(policy({ protectSystem: 'full' })).protectSystem, 'full');
  assert.equal(renderUnit(policy({ protectSystem: 'no' })).protectSystem, 'no');
  assert.equal(renderUnit(policy({ boundingSet: 'dangerous' })).capabilityBoundingSet.length, 7);
});

test('render：renderUnit 不修改策略对象', () => {
  const p = policy({ user: 'root', readWritePaths: 'system', boundingSet: 'dangerous' });
  const before = JSON.stringify(p);
  const u = renderUnit(p);
  u.readWritePaths.push('/injected');
  u.capabilityBoundingSet.push('CAP_FAKE');
  assert.equal(JSON.stringify(p), before);
  const u2 = renderUnit(p);
  assert.deepEqual(u2.readWritePaths, ['/etc', '/usr', '/var/lib/acme', '/var/log/acme']);
  assert.equal(u2.capabilityBoundingSet.includes('CAP_FAKE'), false);
  assert.equal(renderUnit(p) === u2, false);
});
