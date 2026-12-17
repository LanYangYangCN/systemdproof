import test from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy, setDial, SCHEMA, DIAL_NAMES } from '../src/policy.mjs';
import { OBLIGATION_SPECS, provePolicy } from '../src/proof.mjs';
import { RULES_BY_CODE } from '../src/rules.mjs';

const policy = (mut = {}) => {
  let p = validatePolicy({ schema: SCHEMA, name: 't' });
  for (const [k, v] of Object.entries(mut)) p = setDial(p, k, v);
  return p;
};
const ob = (res, id) => res.obligations.find((o) => o.id === id);
const statusOf = (mut, id) => ob(provePolicy(policy(mut)), id).status;

test('proof：OBLIGATION_SPECS 共 10 条且码与 dial 映射固定', () => {
  assert.equal(OBLIGATION_SPECS.length, 10);
  assert.deepEqual(OBLIGATION_SPECS.map((s) => s.id), [
    'P-USER-NOT-ROOT', 'P-NO-NEW-PRIVS', 'P-EXEC-NO-PREFIX', 'P-CAPABILITY-SAFE', 'P-RW-PATHS-BOUNDED',
    'P-PROTECT-SYSTEM', 'P-PROTECT-HOME', 'P-PRIVATE-TMP', 'P-RESTRICT-NAMESPACES', 'P-SYSCALL-ALLOWLIST',
  ]);
  assert.deepEqual(OBLIGATION_SPECS.map((s) => s.code), [
    'SY101', 'SY102', 'SY103', 'SY104', 'SY105', 'SY106', 'SY107', 'SY108', 'SY109', 'SY110',
  ]);
  assert.deepEqual(OBLIGATION_SPECS.map((s) => s.dependsOn), [
    ['user'], ['noNewPrivileges'], ['execPrefix'], ['boundingSet'], ['readWritePaths'],
    ['protectSystem'], ['protectHome'], ['privateTmp'], ['restrictNamespaces'], ['systemCallFilter'],
  ]);
  for (const s of OBLIGATION_SPECS) {
    assert.deepEqual(Object.keys(s), ['id', 'code', 'claim', 'dependsOn'], s.id);
    assert.equal(typeof s.claim, 'string', s.id);
    assert.equal(s.claim.length > 0, true, s.id);
    assert.equal(RULES_BY_CODE.get(s.code).breach, true, s.id);
    assert.equal(DIAL_NAMES.includes(s.dependsOn[0]), true, s.id);
  }
  assert.equal(new Set(OBLIGATION_SPECS.map((s) => s.id)).size, 10);
  assert.equal(new Set(OBLIGATION_SPECS.map((s) => s.code)).size, 10);
});

test('proof：严格策略 10 条义务全部 sound', () => {
  const res = provePolicy(policy());
  assert.equal(res.status, 'sound');
  assert.deepEqual(res.opaqueDials, []);
  assert.equal(res.obligations.length, 10);
  assert.deepEqual(res.obligations.map((o) => o.id), OBLIGATION_SPECS.map((s) => s.id));
  for (const o of res.obligations) {
    assert.equal(o.status, 'sound', o.id);
    assert.equal(typeof o.detail, 'string', o.id);
    assert.equal(o.detail.length > 0, true, o.id);
    assert.deepEqual(Object.keys(o), ['id', 'claim', 'status', 'detail'], o.id);
  }
  assert.equal(ob(res, 'P-USER-NOT-ROOT').detail, 'user=dynamic：服务以非 root 身份运行');
  assert.equal(ob(res, 'P-NO-NEW-PRIVS').detail, 'noNewPrivileges=enabled：NoNewPrivileges=yes，setuid 程序无法提权');
  assert.equal(ob(res, 'P-EXEC-NO-PREFIX').detail, 'execPrefix=none：ExecStart 不带前缀，沙箱指令生效');
  assert.equal(ob(res, 'P-CAPABILITY-SAFE').detail, 'boundingSet=safe：CapabilityBoundingSet 只含 CAP_NET_BIND_SERVICE');
  assert.equal(ob(res, 'P-RW-PATHS-BOUNDED').detail, 'readWritePaths=none：ReadWritePaths 不涉及系统路径');
  assert.equal(ob(res, 'P-PROTECT-SYSTEM').detail, 'protectSystem=strict：整个文件系统只读（除 ReadWritePaths 显式放开）');
  assert.equal(ob(res, 'P-PROTECT-HOME').detail, 'protectHome=yes：/home、/root、/run/user 被隐藏');
  assert.equal(ob(res, 'P-PRIVATE-TMP').detail, 'privateTmp=enabled：/tmp 与 /var/tmp 是服务私有 tmpfs');
  assert.equal(ob(res, 'P-RESTRICT-NAMESPACES').detail, 'restrictNamespaces=yes：禁止创建新命名空间');
  assert.equal(ob(res, 'P-SYSCALL-ALLOWLIST').detail, 'systemCallFilter=allowlist：SystemCallFilter=@system-service 白名单之外的系统调用被 EPERM 拒绝');
});

test('proof：每个 dial 的偏离只让对应义务 unsound', () => {
  const cases = [
    [{ user: 'root' }, 'P-USER-NOT-ROOT', 'SY101'],
    [{ noNewPrivileges: 'disabled' }, 'P-NO-NEW-PRIVS', 'SY102'],
    [{ execPrefix: 'privilege' }, 'P-EXEC-NO-PREFIX', 'SY103'],
    [{ boundingSet: 'dangerous' }, 'P-CAPABILITY-SAFE', 'SY104'],
    [{ readWritePaths: 'system' }, 'P-RW-PATHS-BOUNDED', 'SY105'],
    [{ protectSystem: 'full' }, 'P-PROTECT-SYSTEM', 'SY106'],
    [{ protectSystem: 'no' }, 'P-PROTECT-SYSTEM', 'SY106'],
    [{ protectHome: 'no' }, 'P-PROTECT-HOME', 'SY107'],
    [{ privateTmp: 'disabled' }, 'P-PRIVATE-TMP', 'SY108'],
    [{ restrictNamespaces: 'no' }, 'P-RESTRICT-NAMESPACES', 'SY109'],
    [{ systemCallFilter: 'denylist' }, 'P-SYSCALL-ALLOWLIST', 'SY110'],
    [{ systemCallFilter: 'none' }, 'P-SYSCALL-ALLOWLIST', 'SY110'],
  ];
  for (const [mut, id, code] of cases) {
    const res = provePolicy(policy(mut));
    assert.equal(res.status, 'unsound', JSON.stringify(mut));
    const unsound = res.obligations.filter((o) => o.status === 'unsound');
    assert.deepEqual(unsound.map((o) => o.id), [id], JSON.stringify(mut));
    const spec = OBLIGATION_SPECS.find((s) => s.id === id);
    assert.equal(spec.code, code);
    assert.equal(res.obligations.length, 10);
  }
  // 非默认但不构成缺口的取值保持 sound
  assert.equal(statusOf({ user: 'nonroot' }, 'P-USER-NOT-ROOT'), 'sound');
  assert.equal(statusOf({ readWritePaths: 'app-only' }, 'P-RW-PATHS-BOUNDED'), 'sound');
  assert.equal(ob(provePolicy(policy({ user: 'nonroot' })), 'P-USER-NOT-ROOT').detail, 'user=nonroot：服务以非 root 身份运行');
  assert.equal(ob(provePolicy(policy({ readWritePaths: 'app-only' })), 'P-RW-PATHS-BOUNDED').detail, 'readWritePaths=app-only：ReadWritePaths 不涉及系统路径');
  // 两条义务同时 unsound 时按 OBLIGATION_SPECS 顺序排列
  const two = provePolicy(policy({ privateTmp: 'disabled', user: 'root' }));
  assert.deepEqual(two.obligations.filter((o) => o.status === 'unsound').map((o) => o.id), ['P-USER-NOT-ROOT', 'P-PRIVATE-TMP']);
  assert.equal(two.status, 'unsound');
});

test('proof：execPrefix=privilege 吸收其余义务，只留 P-EXEC-NO-PREFIX unsound', () => {
  const mut = {
    execPrefix: 'privilege', user: 'root', noNewPrivileges: 'disabled', protectSystem: 'no', protectHome: 'no',
    privateTmp: 'disabled', readWritePaths: 'system', boundingSet: 'dangerous', restrictNamespaces: 'no',
    systemCallFilter: 'none',
  };
  const res = provePolicy(policy(mut));
  assert.equal(res.status, 'unsound');
  assert.equal(res.obligations.length, 10);
  assert.equal(ob(res, 'P-EXEC-NO-PREFIX').status, 'unsound');
  assert.equal(ob(res, 'P-EXEC-NO-PREFIX').detail, 'execPrefix=privilege：ExecStart 带 + 前缀，进程以完整权限运行，全部沙箱指令对该命令行不生效');
  for (const spec of OBLIGATION_SPECS) {
    if (spec.id === 'P-EXEC-NO-PREFIX') continue;
    const o = ob(res, spec.id);
    assert.equal(o.status, 'sound', spec.id);
    assert.equal(o.detail, 'execPrefix=privilege：ExecStart 的 + 前缀以完整权限运行，该缺口由 SY103 吸收', spec.id);
  }
  // 仅 execPrefix=privilege 时其余义务本来就 sound，但 detail 必须换成「由 SY103 吸收」
  const only = provePolicy(policy({ execPrefix: 'privilege' }));
  assert.equal(ob(only, 'P-USER-NOT-ROOT').detail.includes('由 SY103 吸收'), true);
  assert.deepEqual(only.obligations.filter((o) => o.status === 'unsound').map((o) => o.id), ['P-EXEC-NO-PREFIX']);
});

test('proof：opaque dial 产生 OPAQUE-* 条目与 unproven 义务', () => {
  const res = provePolicy(policy({ user: 'opaque', privateTmp: 'opaque' }));
  assert.equal(res.status, 'unproven');
  assert.deepEqual(res.opaqueDials, ['user', 'privateTmp']);
  assert.equal(res.obligations.length, 12);
  assert.deepEqual(res.obligations.slice(0, 2).map((o) => o.id), ['OPAQUE-user', 'OPAQUE-privateTmp']);
  for (const o of res.obligations.slice(0, 2)) {
    assert.equal(o.status, 'unproven');
    assert.equal(o.claim, `dial ${o.id.slice('OPAQUE-'.length)} 的取值不在模型内（opaque）`);
    assert.equal(o.detail, `${o.id.slice('OPAQUE-'.length)} 标为 opaque：该处行为无法从策略文本判读`);
  }
  assert.deepEqual(res.obligations.slice(2).map((o) => o.id), OBLIGATION_SPECS.map((s) => s.id));
  assert.equal(ob(res, 'P-USER-NOT-ROOT').status, 'unproven');
  assert.equal(ob(res, 'P-USER-NOT-ROOT').detail, 'user 标为 opaque：该义务无法证明');
  assert.equal(ob(res, 'P-PRIVATE-TMP').status, 'unproven');
  assert.equal(ob(res, 'P-PRIVATE-TMP').detail, 'privateTmp 标为 opaque：该义务无法证明');
  for (const id of ['P-NO-NEW-PRIVS', 'P-EXEC-NO-PREFIX', 'P-CAPABILITY-SAFE', 'P-RW-PATHS-BOUNDED', 'P-PROTECT-SYSTEM', 'P-PROTECT-HOME', 'P-RESTRICT-NAMESPACES', 'P-SYSCALL-ALLOWLIST']) {
    assert.equal(ob(res, id).status, 'sound', id);
  }
  // opaque 与 unsound 并存：status 合成 unsound 优先
  const mixed = provePolicy(policy({ user: 'opaque', boundingSet: 'dangerous' }));
  assert.equal(mixed.status, 'unsound');
  assert.equal(ob(mixed, 'P-USER-NOT-ROOT').status, 'unproven');
  assert.equal(ob(mixed, 'P-CAPABILITY-SAFE').status, 'unsound');
  // opaque 的 execPrefix：P-EXEC-NO-PREFIX 也 unproven，其余按默认值判
  const op = provePolicy(policy({ execPrefix: 'opaque' }));
  assert.equal(op.status, 'unproven');
  assert.equal(ob(op, 'P-EXEC-NO-PREFIX').status, 'unproven');
  assert.equal(ob(op, 'P-USER-NOT-ROOT').status, 'sound');
  assert.equal(ob(op, 'P-USER-NOT-ROOT').detail, 'user=dynamic：服务以非 root 身份运行');
  assert.equal(ob(op, 'P-EXEC-NO-PREFIX').detail, 'execPrefix 标为 opaque：该义务无法证明');
});

test('proof：provePolicy 的 status 合成与 opaqueDials', () => {
  const ok = provePolicy(policy());
  assert.deepEqual(Object.keys(ok), ['status', 'obligations', 'opaqueDials']);
  assert.deepEqual(ok.opaqueDials, []);
  // 全 10 个 dial 都 opaque：10 条 OPAQUE-* + 10 条 unproven 义务
  const mut = {};
  for (const name of DIAL_NAMES) mut[name] = 'opaque';
  const all = provePolicy(policy(mut));
  assert.equal(all.status, 'unproven');
  assert.equal(all.obligations.length, 20);
  assert.deepEqual(all.obligations.slice(0, 10).map((o) => o.id), DIAL_NAMES.map((n) => `OPAQUE-${n}`));
  assert.deepEqual(all.obligations.slice(10).map((o) => o.status), Array(10).fill('unproven'));
  assert.deepEqual(all.opaqueDials, DIAL_NAMES);
  // 每份 opaque 义务都指向具体 dial
  for (const n of DIAL_NAMES) {
    assert.equal(all.obligations.slice(0, 10).find((o) => o.id === `OPAQUE-${n}`).detail, `${n} 标为 opaque：该处行为无法从策略文本判读`);
  }
});

test('proof：provePolicy 不修改策略对象且确定性', () => {
  const p = policy({ user: 'opaque', protectSystem: 'full' });
  const before = JSON.stringify(p);
  const a = provePolicy(p);
  const b = provePolicy(p);
  assert.equal(JSON.stringify(p), before);
  assert.equal(JSON.stringify(a), JSON.stringify(b));
  assert.equal(a.obligations === b.obligations, false);
});
