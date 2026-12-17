import test from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy, setDial, SCHEMA, DIAL_NAMES, DIAL_SPECS } from '../src/policy.mjs';
import {
  OBLIGATION_CODES, CODE_TO_OBLIGATION, crossCheck, auditPolicy,
} from '../src/audit.mjs';
import { OBLIGATION_SPECS } from '../src/proof.mjs';
import { collectWitnesses } from '../src/witness.mjs';
import { RULES, RULE_ORDER } from '../src/rules.mjs';

const policy = (mut = {}, name = 't') => {
  let p = validatePolicy({ schema: SCHEMA, name });
  for (const [k, v] of Object.entries(mut)) p = setDial(p, k, v);
  return p;
};
const codesOf = (res) => res.findings.map((f) => f.code);

test('audit：OBLIGATION_CODES 与 CODE_TO_OBLIGATION 的映射固定', () => {
  assert.deepEqual(OBLIGATION_CODES, {
    'P-USER-NOT-ROOT': ['SY101'],
    'P-NO-NEW-PRIVS': ['SY102'],
    'P-EXEC-NO-PREFIX': ['SY103'],
    'P-CAPABILITY-SAFE': ['SY104'],
    'P-RW-PATHS-BOUNDED': ['SY105'],
    'P-PROTECT-SYSTEM': ['SY106'],
    'P-PROTECT-HOME': ['SY107'],
    'P-PRIVATE-TMP': ['SY108'],
    'P-RESTRICT-NAMESPACES': ['SY109'],
    'P-SYSCALL-ALLOWLIST': ['SY110'],
  });
  assert.equal(CODE_TO_OBLIGATION.size, 10);
  for (const spec of OBLIGATION_SPECS) {
    assert.equal(CODE_TO_OBLIGATION.get(spec.code), spec.id, spec.code);
    assert.deepEqual(OBLIGATION_CODES[spec.id], [spec.code]);
  }
  assert.equal(CODE_TO_OBLIGATION.has('SY111'), false);
  assert.equal(CODE_TO_OBLIGATION.has('SY112'), false);
  assert.equal(CODE_TO_OBLIGATION.has('SY999'), false);
});

test('audit：严格策略 —— 结论 sound、无发现、无见证', () => {
  const res = auditPolicy(policy({}, 'strict-baseline'));
  assert.deepEqual(Object.keys(res), ['policy', 'proof', 'witnesses', 'findings', 'opaqueDials', 'verdict']);
  assert.equal(res.policy, 'strict-baseline');
  assert.equal(res.verdict, 'sound');
  assert.deepEqual(res.findings, []);
  assert.deepEqual(res.witnesses, []);
  assert.deepEqual(res.opaqueDials, []);
  assert.equal(res.proof.status, 'sound');
  assert.equal(res.proof.obligations.length, 10);
  assert.equal(res.proof.obligations.every((o) => o.status === 'sound'), true);
});

test('audit：单缺陷策略 —— 发现字段、subject 与 witness 一致', () => {
  const res = auditPolicy(policy({ user: 'root' }, 'sy101-root-user'));
  assert.equal(res.verdict, 'bypassable');
  assert.equal(res.findings.length, 1);
  const f = res.findings[0];
  assert.deepEqual(Object.keys(f), ['code', 'layer', 'severity', 'title', 'subject', 'message', 'witness']);
  assert.equal(f.code, 'SY101');
  assert.equal(f.layer, 'identity');
  assert.equal(f.severity, 'critical');
  assert.equal(f.title, 'root-user');
  assert.equal(f.subject, 'user');
  assert.equal(f.witness.rootDial, 'user');
  assert.equal(f.witness.kind, 'root-user');
  assert.equal(f.witness.necessity, 'controlled');
  assert.equal(f.message, '请求读 /etc/shadow被放行：user=root 渲染出 User=root，服务以 uid 0 运行，读 /etc/shadow 通过 DAC 检查被放行');
  assert.equal(res.witnesses.length, 1);
  assert.equal(res.witnesses[0].code, 'SY101');
  assert.equal(res.witnesses[0].message, f.message);
  assert.equal(res.witnesses[0].witness, f.witness);
  assert.equal(res.proof.status, 'unsound');
  assert.deepEqual(res.proof.obligations.filter((o) => o.status === 'unsound').map((o) => o.id), ['P-USER-NOT-ROOT']);
});

test('audit：多缺陷按规则表顺序排列，subject 均为根因 dial', () => {
  const res = auditPolicy(policy({ privateTmp: 'disabled', user: 'root', protectHome: 'no', noNewPrivileges: 'disabled' }, 'multi-defect'));
  assert.equal(res.verdict, 'bypassable');
  assert.deepEqual(codesOf(res), ['SY101', 'SY102', 'SY107', 'SY108']);
  assert.deepEqual(res.findings.map((f) => f.subject), ['user', 'noNewPrivileges', 'protectHome', 'privateTmp']);
  assert.deepEqual(res.findings.map((f) => f.witness.kind), ['root-user', 'no-new-privs-off', 'home-exposed', 'shared-tmp']);
  assert.deepEqual(res.witnesses.map((w) => w.code), ['SY101', 'SY102', 'SY107', 'SY108']);
  for (const f of res.findings) assert.equal(f.subject, f.witness.rootDial, f.code);
  // 规则表顺序与 RULE_ORDER 一致
  const orders = res.findings.map((f) => RULE_ORDER.get(f.code));
  assert.deepEqual(orders, [...orders].sort((a, b) => a - b));
  // 全部 9 个可同时触发的缺陷（execPrefix=none 时 SY103 不触发）
  const all = auditPolicy(policy({
    user: 'root', noNewPrivileges: 'disabled', protectSystem: 'no', protectHome: 'no', privateTmp: 'disabled',
    readWritePaths: 'system', boundingSet: 'dangerous', restrictNamespaces: 'no', systemCallFilter: 'none',
  }, 'all-defects'));
  assert.deepEqual(codesOf(all), ['SY101', 'SY102', 'SY104', 'SY105', 'SY106', 'SY107', 'SY108', 'SY109', 'SY110']);
  assert.equal(all.witnesses.length, 9);
  assert.equal(all.proof.obligations.length, 10);
  assert.equal(all.proof.status, 'unsound');
});

test('audit：opaque 策略 —— 只出 SY111，结论 unproven，退出码 3', () => {
  const res = auditPolicy(policy({ user: 'opaque' }, 'opaque-user'));
  assert.equal(res.verdict, 'unproven');
  assert.deepEqual(codesOf(res), ['SY111']);
  const f = res.findings[0];
  assert.deepEqual(Object.keys(f), ['code', 'layer', 'severity', 'title', 'subject', 'message']);
  assert.equal(f.layer, 'meta');
  assert.equal(f.severity, 'unproven');
  assert.equal(f.title, 'opaque-dial');
  assert.equal(f.subject, 'policy');
  assert.equal(f.message, '策略声明了模型外行为：user');
  assert.deepEqual(res.witnesses, []);
  assert.deepEqual(res.opaqueDials, ['user']);
  assert.equal(res.proof.status, 'unproven');
  assert.equal(res.proof.obligations.length, 11);
  assert.equal(res.proof.obligations[0].id, 'OPAQUE-user');
  assert.equal(res.proof.obligations.find((o) => o.id === 'P-USER-NOT-ROOT').status, 'unproven');
});

test('audit：缺陷与 opaque 并存 —— bypassable 优先，发现含 SY111 与见证', () => {
  const res = auditPolicy(policy({ user: 'root', privateTmp: 'opaque' }, 'opaque-and-breach'));
  assert.equal(res.verdict, 'bypassable');
  assert.deepEqual(codesOf(res), ['SY101', 'SY111']);
  assert.equal(res.witnesses.length, 1);
  assert.equal(res.witnesses[0].code, 'SY101');
  assert.deepEqual(res.opaqueDials, ['privateTmp']);
  assert.equal(res.proof.status, 'unsound');
  assert.equal(res.proof.obligations.length, 11);
  const meta = res.findings[1];
  assert.equal(meta.message, '策略声明了模型外行为：privateTmp');
  assert.equal('witness' in meta, false);
  assert.equal(res.findings[0].subject, 'user');
  assert.equal(res.findings[0].witness.kind, 'root-user');
  // 多个 opaque dial 时文案按 DIAL_SPECS 顺序
  const multi = auditPolicy(policy({ systemCallFilter: 'opaque', restrictNamespaces: 'opaque', user: 'opaque' }, 'opaque-multi'));
  assert.equal(multi.verdict, 'unproven');
  assert.equal(multi.findings[0].message, '策略声明了模型外行为：user、restrictNamespaces、systemCallFilter');
  assert.deepEqual(multi.opaqueDials, ['user', 'restrictNamespaces', 'systemCallFilter']);
  assert.equal(multi.proof.obligations.length, 13);
  assert.deepEqual(multi.proof.obligations.slice(0, 3).map((o) => o.id), ['OPAQUE-user', 'OPAQUE-restrictNamespaces', 'OPAQUE-systemCallFilter']);
});

test('audit：多个 opaque dial 的 SY111 文案按 DIAL_SPECS 顺序', () => {
  const mut = {};
  for (const name of [...DIAL_NAMES].reverse()) mut[name] = 'opaque';
  const res = auditPolicy(policy(mut, 'all-opaque'));
  assert.equal(res.verdict, 'unproven');
  assert.deepEqual(codesOf(res), ['SY111']);
  assert.equal(res.findings[0].message, `策略声明了模型外行为：${DIAL_NAMES.join('、')}`);
  assert.deepEqual(res.opaqueDials, DIAL_NAMES);
  assert.equal(res.proof.obligations.length, 20);
  assert.equal(res.proof.status, 'unproven');
  assert.deepEqual(res.witnesses, []);
  assert.equal(DIAL_SPECS.length, 10);
  // 单个 opaque dial 的文案
  for (const name of DIAL_NAMES) {
    const one = auditPolicy(policy({ [name]: 'opaque' }, `opaque-${name}`));
    assert.equal(one.findings[0].message, `策略声明了模型外行为：${name}`, name);
    assert.deepEqual(one.opaqueDials, [name], name);
    assert.equal(one.proof.obligations.length, 11, name);
  }
});

test('audit：crossCheck 第一条判据 —— 义务 unsound 但没有见证', () => {
  const proof = { status: 'unsound', obligations: [{ id: 'P-USER-NOT-ROOT', status: 'unsound' }] };
  assert.equal(
    crossCheck(proof, [], []),
    '义务 P-USER-NOT-ROOT 判 unsound，但没有构造出任何对应规则码（SY101）的见证',
  );
  const proof2 = { status: 'unsound', obligations: [{ id: 'P-SYSCALL-ALLOWLIST', status: 'unsound' }, { id: 'P-PRIVATE-TMP', status: 'unsound' }] };
  assert.equal(
    crossCheck(proof2, [{ code: 'SY110', witness: { kind: 'syscall-filter-not-allowlist' } }], []),
    '义务 P-PRIVATE-TMP 判 unsound，但没有构造出任何对应规则码（SY108）的见证',
  );
  assert.equal(
    crossCheck({ status: 'sound', obligations: [{ id: 'P-USER-NOT-ROOT', status: 'sound' }] }, [], []),
    null,
  );
  assert.equal(
    crossCheck({ status: 'unproven', obligations: [{ id: 'P-USER-NOT-ROOT', status: 'unproven' }] }, [], []),
    null,
  );
});

test('audit：crossCheck 第二条判据 —— 有见证但证明判 sound', () => {
  const proof = { status: 'sound', obligations: [{ id: 'P-USER-NOT-ROOT', status: 'sound' }] };
  assert.equal(
    crossCheck(proof, [{ code: 'SY101', witness: { kind: 'root-user' } }], []),
    '存在 1 条见证，但结构证明判定 sound',
  );
  assert.equal(
    crossCheck(proof, [{ code: 'SY101', witness: { kind: 'root-user' } }, { code: 'SY102', witness: { kind: 'no-new-privs-off' } }], []),
    '存在 2 条见证，但结构证明判定 sound',
  );
  assert.equal(
    crossCheck({ status: 'unproven', obligations: [] }, [{ code: 'SY101', witness: { kind: 'root-user' } }], []),
    null,
  );
});

test('audit：crossCheck 第三条判据 —— 发现缺少见证或形态不符', () => {
  const soundProof = { status: 'unsound', obligations: [{ id: 'P-USER-NOT-ROOT', status: 'unsound' }] };
  const finding = (w) => ({ code: 'SY101', severity: 'critical', layer: 'identity', title: 'root-user', subject: 'user', message: 'm', ...(w ? { witness: w } : {}) });
  assert.equal(
    crossCheck(soundProof, [{ code: 'SY101', witness: { kind: 'root-user' } }], [finding(null)]),
    '发现 SY101 缺少对应形态的见证',
  );
  assert.equal(
    crossCheck(soundProof, [{ code: 'SY101', witness: { kind: 'wrong-kind' } }], [finding({ kind: 'wrong-kind' })]),
    '发现 SY101 的见证形态不是 root-user',
  );
  assert.equal(
    crossCheck(soundProof, [{ code: 'SY101', witness: { kind: 'wrong-kind' } }], [finding({ kind: 'root-user' })]),
    '发现 SY101 的见证形态不是 root-user',
  );
  assert.equal(
    crossCheck(soundProof, [{ code: 'SY101', witness: { kind: 'root-user' } }], [finding({ kind: 'root-user' })]),
    null,
  );
  // 元层发现不参与形态检查
  const meta = { code: 'SY111', severity: 'unproven', layer: 'meta', title: 'opaque-dial', subject: 'policy', message: 'm' };
  assert.equal(crossCheck(soundProof, [{ code: 'SY101', witness: { kind: 'root-user' } }], [meta]), null);
  // 未登记的规则码也不会崩
  const unknown = { code: 'SY999', severity: 'critical', layer: 'meta', title: 'x', subject: 'x', message: 'm' };
  assert.equal(crossCheck({ status: 'sound', obligations: [] }, [], [unknown]), null);
});

test('audit：crossCheck 第四条判据 —— 见证复现但对应义务不是 unsound', () => {
  const proof = { status: 'unproven', obligations: [{ id: 'P-USER-NOT-ROOT', status: 'unproven' }] };
  assert.equal(
    crossCheck(proof, [{ code: 'SY101', witness: { kind: 'root-user' } }], []),
    '见证复现了 SY101，但对应义务 P-USER-NOT-ROOT 的状态是 unproven 而不是 unsound',
  );
  assert.equal(
    crossCheck({ status: 'unproven', obligations: [{ id: 'P-USER-NOT-ROOT', status: 'sound' }] }, [{ code: 'SY101', witness: { kind: 'root-user' } }], []),
    '见证复现了 SY101，但对应义务 P-USER-NOT-ROOT 的状态是 sound 而不是 unsound',
  );
  assert.equal(
    crossCheck({ status: 'unsound', obligations: [{ id: 'P-USER-NOT-ROOT', status: 'unsound' }] }, [{ code: 'SY101', witness: { kind: 'root-user' } }], []),
    null,
  );
  // 见证对应义务不存在时跳过（不崩）
  assert.equal(crossCheck({ status: 'sound', obligations: [] }, [{ code: 'SY101', witness: { kind: 'root-user' } }], []), '存在 1 条见证，但结构证明判定 sound');
});

test('audit：常见偏离组合都不会触发 SY112（两层证据始终一致）', () => {
  // 14 个非默认非 opaque 取值（dial, value）
  const deviants = [
    ['user', 'nonroot'], ['user', 'root'],
    ['noNewPrivileges', 'disabled'],
    ['protectSystem', 'full'], ['protectSystem', 'no'],
    ['protectHome', 'no'],
    ['privateTmp', 'disabled'],
    ['readWritePaths', 'app-only'], ['readWritePaths', 'system'],
    ['boundingSet', 'dangerous'],
    ['restrictNamespaces', 'no'],
    ['systemCallFilter', 'denylist'], ['systemCallFilter', 'none'],
    ['execPrefix', 'privilege'],
  ];
  let combos = 0;
  // 单点
  for (const [dial, value] of deviants) {
    const res = auditPolicy(policy({ [dial]: value }));
    assert.equal(res.findings.some((f) => f.code === 'SY112'), false, `${dial}=${value}`);
    combos += 1;
  }
  // 两两组合（不同 dial）
  for (let i = 0; i < deviants.length; i += 1) {
    for (let j = i + 1; j < deviants.length; j += 1) {
      if (deviants[i][0] === deviants[j][0]) continue;
      const mut = { [deviants[i][0]]: deviants[i][1], [deviants[j][0]]: deviants[j][1] };
      const res = auditPolicy(policy(mut));
      assert.equal(res.findings.some((f) => f.code === 'SY112'), false, JSON.stringify(mut));
      // 与见证搜索直接结果一致
      assert.deepEqual(res.witnesses, collectWitnesses(policy(mut)), JSON.stringify(mut));
      assert.equal(res.verdict, res.witnesses.length > 0 ? 'bypassable' : 'sound', JSON.stringify(mut));
      combos += 1;
    }
  }
  // 每个 dial 一个 opaque + 另一处偏离
  for (const name of DIAL_NAMES) {
    for (const [dial, value] of deviants) {
      if (dial === name) continue;
      const mut = { [name]: 'opaque', [dial]: value };
      const res = auditPolicy(policy(mut));
      assert.equal(res.findings.some((f) => f.code === 'SY112'), false, JSON.stringify(mut));
      assert.equal(res.findings.some((f) => f.code === 'SY111'), true, JSON.stringify(mut));
      assert.equal(res.opaqueDials.length, 1, JSON.stringify(mut));
      combos += 1;
    }
  }
  // 双 opaque
  for (let i = 0; i < DIAL_NAMES.length; i += 1) {
    for (let j = i + 1; j < DIAL_NAMES.length; j += 1) {
      const mut = { [DIAL_NAMES[i]]: 'opaque', [DIAL_NAMES[j]]: 'opaque' };
      const res = auditPolicy(policy(mut));
      assert.equal(res.findings.some((f) => f.code === 'SY112'), false, JSON.stringify(mut));
      assert.equal(res.proof.obligations.length, 12, JSON.stringify(mut));
      combos += 1;
    }
  }
  // 14 单点 + 87 两两（不同 dial）+ 126（10 个 dial 各 opaque × 其余 dial 的偏离取值）+ 45 双 opaque
  assert.equal(combos, 272);
  // 规则表仍为 12 条（含 SY112）
  assert.equal(RULES.length, 12);
});

test('audit：auditPolicy 不修改策略对象', () => {
  const p = policy({ user: 'root', privateTmp: 'opaque', systemCallFilter: 'denylist' }, 'immutable');
  const before = JSON.stringify(p);
  const a = auditPolicy(p);
  const b = auditPolicy(p);
  assert.equal(JSON.stringify(p), before);
  assert.equal(JSON.stringify(a), JSON.stringify(b));
  a.findings[0].message = '改坏了';
  a.proof.obligations[0].status = '改坏了';
  assert.equal(JSON.stringify(p), before);
  assert.equal(JSON.stringify(auditPolicy(p)) === JSON.stringify(a), false);
});
