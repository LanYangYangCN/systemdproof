import test from 'node:test';
import assert from 'node:assert/strict';
import {
  LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, RULES, RULES_BY_CODE, RULE_ORDER, BREACH_CODES,
  WITNESS_KINDS, finding,
} from '../src/rules.mjs';

test('rules：LAYERS 与 LAYER_LABELS 覆盖 6 层且每层有说明', () => {
  assert.deepEqual(LAYERS, ['identity', 'privilege', 'capability', 'filesystem', 'kernel', 'meta']);
  assert.deepEqual(Object.keys(LAYER_LABELS), LAYERS);
  for (const layer of LAYERS) {
    assert.equal(typeof LAYER_LABELS[layer], 'string', layer);
    assert.equal(LAYER_LABELS[layer].includes(' —— '), true, layer);
  }
  assert.equal(LAYER_LABELS.identity.startsWith('身份层 —— '), true);
  assert.equal(LAYER_LABELS.privilege.startsWith('提权层 —— '), true);
  assert.equal(LAYER_LABELS.capability.startsWith('能力层 —— '), true);
  assert.equal(LAYER_LABELS.filesystem.startsWith('文件系统层 —— '), true);
  assert.equal(LAYER_LABELS.kernel.startsWith('内核面层 —— '), true);
  assert.equal(LAYER_LABELS.meta.startsWith('元层 —— '), true);
});

test('rules：RULES 共 12 条，码与层级分布固定', () => {
  assert.deepEqual(SEVERITIES, ['critical', 'error', 'warning', 'unproven']);
  assert.deepEqual(DECIDING_SEVERITIES, ['critical', 'error']);
  assert.equal(RULES.length, 12);
  assert.deepEqual(RULES.map((r) => r.code), [
    'SY101', 'SY102', 'SY103', 'SY104', 'SY105', 'SY106',
    'SY107', 'SY108', 'SY109', 'SY110', 'SY111', 'SY112',
  ]);
  assert.deepEqual(RULES.map((r) => r.layer), [
    'identity', 'privilege', 'privilege', 'capability', 'filesystem', 'filesystem',
    'filesystem', 'filesystem', 'kernel', 'kernel', 'meta', 'meta',
  ]);
  for (const r of RULES) {
    assert.equal(LAYERS.includes(r.layer), true, r.code);
    assert.equal(SEVERITIES.includes(r.severity), true, r.code);
    assert.equal(typeof r.title, 'string', r.code);
    assert.equal(typeof r.summary, 'string', r.code);
    assert.equal(r.summary.length > 0, true, r.code);
    assert.match(r.code, /^SY\d{3}$/);
  }
  assert.equal(new Set(RULES.map((r) => r.code)).size, 12);
});

test('rules：RULES 的键序固定', () => {
  for (const r of RULES) {
    assert.deepEqual(Object.keys(r), ['code', 'layer', 'severity', 'title', 'summary', 'witness', 'breach', 'witnessKind'], r.code);
  }
});

test('rules：SY101..SY110 是 breach 规则（critical / error，fixture 见证）', () => {
  const breach = RULES.filter((r) => r.breach);
  assert.equal(breach.length, 10);
  assert.deepEqual(breach.map((r) => r.code), [
    'SY101', 'SY102', 'SY103', 'SY104', 'SY105', 'SY106', 'SY107', 'SY108', 'SY109', 'SY110',
  ]);
  for (const r of breach) {
    assert.equal(DECIDING_SEVERITIES.includes(r.severity), true, r.code);
    assert.equal(r.witness, 'fixture', r.code);
    assert.equal(WITNESS_KINDS.includes(r.witnessKind), true, r.code);
    assert.equal(r.witnessKind, r.title, r.code);
  }
  assert.equal(RULES_BY_CODE.get('SY101').severity, 'critical');
  assert.equal(RULES_BY_CODE.get('SY102').severity, 'critical');
  assert.equal(RULES_BY_CODE.get('SY103').severity, 'critical');
  assert.equal(RULES_BY_CODE.get('SY104').severity, 'critical');
  assert.equal(RULES_BY_CODE.get('SY105').severity, 'critical');
  assert.equal(RULES_BY_CODE.get('SY106').severity, 'error');
  assert.equal(RULES_BY_CODE.get('SY107').severity, 'error');
  assert.equal(RULES_BY_CODE.get('SY108').severity, 'error');
  assert.equal(RULES_BY_CODE.get('SY109').severity, 'error');
  assert.equal(RULES_BY_CODE.get('SY110').severity, 'error');
});

test('rules：SY111 / SY112 是 unproven 级元层规则（不改变结论）', () => {
  for (const code of ['SY111', 'SY112']) {
    const r = RULES_BY_CODE.get(code);
    assert.equal(r.layer, 'meta', code);
    assert.equal(r.severity, 'unproven', code);
    assert.equal(r.breach, false, code);
    assert.equal(r.witnessKind, null, code);
  }
  assert.equal(RULES_BY_CODE.get('SY111').title, 'opaque-dial');
  assert.equal(RULES_BY_CODE.get('SY111').witness, 'fixture');
  assert.equal(RULES_BY_CODE.get('SY112').title, 'proof-witness-contradiction');
  assert.equal(RULES_BY_CODE.get('SY112').witness, 'mutation');
});

test('rules：RULES_BY_CODE / RULE_ORDER / BREACH_CODES / WITNESS_KINDS', () => {
  assert.equal(RULES_BY_CODE.size, 12);
  for (let i = 0; i < RULES.length; i += 1) {
    assert.equal(RULE_ORDER.get(RULES[i].code), i);
    assert.equal(RULES_BY_CODE.get(RULES[i].code), RULES[i]);
  }
  assert.deepEqual(BREACH_CODES, [
    'SY101', 'SY102', 'SY103', 'SY104', 'SY105', 'SY106', 'SY107', 'SY108', 'SY109', 'SY110',
  ]);
  assert.equal(WITNESS_KINDS.length, 10);
  assert.equal(new Set(WITNESS_KINDS).size, 10);
  assert.deepEqual(
    [...WITNESS_KINDS].sort(),
    [...BREACH_CODES.map((c) => RULES_BY_CODE.get(c).witnessKind)].sort(),
  );
});

test('rules：finding 构造函数固定键序，witness 可选', () => {
  const f = finding('SY103', 'execPrefix', '消息');
  assert.deepEqual(Object.keys(f), ['code', 'layer', 'severity', 'title', 'subject', 'message']);
  assert.deepEqual(f, {
    code: 'SY103', layer: 'privilege', severity: 'critical', title: 'exec-prefix-privilege', subject: 'execPrefix', message: '消息',
  });
  const g = finding('SY111', 'policy', '消息', { kind: 'x' });
  assert.deepEqual(Object.keys(g), ['code', 'layer', 'severity', 'title', 'subject', 'message', 'witness']);
  assert.deepEqual(g.witness, { kind: 'x' });
  assert.equal('witness' in f, false);
  assert.throws(() => finding('SY999', 'x', 'y'), /未登记的规则码：SY999/);
});
