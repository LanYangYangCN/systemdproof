import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { validatePolicy } from '../src/policy.mjs';
import { auditPolicy, OBLIGATION_CODES } from '../src/audit.mjs';
import { loadPolicy } from '../src/cli.mjs';
import { PolicyError } from '../src/errors.mjs';
import { BREACH_CODES, RULES_BY_CODE, WITNESS_KINDS } from '../src/rules.mjs';

const DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'examples', 'fixtures');
const files = () => readdirSync(DIR).sort();
const legalFiles = () => files().filter((n) => n.endsWith('.json') && !n.startsWith('invalid-'));
const invalidFiles = () => files().filter((n) => n.startsWith('invalid-') && n.endsWith('.json'));
const readJson = (f) => JSON.parse(readFileSync(join(DIR, f), 'utf8'));

const EXPECT = {
  'all-defects-with-prefix.json': ['bypassable', ['SY103']],
  'all-defects.json': ['bypassable', ['SY101', 'SY102', 'SY104', 'SY105', 'SY106', 'SY107', 'SY108', 'SY109', 'SY110']],
  'dormant-execprefix-absorbs.json': ['bypassable', ['SY103']],
  'multi-defect.json': ['bypassable', ['SY101', 'SY102', 'SY107', 'SY108']],
  'opaque-and-breach.json': ['bypassable', ['SY101', 'SY111']],
  'opaque-multi.json': ['unproven', ['SY111']],
  'opaque-protect-system.json': ['unproven', ['SY111']],
  'opaque-user.json': ['unproven', ['SY111']],
  'sound-app-write.json': ['sound', []],
  'sound-explicit.json': ['sound', []],
  'sound-nonroot.json': ['sound', []],
  'sound-strict.json': ['sound', []],
  'sy101-root-user.json': ['bypassable', ['SY101']],
  'sy102-no-new-privs-off.json': ['bypassable', ['SY102']],
  'sy103-exec-prefix.json': ['bypassable', ['SY103']],
  'sy104-dangerous-capability.json': ['bypassable', ['SY104']],
  'sy105-system-paths.json': ['bypassable', ['SY105']],
  'sy106-protect-system-full.json': ['bypassable', ['SY106']],
  'sy106-protect-system-no.json': ['bypassable', ['SY106']],
  'sy107-home-exposed.json': ['bypassable', ['SY107']],
  'sy108-shared-tmp.json': ['bypassable', ['SY108']],
  'sy109-namespaces.json': ['bypassable', ['SY109']],
  'sy110-denylist.json': ['bypassable', ['SY110']],
  'sy110-none.json': ['bypassable', ['SY110']],
};

test('fixtures：目录里恰好 24 份合法夹具与 19 份非法夹具，且与预期清单一一对应', () => {
  assert.equal(legalFiles().length, 24);
  assert.equal(invalidFiles().length, 19);
  assert.deepEqual(legalFiles(), Object.keys(EXPECT).sort());
  assert.equal(files().length, 43);
  for (const f of invalidFiles()) assert.equal(f.startsWith('invalid-'), true, f);
});

test('fixtures：每份合法夹具的结论与规则码集合与预期一致', () => {
  for (const [f, [verdict, codes]] of Object.entries(EXPECT)) {
    const res = auditPolicy(validatePolicy(readJson(f)));
    assert.equal(res.verdict, verdict, `${f} verdict`);
    assert.deepEqual(res.findings.map((x) => x.code), codes, `${f} codes`);
    assert.equal(res.findings.some((x) => x.code === 'SY112'), false, `${f} 不应出现 SY112`);
    assert.equal(res.witnesses.length, codes.filter((c) => c !== 'SY111').length, `${f} witness count`);
    assert.equal(res.proof.obligations.length, 10 + res.opaqueDials.length, `${f} obligation count`);
  }
});

test('fixtures：合法夹具的发现字段自洽（subject / witness / 形态）', () => {
  for (const f of legalFiles()) {
    const raw = readJson(f);
    const res = auditPolicy(validatePolicy(raw));
    assert.equal(res.policy, raw.name ?? 'unnamed', f);
    for (const finding of res.findings) {
      const rule = RULES_BY_CODE.get(finding.code);
      assert.equal(finding.layer, rule.layer, `${f}/${finding.code}`);
      assert.equal(finding.severity, rule.severity, `${f}/${finding.code}`);
      assert.equal(finding.title, rule.title, `${f}/${finding.code}`);
      if (rule.witnessKind) {
        assert.equal(finding.subject, finding.witness.rootDial, `${f}/${finding.code}`);
        assert.equal(finding.witness.kind, rule.witnessKind, `${f}/${finding.code}`);
        assert.equal(finding.witness.necessity, 'controlled', `${f}/${finding.code}`);
        assert.equal(finding.witness.allowed, true, `${f}/${finding.code}`);
        assert.equal(WITNESS_KINDS.includes(finding.witness.kind), true, `${f}/${finding.code}`);
        assert.equal(finding.message.startsWith('请求'), true, `${f}/${finding.code}`);
        assert.equal(finding.message.includes('被放行：'), true, `${f}/${finding.code}`);
        assert.equal(finding.witness.config[finding.witness.rootDial] !== 'opaque', true, `${f}/${finding.code}`);
      } else {
        assert.equal(finding.code, 'SY111', `${f}/${finding.code}`);
        assert.equal('witness' in finding, false, `${f}/${finding.code}`);
      }
    }
    // 见证码集合 == 结构证明判 unsound 的义务对应规则码集合
    const unsoundCodes = res.proof.obligations
      .filter((o) => o.status === 'unsound')
      .flatMap((o) => OBLIGATION_CODES[o.id]);
    assert.deepEqual(res.witnesses.map((w) => w.code), unsoundCodes, `${f} 两层证据一致`);
  }
});

test('fixtures：合法夹具审计结果确定（重复两次逐字节相同）', () => {
  for (const f of legalFiles()) {
    const a = auditPolicy(validatePolicy(readJson(f)));
    const b = auditPolicy(validatePolicy(readJson(f)));
    assert.equal(JSON.stringify(a), JSON.stringify(b), f);
  }
});

test('fixtures：10 条 breach 规则码与 SY111 都被至少一份合法夹具命中，SY112 不被任何合法夹具命中', () => {
  const hit = new Set();
  for (const f of legalFiles()) {
    for (const finding of auditPolicy(validatePolicy(readJson(f))).findings) hit.add(finding.code);
  }
  for (const code of BREACH_CODES) assert.equal(hit.has(code), true, code);
  assert.equal(hit.has('SY111'), true);
  assert.equal(hit.has('SY112'), false);
  assert.deepEqual([...hit].sort(), [
    'SY101', 'SY102', 'SY103', 'SY104', 'SY105', 'SY106', 'SY107', 'SY108', 'SY109', 'SY110', 'SY111',
  ]);
});

test('fixtures：19 份非法夹具全部被 validatePolicy 以 PolicyError 拒绝', () => {
  for (const f of invalidFiles()) {
    if (f === 'invalid-not-json.json') continue;
    const raw = JSON.parse(readFileSync(join(DIR, f), 'utf8'));
    assert.throws(() => validatePolicy(raw), (e) => {
      assert.equal(e instanceof PolicyError, true, `${f}: ${e.name}`);
      assert.equal(e.code, 'ERR_POLICY', f);
      assert.equal(typeof e.message, 'string');
      assert.equal(e.message.length > 0, true, f);
      return true;
    }, f);
  }
});

test('fixtures：invalid-not-json.json 由 loadPolicy 包装成 PolicyError（退出码 2 的来源）', () => {
  assert.throws(() => loadPolicy(join(DIR, 'invalid-not-json.json')), (e) => {
    assert.equal(e instanceof PolicyError, true);
    assert.equal(e.code, 'ERR_POLICY');
    assert.equal(e.message.startsWith('策略文件不是合法 JSON：'), true);
    return true;
  });
  for (const f of invalidFiles()) {
    assert.throws(() => loadPolicy(join(DIR, f)), (e) => e instanceof PolicyError && e.message.length > 0, f);
  }
});

test('fixtures：非法夹具的具体报错原因与文件名主题一致', () => {
  const reasons = {
    'invalid-array.json': '策略必须是 JSON 对象',
    'invalid-bounding-set-value.json': 'boundingSet 必须是 safe / dangerous 或 "opaque"（收到 "all"）',
    'invalid-exec-prefix-value.json': 'execPrefix 必须是 none / privilege 或 "opaque"（收到 "plus"）',
    'invalid-filesystem-unknown-key.json': 'filesystem 里不认识的字段：tmp',
    'invalid-missing-schema.json': 'schema 必须是 "systemdproof.policy.v1"（收到 undefined）',
    'invalid-name-empty.json': 'name 必须是非空字符串',
    'invalid-name-number.json': 'name 必须是非空字符串',
    'invalid-no-new-privs-value.json': 'noNewPrivileges 必须是 enabled / disabled 或 "opaque"（收到 true）',
    'invalid-opaque-caps.json': 'user 必须是 dynamic / nonroot / root 或 "opaque"（收到 "OPAQUE"）',
    'invalid-process-unknown-key.json': 'process 里不认识的字段：userName',
    'invalid-protect-system-value.json': 'protectSystem 必须是 strict / full / no 或 "opaque"（收到 "partial"）',
    'invalid-read-write-paths-value.json': 'readWritePaths 必须是 none / app-only / system 或 "opaque"（收到 "all"）',
    'invalid-section-not-object.json': 'process 必须是 JSON 对象',
    'invalid-string.json': '策略必须是 JSON 对象',
    'invalid-system-call-filter-value.json': 'systemCallFilter 必须是 allowlist / denylist / none 或 "opaque"（收到 "seccomp"）',
    'invalid-unknown-top-field.json': '策略里不认识的字段：extra',
    'invalid-user-value.json': 'user 必须是 dynamic / nonroot / root 或 "opaque"（收到 "nobody"）',
    'invalid-wrong-schema.json': 'schema 必须是 "systemdproof.policy.v1"（收到 "systemdproof.policy.v2"）',
  };
  assert.equal(Object.keys(reasons).length, 18);
  for (const [f, message] of Object.entries(reasons)) {
    const raw = JSON.parse(readFileSync(join(DIR, f), 'utf8'));
    assert.throws(() => validatePolicy(raw), (e) => e.message === message, f);
  }
});
