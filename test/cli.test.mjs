import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  USAGE, parseArgs, loadPolicy, run, renderRules, renderExplain,
} from '../src/cli.mjs';
import { RULES, RULES_BY_CODE } from '../src/rules.mjs';
import { UsageError, PolicyError } from '../src/errors.mjs';
import * as api from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const fixture = (name) => join(HERE, '..', 'examples', 'fixtures', name);
const BIN = join(HERE, '..', 'bin', 'systemdproof.mjs');
const cleanEnv = () => {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
};

test('cli：USAGE 的标题、子命令与退出码说明', () => {
  const L = USAGE.split('\n');
  assert.equal(L[0], 'systemdproof — systemd 单元硬化策略审计（结构证明 × 服务操作见证）');
  assert.equal(USAGE.includes('systemdproof audit <policy.json> [--format text|json|markdown] [--verbose] [--quiet]'), true);
  assert.equal(USAGE.includes('systemdproof rules [--format text|json|markdown]'), true);
  assert.equal(USAGE.includes('systemdproof explain <规则码>'), true);
  assert.equal(USAGE.includes('systemdproof --version | --help'), true);
  assert.equal(USAGE.includes('audit    审一份 systemdproof.policy.v1 策略，输出三值结论 sound / bypassable / unproven'), true);
  assert.equal(USAGE.includes('rules    列出 12 条规则码（按层级分组）'), true);
  assert.equal(USAGE.includes('explain  解释一条规则码的判据与见证形态'), true);
  assert.equal(USAGE.split('\n').at(-1), '退出码：0 sound · 1 bypassable · 2 用法 / 策略不合法 · 3 unproven');
});

test('cli：parseArgs 的缺省值与各选项', () => {
  assert.deepEqual(parseArgs([]), {
    command: null, target: null, format: 'text', verbose: false, quiet: false, help: false, version: false,
  });
  assert.deepEqual(parseArgs(['audit', 'x.json', '--format', 'json', '--verbose', '-q']), {
    command: 'audit', target: 'x.json', format: 'json', verbose: true, quiet: true, help: false, version: false,
  });
  assert.equal(parseArgs(['--format=md', 'rules']).format, 'md');
  assert.equal(parseArgs(['--format=markdown', 'audit', 'a.json']).format, 'markdown');
  assert.equal(parseArgs(['--format', 'text', 'audit', 'a.json']).format, 'text');
  assert.equal(parseArgs(['-h']).help, true);
  assert.equal(parseArgs(['--help']).help, true);
  assert.equal(parseArgs(['--version']).version, true);
  assert.equal(parseArgs(['rules']).command, 'rules');
  assert.equal(parseArgs(['rules']).target, null);
  assert.equal(parseArgs(['explain', 'SY101']).target, 'SY101');
  assert.equal(parseArgs(['-']).command, '-');
});

test('cli：parseArgs 的用法错误', () => {
  assert.throws(() => parseArgs(['--format']), (e) => e instanceof UsageError && e.message === '--format 需要一个值（text / json / markdown）');
  assert.throws(() => parseArgs(['--format', '-x']), /--format 需要一个值/);
  assert.throws(() => parseArgs(['--format', 'yaml']), /--format 不支持 "yaml"/);
  assert.throws(() => parseArgs(['--format=yaml']), /--format 不支持 "yaml"/);
  assert.throws(() => parseArgs(['--bogus']), /不认识的选项：--bogus/);
  assert.throws(() => parseArgs(['audit', 'a.json', 'b.json']), /多余的参数：b\.json/);
});

test('cli：loadPolicy 读取并校验策略文件', () => {
  assert.throws(() => loadPolicy(null), (e) => e instanceof UsageError && e.message === '缺少策略文件路径：systemdproof audit <policy.json>');
  assert.throws(() => loadPolicy(fixture('does-not-exist.json')), (e) => e instanceof UsageError && e.message.startsWith('读不到策略文件 '));
  assert.throws(() => loadPolicy(fixture('invalid-not-json.json')), (e) => e instanceof PolicyError && e.message.startsWith('策略文件不是合法 JSON：'));
  assert.throws(() => loadPolicy(fixture('invalid-wrong-schema.json')), (e) => e instanceof PolicyError && /schema 必须是 "systemdproof\.policy\.v1"/.test(e.message));
  assert.throws(() => loadPolicy(fixture('invalid-user-value.json')), /user 必须是 dynamic \/ nonroot \/ root 或 "opaque"/);
  const p = loadPolicy(fixture('sound-strict.json'));
  assert.equal(p.name, 'sound-strict');
  assert.equal(p.process.user, 'dynamic');
  assert.equal(p.filesystem.readWritePaths, 'none');
});

test('cli：renderRules 的 text / json / markdown 三种格式', () => {
  const text = renderRules(RULES);
  const L = text.split('\n');
  assert.equal(L[0], '规则码总表（按层级）');
  for (const layer of ['identity', 'privilege', 'capability', 'filesystem', 'kernel', 'meta']) {
    assert.equal(L.includes(`── ${layer} ──`), true, layer);
  }
  assert.equal(L.includes('  SY101 [critical] root-user'), true);
  assert.equal(L.includes('  SY112 [unproven] proof-witness-contradiction'), true);
  assert.equal(L.at(-1), '共 12 条规则码。');

  const json = JSON.parse(renderRules(RULES, 'json'));
  assert.equal(json.length, 12);
  assert.deepEqual(Object.keys(json[0]), ['code', 'layer', 'severity', 'title', 'summary', 'breach', 'witnessKind']);
  assert.equal(json[0].code, 'SY101');
  assert.equal(json[10].breach, false);
  assert.equal(json[10].witnessKind, null);
  assert.equal(json[11].code, 'SY112');

  const md = renderRules(RULES, 'md').split('\n');
  assert.equal(md[0], '| 规则码 | 层级 | 严重度 | 标题 | 摘要 |');
  assert.equal(md[1], '|---|---|---|---|---|');
  assert.equal(md.length, 14);
  assert.equal(md[2].startsWith('| `SY101` | identity | critical | root-user |'), true);
  assert.equal(renderRules(RULES, 'markdown'), renderRules(RULES, 'md'));
});

test('cli：renderExplain 的 breach 规则与 meta 规则', () => {
  const breach = renderExplain(RULES_BY_CODE.get('SY101')).split('\n');
  assert.equal(breach[0], '规则码：SY101');
  assert.equal(breach[1], '标题：root-user');
  assert.equal(breach[2].startsWith('层级：identity（身份层 —— '), true);
  assert.equal(breach[3], '严重度：critical');
  assert.equal(breach[4].startsWith('摘要：process.user=root'), true);
  assert.equal(breach[5], '会改变结论：是');
  assert.equal(breach[6], '见证形态：root-user');
  assert.equal(breach[7].startsWith('判据：必须构造出 root-user 形态的见证'), true);
  assert.equal(breach[7].includes('受控归因'), true);

  const meta = renderExplain(RULES_BY_CODE.get('SY112')).split('\n');
  assert.equal(meta[5], '会改变结论：否');
  assert.equal(meta[6], '见证形态：无（元层规则）');
  assert.equal(meta[7], '判据：由策略的 opaque 声明（SY111）或结构证明与见证搜索的矛盾（SY112）触发，结论为 unproven，不改变为 bypassable。');
});

test('cli：run 的 version / help / 空参数 / rules / explain', () => {
  assert.deepEqual(run(['--version']), { stdout: 'systemdproof 0.1.0', exitCode: 0 });
  assert.deepEqual(run(['--help']), { stdout: USAGE, exitCode: 0 });
  assert.deepEqual(run(['-h']), { stdout: USAGE, exitCode: 0 });
  assert.deepEqual(run([]), { stdout: USAGE, exitCode: 2 });
  assert.deepEqual(run(['rules']), { stdout: renderRules(RULES), exitCode: 0 });
  assert.deepEqual(run(['rules', '--format', 'json']), { stdout: renderRules(RULES, 'json'), exitCode: 0 });
  assert.deepEqual(run(['explain', 'SY101']), { stdout: renderExplain(RULES_BY_CODE.get('SY101')), exitCode: 0 });
  assert.deepEqual(run(['explain', 'sy101']), { stdout: renderExplain(RULES_BY_CODE.get('SY101')), exitCode: 0 });
  assert.throws(() => run(['explain']), (e) => e instanceof UsageError && e.message === '缺少规则码：systemdproof explain SY101');
  assert.throws(() => run(['explain', 'SY999']), (e) => e instanceof UsageError && e.message === '未登记的规则码：SY999（可用 systemdproof rules 查看全部）');
  assert.throws(() => run(['frobnicate']), (e) => e instanceof UsageError && e.message === '不认识的子命令：frobnicate');
  assert.throws(() => run(['audit']), (e) => e instanceof UsageError && e.message === '缺少策略文件路径：systemdproof audit <policy.json>');
});

test('cli：run audit 的三值退出码与 --quiet', () => {
  const sound = run(['audit', fixture('sound-strict.json')]);
  assert.equal(sound.exitCode, 0);
  assert.equal(sound.stdout.startsWith('策略：sound-strict\n结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）\n'), true);
  assert.equal(sound.stdout.split('\n').at(-1), '退出码：0');

  const breach = run(['audit', fixture('multi-defect.json')]);
  assert.equal(breach.exitCode, 1);
  assert.equal(breach.stdout.startsWith('策略：multi-defect\n结论：✘ bypassable（结构证明 unsound｜见证 4 条｜发现 4 条）\n'), true);
  assert.equal(breach.stdout.split('\n').at(-1), '退出码：1');
  assert.equal(breach.stdout.includes('  [严重] SY101 root-user（身份层）'), true);

  const unproven = run(['audit', fixture('opaque-user.json')]);
  assert.equal(unproven.exitCode, 3);
  assert.equal(unproven.stdout.startsWith('策略：opaque-user\n结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）\n'), true);
  assert.equal(unproven.stdout.split('\n').at(-1), '退出码：3');

  assert.deepEqual(run(['audit', fixture('sound-strict.json'), '--quiet']), { stdout: '结论：sound\n退出码：0', exitCode: 0 });
  assert.deepEqual(run(['audit', fixture('multi-defect.json'), '-q']), { stdout: '结论：bypassable\n退出码：1', exitCode: 1 });
  assert.deepEqual(run(['audit', fixture('opaque-user.json'), '--quiet']), { stdout: '结论：unproven\n退出码：3', exitCode: 3 });
});

test('cli：run audit 的 json / markdown / verbose 输出', () => {
  const json = run(['audit', fixture('sy101-root-user.json'), '--format', 'json']);
  assert.equal(json.exitCode, 1);
  const parsed = JSON.parse(json.stdout);
  assert.equal(parsed.schema, 'systemdproof.report.v1');
  assert.equal(parsed.policy, 'sy101-root-user');
  assert.equal(parsed.verdict, 'bypassable');
  assert.equal(parsed.exitCode, 1);
  assert.equal(parsed.findings[0].code, 'SY101');
  assert.equal(parsed.findings[0].witness.kind, 'root-user');

  const md = run(['audit', fixture('sy101-root-user.json'), '--format', 'markdown']);
  assert.equal(md.exitCode, 1);
  assert.equal(md.stdout.startsWith('# systemd 单元硬化策略审计 — sy101-root-user\n'), true);
  assert.equal(run(['audit', fixture('sy101-root-user.json'), '--format=md']).stdout, md.stdout);

  const verbose = run(['audit', fixture('sy102-no-new-privs-off.json'), '--verbose']);
  assert.equal(verbose.exitCode, 1);
  assert.equal(verbose.stdout.includes('── 结构证明义务（10）──'), true);
  assert.equal(verbose.stdout.includes('      见证：no-new-privs-off（根因 dial noNewPrivileges，求值 10 条指令，effectiveUser=root，渲染指令：'), true);
  assert.equal(verbose.stdout.split('\n').at(-1), '退出码：1');
});

test('cli：公共 API 导出清单与数量固定（144 个）', () => {
  const expected = [
    'VERSION',
    'ERR_USAGE', 'ERR_POLICY', 'ERR_UNIT', 'ERR_REQUEST', 'UsageError', 'PolicyError', 'UnitError', 'RequestError',
    'VERDICTS', 'EXIT_CODES', 'effectOfSeverity', 'verdictFromFindings', 'exitCodeForVerdict', 'combineProofStatuses',
    'LAYERS', 'LAYER_LABELS', 'SEVERITIES', 'DECIDING_SEVERITIES', 'RULES', 'RULES_BY_CODE', 'RULE_ORDER', 'BREACH_CODES',
    'WITNESS_KINDS', 'finding',
    'REQUEST_KINDS', 'FILE_OPS', 'USER_MODES', 'PROTECT_SYSTEM_MODES', 'SYSTEM_CALL_FILTER_MODES', 'EXEC_PREFIX_MODES',
    'NAMESPACE_FLAGS', 'SAFE_CAPABILITIES', 'DANGEROUS_CAPABILITIES', 'CAPABILITIES', 'SYSCALL_GROUPS', 'SYSCALL_ALLOW_GROUP',
    'SYSCALL_DENY_GROUPS', 'HOME_PREFIXES', 'PRIVILEGED_READS', 'APP_WRITE_PATHS', 'SYSTEM_WRITE_PATHS', 'PROTECT_FULL_READONLY',
    'TMP_PREFIXES', 'SERVICE_NAME_PATTERN', 'SYSCALL_NAME_PATTERN', 'MAX_PATH_LENGTH', 'UNIT_NAME', 'UNIT_DESCRIPTION',
    'EXEC_PATH', 'EXEC_ARGS', 'EXEC_PREFIX', 'SERVICE_USER', 'SERVICE_GROUP', 'DYNAMIC_UID', 'ROOT_UID', 'OP_LABELS',
    'isPlainObject', 'isNonEmptyString', 'isBool', 'isServiceName', 'isUserMode', 'isProtectSystemMode',
    'isSystemCallFilterMode', 'isExecPrefixMode', 'isFileOp', 'isRequestKind', 'isCapability', 'isDangerousCapability',
    'isSyscallGroup', 'isNamespaceFlag', 'isPath', 'isSyscallName', 'pathUnder', 'isHomePath', 'isTmpPath',
    'isPrivilegedRead', 'isAppWritePath', 'isSystemWritePath', 'isProtectFullReadonly', 'execPrefixOf', 'describeRequest',
    'SCHEMA', 'SECTIONS', 'OPAQUE', 'DIAL_SPECS', 'DEFAULTS', 'DIAL_NAMES', 'ENUM_DIAL_NAMES', 'validatePolicy',
    'opaqueDials', 'getDial', 'clonePolicy', 'setDial',
    'UNIT_DESCRIPTION_TEXT', 'execStartFor', 'renderUnit', 'unitDirectives', 'renderedDirectiveCount', 'unitText',
    'UNIT_KEYS', 'REQUEST_KEYS_BY_KIND', 'normalizeRequest', 'validateUnit', 'identityOf', 'identityDirective',
    'evaluateUnit', 'decisionLabel', 'requestText', 'directiveLines',
    'OBLIGATION_SPECS', 'provePolicy',
    'KIND_OF_CODE', 'ALL_DIALS', 'PROBE_REQUESTS', 'requestFor', 'isDeviant', 'resetDial', 'effectiveConfig',
    'evaluateProbe', 'allowedFor', 'collectWitnesses',
    'OBLIGATION_CODES', 'CODE_TO_OBLIGATION', 'crossCheck', 'auditPolicy',
    'VERDICT_MARK', 'PROOF_MARK', 'severityTag', 'layerShort', 'requestLabel', 'observationLabel', 'necessityLabel',
    'renderFinding', 'renderText', 'renderJson', 'renderMarkdown', 'render',
    'USAGE', 'parseArgs', 'loadPolicy', 'run', 'renderRules', 'renderExplain',
  ];
  const actual = Object.keys(api).sort();
  assert.equal(expected.length, 144);
  assert.equal(new Set(expected).size, 144);
  assert.deepEqual(actual, [...expected].sort());
  for (const name of actual) assert.notEqual(api[name], undefined, name);
  assert.equal(typeof api.run, 'function');
  assert.equal(typeof api.auditPolicy, 'function');
  assert.equal(api.VERSION, '0.1.0');
});

test('bin：命令行入口的 stdout / stderr / 退出码', () => {
  const call = (args) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: cleanEnv() });

  const version = call(['--version']);
  assert.equal(version.status, 0);
  assert.equal(version.stdout, 'systemdproof 0.1.0\n');
  assert.equal(version.stderr, '');

  const sound = call(['audit', fixture('sound-strict.json')]);
  assert.equal(sound.status, 0);
  assert.equal(sound.stderr, '');
  assert.equal(sound.stdout.split('\n').at(-2), '退出码：0');

  const breach = call(['audit', fixture('sy110-none.json')]);
  assert.equal(breach.status, 1);
  assert.equal(breach.stdout.includes('SY110 syscall-filter-not-allowlist'), true);
  assert.equal(breach.stdout.split('\n').at(-2), '退出码：1');

  const unproven = call(['audit', fixture('opaque-multi.json')]);
  assert.equal(unproven.status, 3);
  assert.equal(unproven.stdout.split('\n').at(-2), '退出码：3');

  const invalid = call(['audit', fixture('invalid-wrong-schema.json')]);
  assert.equal(invalid.status, 2);
  assert.equal(invalid.stdout, '');
  assert.equal(invalid.stderr.startsWith('错误：schema 必须是 "systemdproof.policy.v1"'), true);
  assert.equal(invalid.stderr.split('\n').at(-2), '退出码：2');

  const missing = call(['audit', fixture('does-not-exist.json')]);
  assert.equal(missing.status, 2);
  assert.equal(missing.stderr.startsWith('错误：读不到策略文件 '), true);
  assert.equal(missing.stderr.endsWith('\n退出码：2\n'), true);

  const noArgs = call([]);
  assert.equal(noArgs.status, 2);
  assert.equal(noArgs.stdout, `${USAGE}\n`);
  assert.equal(noArgs.stderr, '');

  const explain = call(['explain', 'SY101']);
  assert.equal(explain.status, 0);
  assert.equal(explain.stdout.startsWith('规则码：SY101\n'), true);

  const bogus = call(['bogus']);
  assert.equal(bogus.status, 2);
  assert.equal(bogus.stdout, '');
  assert.equal(bogus.stderr, '错误：不认识的子命令：bogus\n退出码：2\n');
});
