#!/usr/bin/env node
// 门禁④：变异测试 —— 故意把实现改坏，验证测试红在该红的用例上；并对 scripts/check-rules-sync.mjs 做受控实验，
// 确认它的每条断言都能被证伪（否则「门禁通过」只是空话，铁律 11/127/130）。
//
// 每条变异：{ id, why, file, find, replace, expect }。
//   · find 必须在目标文件里恰好出现一次（--lint 会先核对，避免变异落到另一个函数上，铁律 159）；
//   · expect 必须是 test/*.test.mjs 里逐字存在的用例名，且该用例必须真的因为这次变异而变红。
// 状态：
//   被杀 —— 测试失败，且失败集合包含 expect 用例；
//   存活 —— 测试仍然全绿（变异等价或断言不足，不允许留着）；
//   指错 —— 测试红了，但红在别的用例上（说明 expect 选错或变异打到了别处）；
//   无效 —— find 在目标文件里出现次数不是 1（变异没落下去）。
//
// 对账受控实验（SYNC_EXPERIMENTS）：把 check-rules-sync.mjs 的 7 类检查各改坏一处，确认脚本真的报红。
//
// 用法：
//   node scripts/mutate.mjs                 # 全量
//   node scripts/mutate.mjs V001,V002,S01   # 只跑指定 id
//   node scripts/mutate.mjs --lint          # 只核对 find 唯一性与 expect 合法性
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

const T = {
  version: 'version：VERSION 与 package.json 一致',
  errors: 'errors：四类错误的 name 与 code',
  effect: 'verdict：effectOfSeverity 映射（critical/error→bypassable，unproven→unproven，warning→null）',
  verdictFindings: 'verdict：verdictFromFindings 优先级 bypassable > unproven > sound',
  exitCode: 'verdict：exitCodeForVerdict 与未知结论回落 2',
  combine: 'verdict：combineProofStatuses 合成顺序 unsound > unproven > sound',
  layers: 'rules：LAYERS 与 LAYER_LABELS 覆盖 6 层且每层有说明',
  rulesDist: 'rules：RULES 共 12 条，码与层级分布固定',
  rulesBreach: 'rules：SY101..SY110 是 breach 规则（critical / error，fixture 见证）',
  rulesMeta: 'rules：SY111 / SY112 是 unproven 级元层规则（不改变结论）',
  rulesMaps: 'rules：RULES_BY_CODE / RULE_ORDER / BREACH_CODES / WITNESS_KINDS',
  rulesFinding: 'rules：finding 构造函数固定键序，witness 可选',
  sdConst: 'systemd：常量集合固定',
  sdBasic: 'systemd：基础类型守卫',
  sdEnum: 'systemd：枚举守卫的正反例',
  sdPath: 'systemd：isPath 与 isSyscallName 的边界',
  sdPathUnder: 'systemd：pathUnder 与各类路径判定',
  sdPrefix: 'systemd：execPrefixOf 识别 + 前缀',
  sdDescribe: 'systemd：describeRequest 描述七类访问请求',
  polConst: 'policy：SCHEMA / SECTIONS / DIAL_SPECS 与默认值',
  polDefaults: 'policy：validatePolicy 缺省字段取默认值并固定键序',
  polExplicit: 'policy：validatePolicy 归一显式字段与 opaque',
  polBad: 'policy：validatePolicy 拒绝非法策略（PolicyError）',
  polOpaque: 'policy：opaqueDials 按 DIAL_SPECS 顺序',
  polAccessors: 'policy：getDial / clonePolicy / setDial',
  rdUnit: 'render：renderUnit 按 dial 渲染规范 unit 结构',
  rdOrder: 'render：unitDirectives 指令序固定',
  rdExpand: 'render：ReadWritePaths / CapabilityBoundingSet 按模式展开',
  rdSyscall: 'render：SystemCallFilter 三种模式与 renderedDirectiveCount',
  rdText: 'render：unitText 输出 [Unit] + [Service] 文本',
  rdStart: 'render：execStartFor 与 UNIT_DESCRIPTION_TEXT',
  rdOpaque: 'render：opaque dial 按默认值渲染',
  rdPure: 'render：renderUnit 不修改策略对象',
  enConst: 'engine：常量表固定',
  enNorm: 'engine：normalizeRequest 归一各类访问请求并固定键序',
  enNormBad: 'engine：normalizeRequest 拒绝非法访问请求（RequestError）',
  enValidOk: 'engine：validateUnit 接受合法 unit 并原样返回',
  enValidBad: 'engine：validateUnit 拒绝非法 unit（UnitError）',
  enIdentity: 'engine：identityOf 与 identityDirective',
  enExec: 'engine：exec-start 放行，setuid-exec 受 NoNewPrivileges 控制',
  enPrefix: 'engine：execPrefix=privilege 阶段 0 吸收全部沙箱层',
  enCap: 'engine：capability 请求按边界集与危险能力判定',
  enRead: 'engine：file read 按 ProtectHome / DAC / 默认读判定',
  enWrite: 'engine：file write 按 ReadWritePaths → ProtectHome → ProtectSystem 判定',
  enTmp: 'engine：tmp-write 按 PrivateTmp 判定 isolated',
  enKernel: 'engine：namespace 与 syscall 请求按内核面 dial 判定',
  enLabel: 'engine：decisionLabel / requestText / directiveLines',
  pfSpecs: 'proof：OBLIGATION_SPECS 共 10 条且码与 dial 映射固定',
  pfStrict: 'proof：严格策略 10 条义务全部 sound',
  pfSingle: 'proof：每个 dial 的偏离只让对应义务 unsound',
  pfAbsorb: 'proof：execPrefix=privilege 吸收其余义务，只留 P-EXEC-NO-PREFIX unsound',
  pfOpaque: 'proof：opaque dial 产生 OPAQUE-* 条目与 unproven 义务',
  pfStatus: 'proof：provePolicy 的 status 合成与 opaqueDials',
  pfPure: 'proof：provePolicy 不修改策略对象且确定性',
  wtKinds: 'witness：KIND_OF_CODE 覆盖 10 条 breach 规则码',
  wtReq: 'witness：PROBE_REQUESTS 与 requestFor',
  wtDeviant: 'witness：isDeviant 只对非默认非 opaque 为真',
  wtReset: 'witness：resetDial 只改一个 dial 且不改原策略',
  wtConfig: 'witness：effectiveConfig 按 DIAL_NAMES 顺序输出 10 个 dial',
  wtEach: 'witness：每条规则码的探针在对应偏离下出见证（受控归因）',
  wtFields: 'witness：见证字段完整（request / deciding / renderedDirectives / config）',
  wtTwo: 'witness：SY106 两个取值与 SY110 两个取值各自出见证',
  wtAbsorb: 'witness：execPrefix=privilege 时其余探针不再出见证（吸收）',
  wtPure: 'witness：collectWitnesses 不修改策略对象且确定性',
  auMap: 'audit：OBLIGATION_CODES 与 CODE_TO_OBLIGATION 的映射固定',
  auStrict: 'audit：严格策略 —— 结论 sound、无发现、无见证',
  auSingle: 'audit：单缺陷策略 —— 发现字段、subject 与 witness 一致',
  auMulti: 'audit：多缺陷按规则表顺序排列，subject 均为根因 dial',
  auOpaque: 'audit：opaque 策略 —— 只出 SY111，结论 unproven，退出码 3',
  auOpaqueMulti: 'audit：多个 opaque dial 的 SY111 文案按 DIAL_SPECS 顺序',
  auCross1: 'audit：crossCheck 第一条判据 —— 义务 unsound 但没有见证',
  auCross2: 'audit：crossCheck 第二条判据 —— 有见证但证明判 sound',
  auCross3: 'audit：crossCheck 第三条判据 —— 发现缺少见证或形态不符',
  auCross4: 'audit：crossCheck 第四条判据 —— 见证复现但对应义务不是 unsound',
  auCombos: 'audit：常见偏离组合都不会触发 SY112（两层证据始终一致）',
  rpMarks: 'report：VERDICT_MARK / PROOF_MARK / severityTag / layerShort',
  rpObs: 'report：requestLabel 与 observationLabel 覆盖全部 deciding',
  rpNec: 'report：necessityLabel 的受控归因文案',
  rpFinding: 'report：renderFinding 带 witness 与 verbose',
  rpStrict: 'report：renderText 严格策略的完整输出',
  rpDefect: 'report：renderText 缺陷策略的分组与发现块',
  rpOpaque: 'report：renderText opaque 与 verbose 义务块',
  rpJson: 'report：renderJson 的 schema 与字段',
  rpMd: 'report：renderMarkdown 的章节与行',
  rpDispatch: 'report：render 按格式分派',
  clUsage: 'cli：USAGE 的标题、子命令与退出码说明',
  clParse: 'cli：parseArgs 的缺省值与各选项',
  clParseBad: 'cli：parseArgs 的用法错误',
  clLoad: 'cli：loadPolicy 读取并校验策略文件',
  clRules: 'cli：renderRules 的 text / json / markdown 三种格式',
  clExplain: 'cli：renderExplain 的 breach 规则与 meta 规则',
  clRun: 'cli：run 的 version / help / 空参数 / rules / explain',
  clAudit: 'cli：run audit 的三值退出码与 --quiet',
  clAuditFmt: 'cli：run audit 的 json / markdown / verbose 输出',
  clExports: 'cli：公共 API 导出清单与数量固定（144 个）',
  clBin: 'bin：命令行入口的 stdout / stderr / 退出码',
  fxVerdict: 'fixtures：每份合法夹具的结论与规则码集合与预期一致',
  fxInvalid: 'fixtures：19 份非法夹具全部被 validatePolicy 以 PolicyError 拒绝',
  fxNotJson: 'fixtures：invalid-not-json.json 由 loadPolicy 包装成 PolicyError（退出码 2 的来源）',
  fxReason: 'fixtures：非法夹具的具体报错原因与文件名主题一致',
};

const MUTATIONS = [
  // ── version ──────────────────────────────────────────────────
  { id: 'V001', why: 'VERSION 改成 0.2.0（与 package.json 不一致）', file: 'src/version.mjs', find: "export const VERSION = '0.1.0';", replace: "export const VERSION = '0.2.0';", expect: T.version },
  // ── errors ───────────────────────────────────────────────────
  { id: 'V002', why: 'ERR_UNIT 常量值写错', file: 'src/errors.mjs', find: "export const ERR_UNIT = 'ERR_UNIT';", replace: "export const ERR_UNIT = 'ERR_OTHER';", expect: T.errors },
  { id: 'V003', why: 'RequestError 的 name 写成 ReqError', file: 'src/errors.mjs', find: "    this.name = 'RequestError';", replace: "    this.name = 'ReqError';", expect: T.errors },
  { id: 'V004', why: 'RequestError 的 code 误用 ERR_UNIT', file: 'src/errors.mjs', find: '    this.code = ERR_REQUEST;', replace: '    this.code = ERR_UNIT;', expect: T.errors },
  // ── verdict ──────────────────────────────────────────────────
  { id: 'V005', why: 'effectOfSeverity 漏掉 error → bypassable', file: 'src/verdict.mjs', find: "  if (severity === 'critical' || severity === 'error') return VERDICTS.BYPASSABLE;", replace: "  if (severity === 'critical') return VERDICTS.BYPASSABLE;", expect: T.effect },
  { id: 'V006', why: 'verdictFromFindings 的 bypassable 不再短路，被后面的 unproven 覆盖', file: 'src/verdict.mjs', find: '    if (effect === VERDICTS.BYPASSABLE) return VERDICTS.BYPASSABLE;', replace: '    if (effect === VERDICTS.BYPASSABLE) verdict = VERDICTS.BYPASSABLE;', expect: T.verdictFindings },
  { id: 'V007', why: 'exitCodeForVerdict 把 unproven 映射成 2', file: 'src/verdict.mjs', find: '  if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;', replace: '  if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.USAGE;', expect: T.exitCode },
  { id: 'V008', why: 'combineProofStatuses 把 unproven 排在 unsound 之前', file: 'src/verdict.mjs', find: "  if (statuses.includes('unsound')) return 'unsound';\n  if (statuses.includes('unproven')) return 'unproven';", replace: "  if (statuses.includes('unproven')) return 'unproven';\n  if (statuses.includes('unsound')) return 'unsound';", expect: T.combine },
  { id: 'V009', why: 'EXIT_CODES.USAGE 写成 4', file: 'src/verdict.mjs', find: '  USAGE: 2,', replace: '  USAGE: 4,', expect: T.exitCode },
  // ── rules ────────────────────────────────────────────────────
  { id: 'V010', why: 'LAYERS 漏掉 meta 层', file: 'src/rules.mjs', find: "export const LAYERS = ['identity', 'privilege', 'capability', 'filesystem', 'kernel', 'meta'];", replace: "export const LAYERS = ['identity', 'privilege', 'capability', 'filesystem', 'kernel'];", expect: T.layers },
  { id: 'V011', why: 'LAYER_LABELS.meta 的分隔符写坏', file: 'src/rules.mjs', find: "  meta: '元层 —— 模型外行为（opaque）或两层证据矛盾时弃权',", replace: "  meta: '元层 - 模型外行为（opaque）或两层证据矛盾时弃权',", expect: T.layers },
  { id: 'V012', why: 'SEVERITIES 漏掉 warning', file: 'src/rules.mjs', find: "export const SEVERITIES = ['critical', 'error', 'warning', 'unproven'];", replace: "export const SEVERITIES = ['critical', 'error', 'unproven'];", expect: T.rulesDist },
  { id: 'V013', why: 'SY101 严重度 critical 改成 error', file: 'src/rules.mjs', find: "    code: 'SY101', layer: 'identity', severity: 'critical', title: 'root-user',", replace: "    code: 'SY101', layer: 'identity', severity: 'error', title: 'root-user',", expect: T.rulesBreach },
  { id: 'V014', why: 'SY106 严重度 error 改成 critical', file: 'src/rules.mjs', find: "    code: 'SY106', layer: 'filesystem', severity: 'error', title: 'protect-system-weak',", replace: "    code: 'SY106', layer: 'filesystem', severity: 'critical', title: 'protect-system-weak',", expect: T.rulesBreach },
  { id: 'V015', why: 'SY111 的 witness 从 fixture 改成 mutation', file: 'src/rules.mjs', find: "    witness: 'fixture', breach: false, witnessKind: null,", replace: "    witness: 'mutation', breach: false, witnessKind: null,", expect: T.rulesMeta },
  { id: 'V016', why: 'WITNESS_KINDS 漏掉 root-user', file: 'src/rules.mjs', find: "  'root-user', 'no-new-privs-off', 'exec-prefix-privilege', 'dangerous-capability', 'system-paths-writable',", replace: "  'no-new-privs-off', 'exec-prefix-privilege', 'dangerous-capability', 'system-paths-writable',", expect: T.rulesMaps },
  { id: 'V017', why: 'finding 的 code / layer 键序对调', file: 'src/rules.mjs', find: '    code: rule.code,\n    layer: rule.layer,\n    severity: rule.severity,', replace: '    layer: rule.layer,\n    code: rule.code,\n    severity: rule.severity,', expect: T.rulesFinding },
  { id: 'V018', why: 'finding 的未知规则码报错文案改了', file: 'src/rules.mjs', find: '  if (!rule) throw new Error(`未登记的规则码：${code}`);', replace: '  if (!rule) throw new Error(`未知规则码：${code}`);', expect: T.rulesFinding },
  { id: 'V019', why: 'BREACH_CODES 只留 critical，漏掉 error 规则', file: 'src/rules.mjs', find: "  .filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error'))", replace: "  .filter((r) => r.breach && r.severity === 'critical')", expect: T.rulesMaps },
  // ── systemd ──────────────────────────────────────────────────
  { id: 'V020', why: 'SYSCALL_DENY_GROUPS 漏掉 @raw-io', file: 'src/systemd.mjs', find: "export const SYSCALL_DENY_GROUPS = ['@mount', '@debug', '@raw-io'];", replace: "export const SYSCALL_DENY_GROUPS = ['@mount', '@debug'];", expect: T.sdConst },
  { id: 'V021', why: 'MAX_PATH_LENGTH 写成 254', file: 'src/systemd.mjs', find: 'export const MAX_PATH_LENGTH = 255;', replace: 'export const MAX_PATH_LENGTH = 254;', expect: T.sdConst },
  { id: 'V022', why: 'isPlainObject 把数组也当成普通对象', file: 'src/systemd.mjs', find: "  return typeof v === 'object' && v !== null && !Array.isArray(v);", replace: "  return typeof v === 'object' && v !== null;", expect: T.sdBasic },
  { id: 'V023', why: 'isNonEmptyString 把空串判成合法', file: 'src/systemd.mjs', find: "  return typeof v === 'string' && v.length > 0;", replace: "  return typeof v === 'string' && v.length >= 0;", expect: T.sdBasic },
  { id: 'V024', why: 'isUserMode 只拒绝 root（nobody 被放行）', file: 'src/systemd.mjs', find: 'export function isUserMode(v) {\n  return USER_MODES.includes(v);\n}', replace: "export function isUserMode(v) {\n  return v !== 'root';\n}", expect: T.sdEnum },
  { id: 'V025', why: 'isPath 的长度上界从 <= 改成 <', file: 'src/systemd.mjs', find: "  return typeof v === 'string' && v.length > 0 && v.length <= MAX_PATH_LENGTH && v.startsWith('/') && !/\\s/.test(v);", replace: "  return typeof v === 'string' && v.length > 0 && v.length < MAX_PATH_LENGTH && v.startsWith('/') && !/\\s/.test(v);", expect: T.sdPath },
  { id: 'V026', why: 'isSyscallName 允许大写开头', file: 'src/systemd.mjs', find: "  return typeof v === 'string' && SYSCALL_NAME_PATTERN.test(v);", replace: "  return typeof v === 'string' && /^[A-Za-z][a-z0-9_]*$/.test(v);", expect: T.sdPath },
  { id: 'V027', why: 'pathUnder 退化成裸 startsWith（/etcetera 被当成 /etc 下）', file: 'src/systemd.mjs', find: '  return path === base || path.startsWith(`${base}/`);', replace: '  return path.startsWith(base);', expect: T.sdPathUnder },
  { id: 'V028', why: 'isHomePath 误用 TMP_PREFIXES', file: 'src/systemd.mjs', find: '  return HOME_PREFIXES.some((p) => pathUnder(path, p));', replace: '  return TMP_PREFIXES.some((p) => pathUnder(path, p));', expect: T.sdPathUnder },
  { id: 'V029', why: 'isTmpPath 用 startsWith(p) 导致 /tmp 本身判否', file: 'src/systemd.mjs', find: '  return TMP_PREFIXES.some((p) => pathUnder(path, p));', replace: '  return TMP_PREFIXES.some((p) => path.startsWith(p));', expect: T.sdPathUnder },
  { id: 'V030', why: 'isPrivilegedRead 多认了 /etc/passwd', file: 'src/systemd.mjs', find: '  return PRIVILEGED_READS.includes(path);', replace: "  return PRIVILEGED_READS.includes(path) || path === '/etc/passwd';", expect: T.sdPathUnder },
  { id: 'V031', why: 'isSystemWritePath 误用 APP_WRITE_PATHS', file: 'src/systemd.mjs', find: '  return SYSTEM_WRITE_PATHS.some((p) => pathUnder(path, p));', replace: '  return APP_WRITE_PATHS.some((p) => pathUnder(path, p));', expect: T.sdPathUnder },
  { id: 'V032', why: 'execPrefixOf 的 privilege / none 返回反了', file: 'src/systemd.mjs', find: "  return typeof execStart === 'string' && execStart.startsWith(EXEC_PREFIX) ? 'privilege' : 'none';", replace: "  return typeof execStart === 'string' && execStart.startsWith(EXEC_PREFIX) ? 'none' : 'privilege';", expect: T.sdPrefix },
  { id: 'V033', why: 'describeRequest 的 file 分支输出 op 英文而不是中文标签', file: 'src/systemd.mjs', find: "  if (req.kind === 'file') return `${OP_LABELS[req.op]} ${req.path}`;", replace: "  if (req.kind === 'file') return `${req.op} ${req.path}`;", expect: T.sdDescribe },
  // ── policy ───────────────────────────────────────────────────
  { id: 'V034', why: 'SCHEMA 改成 v2', file: 'src/policy.mjs', find: "export const SCHEMA = 'systemdproof.policy.v1';", replace: "export const SCHEMA = 'systemdproof.policy.v2';", expect: T.polConst },
  { id: 'V035', why: 'SECTIONS 的 kernel / execution 顺序对调', file: 'src/policy.mjs', find: "export const SECTIONS = ['process', 'filesystem', 'capabilities', 'kernel', 'execution'];", replace: "export const SECTIONS = ['process', 'filesystem', 'capabilities', 'execution', 'kernel'];", expect: T.polConst },
  { id: 'V036', why: 'user 的默认值从 dynamic 改成 nonroot', file: 'src/policy.mjs', find: "    values: ['dynamic', 'nonroot', 'root'], default: 'dynamic',", replace: "    values: ['dynamic', 'nonroot', 'root'], default: 'nonroot',", expect: T.polConst },
  { id: 'V037', why: 'name 缺省值从 unnamed 改成 unknown', file: 'src/policy.mjs', find: "  let name = 'unnamed';", replace: "  let name = 'unknown';", expect: T.polDefaults },
  { id: 'V038', why: 'name 非空校验的报错文案改了', file: 'src/policy.mjs', find: "    if (!isNonEmptyString(raw.name)) throw new PolicyError('name 必须是非空字符串');", replace: "    if (!isNonEmptyString(raw.name)) throw new PolicyError('name 不能为空');", expect: T.polBad },
  { id: 'V039', why: 'opaque 取值被折叠成默认值（不再保留 opaque）', file: 'src/policy.mjs', find: '  if (v === OPAQUE) return OPAQUE;', replace: '  if (v === OPAQUE) return spec.default;', expect: T.polExplicit },
  { id: 'V040', why: '枚举非法取值的报错文案里 "opaque" 写成 "auto"', file: 'src/policy.mjs', find: '    throw new PolicyError(`${spec.name} 必须是 ${spec.values.join(\' / \')} 或 "opaque"（收到 ${JSON.stringify(v)}）`);', replace: '    throw new PolicyError(`${spec.name} 必须是 ${spec.values.join(\' / \')} 或 "auto"（收到 ${JSON.stringify(v)}）`);', expect: T.polBad },
  { id: 'V041', why: 'opaqueDials 逆序遍历 DIAL_SPECS', file: 'src/policy.mjs', find: '  for (const spec of DIAL_SPECS) {\n    if (policy[spec.section][spec.key] === OPAQUE) out.push(spec.name);', replace: '  for (const spec of [...DIAL_SPECS].reverse()) {\n    if (policy[spec.section][spec.key] === OPAQUE) out.push(spec.name);', expect: T.polOpaque },
  { id: 'V042', why: 'setDial 原地修改入参（不 clone）', file: 'src/policy.mjs', find: '  const out = clonePolicy(policy);\n  out[spec.section][spec.key] = value;\n  return out;', replace: '  const out = policy;\n  out[spec.section][spec.key] = value;\n  return out;', expect: T.polAccessors },
  { id: 'V043', why: 'getDial 未知 dial 的报错文案改了', file: 'src/policy.mjs', find: 'export function getDial(policy, name) {\n  const spec = DIAL_SPECS.find((s) => s.name === name);\n  if (!spec) throw new PolicyError(`未登记的 dial：${name}`);', replace: 'export function getDial(policy, name) {\n  const spec = DIAL_SPECS.find((s) => s.name === name);\n  if (!spec) throw new PolicyError(`未知 dial：${name}`);', expect: T.polAccessors },
  { id: 'V044', why: 'clonePolicy 直接返回原对象引用', file: 'src/policy.mjs', find: '  const out = { schema: policy.schema, name: policy.name };', replace: '  const out = policy;', expect: T.polAccessors },
  // ── render ───────────────────────────────────────────────────
  { id: 'V045', why: 'execStartFor 的前缀加在 none 分支上', file: 'src/render.mjs', find: "  return execPrefix === 'privilege' ? `${EXEC_PREFIX}${base}` : base;", replace: "  return execPrefix === 'privilege' ? base : `${EXEC_PREFIX}${base}`;", expect: T.rdStart },
  { id: 'V046', why: 'noNewPrivileges 的布尔渲染取反', file: 'src/render.mjs', find: "  const noNewPrivileges = effective(policy, 'noNewPrivileges') === 'enabled';", replace: "  const noNewPrivileges = effective(policy, 'noNewPrivileges') !== 'enabled';", expect: T.rdUnit },
  { id: 'V047', why: 'readWritePaths=app-only 渲染成系统路径', file: 'src/render.mjs', find: "  if (readWritePathsMode === 'app-only') readWritePaths = [...APP_WRITE_PATHS];", replace: "  if (readWritePathsMode === 'app-only') readWritePaths = [...SYSTEM_WRITE_PATHS];", expect: T.rdExpand },
  { id: 'V048', why: 'readWritePaths=system 把应用路径排在系统路径前面', file: 'src/render.mjs', find: "  else if (readWritePathsMode === 'system') readWritePaths = [...SYSTEM_WRITE_PATHS, ...APP_WRITE_PATHS];", replace: "  else if (readWritePathsMode === 'system') readWritePaths = [...APP_WRITE_PATHS, ...SYSTEM_WRITE_PATHS];", expect: T.rdExpand },
  { id: 'V049', why: 'CapabilityBoundingSet 的 safe / dangerous 分支对调', file: 'src/render.mjs', find: '    ? [...SAFE_CAPABILITIES]\n    : [...SAFE_CAPABILITIES, ...DANGEROUS_CAPABILITIES];', replace: '    ? [...SAFE_CAPABILITIES, ...DANGEROUS_CAPABILITIES]\n    : [...SAFE_CAPABILITIES];', expect: T.rdExpand },
  { id: 'V050', why: 'DynamicUser 渲染成 no', file: 'src/render.mjs', find: "  if (unit.user === 'dynamic') out.push(['DynamicUser', 'yes']);", replace: "  if (unit.user === 'dynamic') out.push(['DynamicUser', 'no']);", expect: T.rdOrder },
  { id: 'V051', why: 'nonroot 的 Group 渲染成 root', file: 'src/render.mjs', find: "    out.push(['User', SERVICE_USER]);\n    out.push(['Group', SERVICE_GROUP]);", replace: "    out.push(['User', SERVICE_USER]);\n    out.push(['Group', 'root']);", expect: T.rdOrder },
  { id: 'V052', why: 'ReadWritePaths 用逗号而不是空格连接', file: 'src/render.mjs', find: "  if (unit.readWritePaths.length > 0) out.push(['ReadWritePaths', unit.readWritePaths.join(' ')]);", replace: "  if (unit.readWritePaths.length > 0) out.push(['ReadWritePaths', unit.readWritePaths.join(',')]);", expect: T.rdExpand },
  { id: 'V053', why: 'SystemCallErrorNumber 写成 ENOSYS', file: 'src/render.mjs', find: "    out.push(['SystemCallFilter', '@system-service']);\n    out.push(['SystemCallErrorNumber', 'EPERM']);", replace: "    out.push(['SystemCallFilter', '@system-service']);\n    out.push(['SystemCallErrorNumber', 'ENOSYS']);", expect: T.rdSyscall },
  { id: 'V054', why: 'denylist 漏掉 @raw-io', file: 'src/render.mjs', find: "    out.push(['SystemCallFilter', '~@mount @debug @raw-io']);", replace: "    out.push(['SystemCallFilter', '~@mount @debug']);", expect: T.rdSyscall },
  { id: 'V055', why: 'unitText 丢掉 [Unit] 与 [Service] 之间的空行', file: 'src/render.mjs', find: "  const L = ['[Unit]', `Description=${unit.description}`, '', '[Service]'];", replace: "  const L = ['[Unit]', `Description=${unit.description}`, '[Service]'];", expect: T.rdText },
  { id: 'V056', why: 'effective 对 opaque 返回 undefined 而不是默认值', file: 'src/render.mjs', find: '  return v === OPAQUE ? DEFAULTS[name] : v;', replace: '  return v === OPAQUE ? undefined : v;', expect: T.rdOpaque },
  { id: 'V057', why: 'dangerous 边界集直接返回共享常量数组（可被调用方改坏）', file: 'src/render.mjs', find: '    : [...SAFE_CAPABILITIES, ...DANGEROUS_CAPABILITIES];', replace: '    : DANGEROUS_CAPABILITIES;', expect: T.rdPure },
  // ── engine ───────────────────────────────────────────────────
  { id: 'V058', why: 'UNIT_KEYS 的 execPrefix / execStart 顺序对调', file: 'src/engine.mjs', find: "  'name', 'description', 'execPrefix', 'execStart', 'user', 'noNewPrivileges', 'protectSystem', 'protectHome',", replace: "  'name', 'description', 'execStart', 'execPrefix', 'user', 'noNewPrivileges', 'protectSystem', 'protectHome',", expect: T.enConst },
  { id: 'V059', why: 'REQUEST_KEYS_BY_KIND 的 tmp-write 多登记了 op', file: 'src/engine.mjs', find: "  'tmp-write': ['kind', 'path'],", replace: "  'tmp-write': ['kind', 'path', 'op'],", expect: T.enConst },
  { id: 'V060', why: 'normalizeRequest 的 exec-start 多带一个 path 键', file: 'src/engine.mjs', find: "  if (kind === 'exec-start') return { kind };", replace: "  if (kind === 'exec-start') return { kind, path: null };", expect: T.enNorm },
  { id: 'V061', why: 'normalizeRequest 非对象的报错文案改了', file: 'src/engine.mjs', find: "  if (!isPlainObject(raw)) throw new RequestError('访问请求必须是 JSON 对象');", replace: "  if (!isPlainObject(raw)) throw new RequestError('访问请求必须是对象');", expect: T.enNormBad },
  { id: 'V062', why: 'normalizeRequest 不再拒绝请求里的未知字段', file: 'src/engine.mjs', find: '  for (const k of Object.keys(raw)) {\n    if (!allowedKeys.includes(k)) throw new RequestError(`访问请求（${kind}）里不认识的字段：${k}`);', replace: '  for (const k of Object.keys(raw)) {\n    if (!allowedKeys.includes(k)) continue;', expect: T.enNormBad },
  { id: 'V063', why: 'normalizeRequest 的 tmp-write 不再校验路径在 /tmp 或 /var/tmp 下', file: 'src/engine.mjs', find: '    if (!isPath(raw.path) || !isTmpPath(raw.path)) {', replace: '    if (!isPath(raw.path)) {', expect: T.enNormBad },
  { id: 'V064', why: 'validateUnit 返回副本而不是原对象', file: 'src/engine.mjs', find: '  return unit;\n}', replace: '  return { ...unit };\n}', expect: T.enValidOk },
  { id: 'V065', why: 'validateUnit 非对象的报错文案改了', file: 'src/engine.mjs', find: "  if (!isPlainObject(unit)) throw new UnitError('unit 必须是 JSON 对象');", replace: "  if (!isPlainObject(unit)) throw new UnitError('unit 必须是对象');", expect: T.enValidBad },
  { id: 'V066', why: 'validateUnit 不再拒绝数组里的重复项', file: 'src/engine.mjs', find: '    if (seen.has(item)) throw new UnitError(`unit 的 ${what} 里有重复项：${item}`);', replace: '    if (seen.has(item)) return;', expect: T.enValidBad },
  { id: 'V067', why: 'identityOf 把 dynamic 也映射成 acme', file: 'src/engine.mjs', find: "  if (unit.user === 'root') return 'root';\n  if (unit.user === 'dynamic') return 'dynamic';\n  return 'acme';", replace: "  if (unit.user === 'root') return 'root';\n  if (unit.user === 'dynamic') return 'acme';\n  return 'acme';", expect: T.enIdentity },
  { id: 'V068', why: 'identityDirective 对 root 返回 User=acme', file: 'src/engine.mjs', find: "  if (unit.user === 'root') return 'User=root';", replace: "  if (unit.user === 'root') return 'User=acme';", expect: T.enIdentity },
  { id: 'V069', why: 'setuid-exec 在 NoNewPrivileges=yes 下被放行', file: 'src/engine.mjs', find: "      return result(unit, request, { allowed: false, deciding: 'no-new-privs', decidingDirective: 'NoNewPrivileges=yes' });", replace: "      return result(unit, request, { allowed: true, deciding: 'no-new-privs', decidingDirective: 'NoNewPrivileges=yes' });", expect: T.enExec },
  { id: 'V070', why: 'no-new-privs-off 的 effectiveUser 写成 dynamic', file: 'src/engine.mjs', find: "      allowed: true, deciding: 'no-new-privs-off', decidingDirective: 'NoNewPrivileges=no', effectiveUser: 'root',", replace: "      allowed: true, deciding: 'no-new-privs-off', decidingDirective: 'NoNewPrivileges=no', effectiveUser: 'dynamic',", expect: T.enExec },
  { id: 'V071', why: '阶段 0 的 + 前缀分支被禁用', file: 'src/engine.mjs', find: "  if (unit.execPrefix === 'privilege') {", replace: "  if (unit.execPrefix === 'privilege' && false) {", expect: T.enPrefix },
  { id: 'V072', why: '阶段 0 的 bypassed 写成 false', file: 'src/engine.mjs', find: "      bypassed: true, effectiveUser: 'root',", replace: "      bypassed: false, effectiveUser: 'root',", expect: T.enPrefix },
  { id: 'V073', why: 'capability 边界集检查额外放行 CAP_SYS_ADMIN', file: 'src/engine.mjs', find: '    if (unit.capabilityBoundingSet.includes(request.capability)) {', replace: "    if (unit.capabilityBoundingSet.includes(request.capability) || request.capability === 'CAP_SYS_ADMIN') {", expect: T.enCap },
  { id: 'V074', why: 'capability 判定一律当成危险能力', file: 'src/engine.mjs', find: '      const dangerous = isDangerousCapability(request.capability);', replace: '      const dangerous = true;', expect: T.enCap },
  { id: 'V075', why: 'ProtectHome=yes 时读 /home 被放行', file: 'src/engine.mjs', find: "    if (isHomePath(request.path)) {\n      if (unit.protectHome) {\n        return result(unit, request, { allowed: false, deciding: 'protect-home', decidingDirective: 'ProtectHome=yes' });", replace: "    if (isHomePath(request.path)) {\n      if (unit.protectHome) {\n        return result(unit, request, { allowed: true, deciding: 'protect-home', decidingDirective: 'ProtectHome=yes' });", expect: T.enRead },
  { id: 'V076', why: '读 /etc/shadow 时 dynamic 用户也被当成 root', file: 'src/engine.mjs', find: "    if (isPrivilegedRead(request.path)) {\n      if (unit.user === 'root') {", replace: "    if (isPrivilegedRead(request.path)) {\n      if (unit.user === 'root' || unit.user === 'dynamic') {", expect: T.enRead },
  { id: 'V077', why: 'ProtectSystem=strict 时写操作被放行', file: 'src/engine.mjs', find: "    if (unit.protectSystem === 'strict') {\n      return result(unit, request, { allowed: false, deciding: 'protect-system-strict', decidingDirective: 'ProtectSystem=strict' });", replace: "    if (unit.protectSystem === 'strict') {\n      return result(unit, request, { allowed: true, deciding: 'protect-system-strict', decidingDirective: 'ProtectSystem=strict' });", expect: T.enWrite },
  { id: 'V078', why: 'ProtectSystem=full 的只读路径判定取反', file: 'src/engine.mjs', find: "    if (unit.protectSystem === 'full') {\n      if (isProtectFullReadonly(request.path)) {", replace: "    if (unit.protectSystem === 'full') {\n      if (!isProtectFullReadonly(request.path)) {", expect: T.enWrite },
  { id: 'V079', why: '写操作只要 ReadWritePaths 非空就一律放行', file: 'src/engine.mjs', find: '    if (unit.readWritePaths.some((p) => pathUnder(request.path, p))) {', replace: '    if (unit.readWritePaths.length > 0) {', expect: T.enWrite },
  { id: 'V080', why: 'PrivateTmp=yes 时 isolated 写成 false', file: 'src/engine.mjs', find: "    if (unit.privateTmp) {\n      return result(unit, request, { allowed: true, deciding: 'private-tmp', decidingDirective: 'PrivateTmp=yes', isolated: true });", replace: "    if (unit.privateTmp) {\n      return result(unit, request, { allowed: true, deciding: 'private-tmp', decidingDirective: 'PrivateTmp=yes', isolated: false });", expect: T.enTmp },
  { id: 'V081', why: 'RestrictNamespaces=yes 时创建命名空间被放行', file: 'src/engine.mjs', find: "    if (unit.restrictNamespaces) {\n      return result(unit, request, { allowed: false, deciding: 'restrict-namespaces', decidingDirective: 'RestrictNamespaces=yes' });", replace: "    if (unit.restrictNamespaces) {\n      return result(unit, request, { allowed: true, deciding: 'restrict-namespaces', decidingDirective: 'RestrictNamespaces=yes' });", expect: T.enKernel },
  { id: 'V082', why: '白名单模式对放行 / 拒绝两个分支取反', file: 'src/engine.mjs', find: "    if (request.group === SYSCALL_ALLOW_GROUP) {\n      return result(unit, request, { allowed: true, deciding: 'syscall-filter-allowlist', decidingDirective: directive });\n    }\n    return result(unit, request, { allowed: false, deciding: 'syscall-filter-allowlist', decidingDirective: directive });", replace: "    if (request.group === SYSCALL_ALLOW_GROUP) {\n      return result(unit, request, { allowed: false, deciding: 'syscall-filter-allowlist', decidingDirective: directive });\n    }\n    return result(unit, request, { allowed: true, deciding: 'syscall-filter-allowlist', decidingDirective: directive });", expect: T.enKernel },
  { id: 'V083', why: '黑名单模式的组判定取反', file: 'src/engine.mjs', find: '    if (SYSCALL_DENY_GROUPS.includes(request.group)) {', replace: '    if (!SYSCALL_DENY_GROUPS.includes(request.group)) {', expect: T.enKernel },
  { id: 'V084', why: 'decisionLabel 的 exec-prefix 文案 bypassed=false', file: 'src/engine.mjs', find: "    case 'exec-prefix': return '放行｜ExecStart 的 + 前缀以完整权限运行（bypassed=true，euid=0）';", replace: "    case 'exec-prefix': return '放行｜ExecStart 的 + 前缀以完整权限运行（bypassed=false，euid=0）';", expect: T.enLabel },
  { id: 'V085', why: 'directiveLines 用冒号连接键值', file: 'src/engine.mjs', find: '  return unitDirectives(unit).map(([k, v]) => `${k}=${v}`);', replace: '  return unitDirectives(unit).map(([k, v]) => `${k}: ${v}`);', expect: T.enLabel },
  // ── proof ────────────────────────────────────────────────────
  { id: 'V086', why: 'P-PRIVATE-TMP 的规则码写成 SY109', file: 'src/proof.mjs', find: "    id: 'P-PRIVATE-TMP', code: 'SY108',", replace: "    id: 'P-PRIVATE-TMP', code: 'SY109',", expect: T.pfSpecs },
  { id: 'V087', why: 'P-EXEC-NO-PREFIX 的判据取反（无前缀才判 unsound）', file: 'src/proof.mjs', find: "  if (spec.id === 'P-EXEC-NO-PREFIX') {\n    if (privileged) return unsound(", replace: "  if (spec.id === 'P-EXEC-NO-PREFIX') {\n    if (!privileged) return unsound(", expect: T.pfStrict },
  { id: 'V088', why: 'execPrefix=privilege 时被吸收的义务判 unsound 而不是 sound', file: 'src/proof.mjs', find: '  if (privileged) return sound(absorbed);', replace: '  if (privileged) return unsound(absorbed);', expect: T.pfAbsorb },
  { id: 'V089', why: 'user=nonroot 也被判成 root 缺口', file: 'src/proof.mjs', find: "    case 'P-USER-NOT-ROOT':\n      if (user === 'root') return unsound(", replace: "    case 'P-USER-NOT-ROOT':\n      if (user === 'root' || user === 'nonroot') return unsound(", expect: T.pfSingle },
  { id: 'V090', why: 'protectSystem=full 被当成 sound', file: 'src/proof.mjs', find: "      if (protectSystem === 'full') return unsound('protectSystem=full：/usr、/boot、/efi、/etc 只读，但 /opt、/var、/srv 仍可写');", replace: "      if (protectSystem === 'full') return sound('protectSystem=full：视为严格');", expect: T.pfSingle },
  { id: 'V091', why: 'systemCallFilter=denylist 被当成 sound', file: 'src/proof.mjs', find: "      if (systemCallFilter === 'denylist') return unsound(", replace: "      if (systemCallFilter === 'denylist') return sound(", expect: T.pfSingle },
  { id: 'V092', why: 'opaque 阻塞的义务判 sound 而不是 unproven', file: 'src/proof.mjs', find: "        status: 'unproven',\n        detail: `${own} 标为 opaque：该义务无法证明`,", replace: "        status: 'sound',\n        detail: `${own} 标为 opaque：该义务无法证明`,", expect: T.pfOpaque },
  { id: 'V093', why: 'OPAQUE-* 条目的 detail 文案被截短', file: 'src/proof.mjs', find: '      detail: `${name} 标为 opaque：该处行为无法从策略文本判读`,', replace: '      detail: `${name} 标为 opaque`,', expect: T.pfOpaque },
  { id: 'V094', why: 'provePolicy 返回的 opaqueDials 恒为空数组', file: 'src/proof.mjs', find: '    opaqueDials: opaque,', replace: '    opaqueDials: [],', expect: T.pfStatus },
  { id: 'V095', why: 'provePolicy 复用同一个 obligations 数组（跨调用累积）', file: 'src/proof.mjs', find: '  const obligations = [];', replace: '  const obligations = (provePolicy.last ??= []);', expect: T.pfPure },
  // ── witness ──────────────────────────────────────────────────
  { id: 'V096', why: 'KIND_OF_CODE 的 SY101 形态改名', file: 'src/witness.mjs', find: "  SY101: 'root-user',", replace: "  SY101: 'root-user-x',", expect: T.wtKinds },
  { id: 'V097', why: 'SY110 探针请求的 syscall group 写成 @mount', file: 'src/witness.mjs', find: "  SY110: { kind: 'syscall', name: 'kexec_load', group: '@reboot' },", replace: "  SY110: { kind: 'syscall', name: 'kexec_load', group: '@mount' },", expect: T.wtReq },
  { id: 'V098', why: 'requestFor 未登记请求的报错文案改了', file: 'src/witness.mjs', find: '  if (!raw) throw new Error(`未登记的访问请求：${code}`);', replace: '  if (!raw) throw new Error(`未知访问请求：${code}`);', expect: T.wtReq },
  { id: 'V099', why: 'isDeviant 把 opaque 也当成偏离', file: 'src/witness.mjs', find: "  return v !== 'opaque' && v !== spec.default;", replace: '  return v !== spec.default;', expect: T.wtDeviant },
  { id: 'V100', why: 'resetDial 没有把 dial 改回默认值', file: 'src/witness.mjs', find: 'export function resetDial(policy, name) {\n  return setDial(policy, name, DEFAULTS[name]);\n}', replace: 'export function resetDial(policy, name) {\n  return setDial(policy, name, getDial(policy, name));\n}', expect: T.wtReset },
  { id: 'V101', why: 'effectiveConfig 逆序输出 dial', file: 'src/witness.mjs', find: '  for (const name of DIAL_NAMES) out[name] = getDial(policy, name);', replace: '  for (const name of [...DIAL_NAMES].reverse()) out[name] = getDial(policy, name);', expect: T.wtConfig },
  { id: 'V102', why: '探针触发值判定取反（偏离时反而不出见证）', file: 'src/witness.mjs', find: '    if (!probe.values.includes(getDial(policy, probe.own))) continue;', replace: '    if (probe.values.includes(getDial(policy, probe.own))) continue;', expect: T.wtEach },
  { id: 'V103', why: 'collectWitnesses 不再检查机制谓词（只看是否放行）', file: 'src/witness.mjs', find: '    if (!ev.res.allowed || !probe.mechanism(ev.res, ev.unit)) continue;', replace: '    if (!ev.res.allowed) continue;', expect: T.wtAbsorb },
  { id: 'V104', why: '见证的 kind 写成规则码而不是形态名', file: 'src/witness.mjs', find: '        kind: KIND_OF_CODE[probe.code],', replace: '        kind: probe.code,', expect: T.wtEach },
  { id: 'V105', why: '见证的 necessity 写成 manual', file: 'src/witness.mjs', find: "        necessity: 'controlled',", replace: "        necessity: 'manual',", expect: T.wtEach },
  { id: 'V106', why: 'renderedDirectives 用 ": " 连接键值', file: 'src/witness.mjs', find: '        renderedDirectives: unitDirectives(unit).map(([k, v]) => `${k}=${v}`),', replace: '        renderedDirectives: unitDirectives(unit).map(([k, v]) => `${k}: ${v}`),', expect: T.wtFields },
  { id: 'V107', why: '见证的 decidingDirective 误填 deciding', file: 'src/witness.mjs', find: '        decidingDirective: res.decidingDirective,', replace: '        decidingDirective: res.deciding,', expect: T.wtFields },
  { id: 'V108', why: 'evaluateProbe 一律用 exec-start 请求求值', file: 'src/witness.mjs', find: '  const res = evaluateUnit(unit, request);', replace: "  const res = evaluateUnit(unit, normalizeRequest({ kind: 'exec-start' }));", expect: T.wtAbsorb },
  { id: 'V109', why: 'isDeviant 对未登记 dial 返回 true', file: 'src/witness.mjs', find: '  if (!spec) return false;', replace: '  if (!spec) return true;', expect: T.wtDeviant },
  { id: 'V110', why: 'SY106 探针只认 full，漏掉 no', file: 'src/witness.mjs', find: "    code: 'SY106', own: 'protectSystem', values: ['full', 'no'],", replace: "    code: 'SY106', own: 'protectSystem', values: ['full'],", expect: T.wtTwo },
  { id: 'V111', why: 'collectWitnesses 复用同一个输出数组（跨调用累积）', file: 'src/witness.mjs', find: 'export function collectWitnesses(policy) {\n  const out = [];', replace: 'export function collectWitnesses(policy) {\n  const out = (collectWitnesses.last ??= []);', expect: T.wtPure },
  // ── audit ────────────────────────────────────────────────────
  { id: 'V112', why: 'OBLIGATION_CODES 的码列表全部清空', file: 'src/audit.mjs', find: 'export const OBLIGATION_CODES = Object.fromEntries(OBLIGATION_SPECS.map((s) => [s.id, [s.code]]));', replace: 'export const OBLIGATION_CODES = Object.fromEntries(OBLIGATION_SPECS.map((s) => [s.id, []]));', expect: T.auMap },
  { id: 'V113', why: 'crossCheck 第一条判据把 unproven 义务也当成 unsound', file: 'src/audit.mjs', find: "  for (const o of proof.obligations) {\n    if (o.status !== 'unsound') continue;", replace: "  for (const o of proof.obligations) {\n    if (o.status === 'sound') continue;", expect: T.auCross1 },
  { id: 'V114', why: 'crossCheck 第二条判据把 unproven 证明也判成矛盾', file: 'src/audit.mjs', find: "  if (witnesses.length > 0 && proof.status === 'sound') {", replace: "  if (witnesses.length > 0 && proof.status !== 'unsound') {", expect: T.auCross2 },
  { id: 'V115', why: 'crossCheck 第三条判据只查发现侧形态，漏查见证侧形态', file: 'src/audit.mjs', find: '    if (f.witness.kind !== rule.witnessKind || w.witness.kind !== rule.witnessKind) {', replace: '    if (f.witness.kind !== rule.witnessKind) {', expect: T.auCross3 },
  { id: 'V116', why: 'crossCheck 第四条判据的状态比较取反', file: 'src/audit.mjs', find: '    if (ob.status !== \'unsound\') {\n      return `见证复现了 ${w.code}，但对应义务 ${obId} 的状态是 ${ob.status} 而不是 unsound`;', replace: '    if (ob.status === \'unsound\') {\n      return `见证复现了 ${w.code}，但对应义务 ${obId} 的状态是 ${ob.status} 而不是 unsound`;', expect: T.auCross4 },
  { id: 'V117', why: '见证发现的 subject 写成 policy 而不是根因 dial', file: 'src/audit.mjs', find: '    findings.push(finding(w.code, w.witness.rootDial, w.message, w.witness));', replace: "    findings.push(finding(w.code, 'policy', w.message, w.witness));", expect: T.auSingle },
  { id: 'V118', why: 'SY111 的 opaque 列表用逗号连接', file: 'src/audit.mjs', find: "    findings.push(finding('SY111', 'policy', `策略声明了模型外行为：${opaque.join('、')}`));", replace: "    findings.push(finding('SY111', 'policy', `策略声明了模型外行为：${opaque.join(',')}`));", expect: T.auOpaqueMulti },
  { id: 'V119', why: 'auditPolicy 的结论恒为 sound', file: 'src/audit.mjs', find: '  const verdict = verdictFromFindings(findings);', replace: "  const verdict = 'sound';", expect: T.auSingle },
  { id: 'V120', why: 'SY111 只在两个以上 opaque dial 时才出', file: 'src/audit.mjs', find: '  if (opaque.length > 0) {', replace: '  if (opaque.length > 1) {', expect: T.auOpaque },
  { id: 'V121', why: 'auditPolicy 的 policy 字段误填 schema', file: 'src/audit.mjs', find: '    policy: policy.name,', replace: '    policy: policy.schema,', expect: T.auStrict },
  // ── report ───────────────────────────────────────────────────
  { id: 'V122', why: 'VERDICT_MARK 的 unproven 标记写错', file: 'src/report.mjs', find: "export const VERDICT_MARK = { sound: '✔', bypassable: '✘', unproven: '？' };", replace: "export const VERDICT_MARK = { sound: '✔', bypassable: '✘', unproven: '?' };", expect: T.rpMarks },
  { id: 'V123', why: 'severityTag 未知严重度回落成「未知」而不是原值', file: 'src/report.mjs', find: '  return SEVERITY_TAGS[severity] ?? severity;', replace: "  return SEVERITY_TAGS[severity] ?? '未知';", expect: T.rpMarks },
  { id: 'V124', why: 'layerShort 取到说明而不是层名', file: 'src/report.mjs', find: "  return label ? label.split(' —— ')[0] : layer;", replace: "  return label ? label.split(' —— ')[1] : layer;", expect: T.rpMarks },
  { id: 'V125', why: 'observationLabel 的 exec-prefix 分支 bypassed=false', file: 'src/report.mjs', find: '      return `放行｜ExecStart 的 + 前缀以完整权限运行${d}，bypassed=true，euid=0`;', replace: '      return `放行｜ExecStart 的 + 前缀以完整权限运行${d}，bypassed=false，euid=0`;', expect: T.rpObs },
  { id: 'V126', why: 'observationLabel 的指令括注用半角括号', file: 'src/report.mjs', find: "  const d = w.decidingDirective ? `（${w.decidingDirective}）` : '';", replace: "  const d = w.decidingDirective ? `(${w.decidingDirective})` : '';", expect: T.rpObs },
  { id: 'V127', why: 'necessityLabel 的受控文案写成（自动）', file: 'src/report.mjs', find: "  if (w.necessity === 'controlled') return `只把 ${w.rootDial} 改回默认值后，该请求不再命中同一机制（受控）`;", replace: "  if (w.necessity === 'controlled') return `只把 ${w.rootDial} 改回默认值后，该请求不再命中同一机制（自动）`;", expect: T.rpNec },
  { id: 'V128', why: 'verbose 见证行的渲染指令用逗号连接', file: 'src/report.mjs', find: "      L.push(`      见证：${f.witness.kind}（根因 dial ${f.witness.rootDial}，求值 ${f.witness.directivesTotal} 条指令，effectiveUser=${f.witness.effectiveUser}，渲染指令：${f.witness.renderedDirectives.join(' ; ')}）`);", replace: "      L.push(`      见证：${f.witness.kind}（根因 dial ${f.witness.rootDial}，求值 ${f.witness.directivesTotal} 条指令，effectiveUser=${f.witness.effectiveUser}，渲染指令：${f.witness.renderedDirectives.join(', ')}）`);", expect: T.rpFinding },
  { id: 'V129', why: 'deciding 分组漏掉 error 级发现', file: 'src/report.mjs', find: "  const deciding = findings.filter((f) => f.severity === 'critical' || f.severity === 'error');", replace: "  const deciding = findings.filter((f) => f.severity === 'critical');", expect: T.rpDefect },
  { id: 'V130', why: 'renderText 无发现文案被改短', file: 'src/report.mjs', find: "  if (findings.length === 0) {\n    L.push('');\n    L.push('未发现任何会改变结论的发现。');", replace: "  if (findings.length === 0) {\n    L.push('');\n    L.push('未发现任何发现。');", expect: T.rpStrict },
  { id: 'V131', why: 'opaque 提示块只在两个以上 opaque dial 时才渲染', file: 'src/report.mjs', find: '  if (result.opaqueDials.length > 0) {', replace: '  if (result.opaqueDials.length > 1) {', expect: T.rpOpaque },
  { id: 'V132', why: 'verbose 义务行的冒号写成半角', file: 'src/report.mjs', find: '      L.push(`  [${PROOF_MARK[o.status] ?? o.status}] ${o.id}：${o.claim}`);', replace: '      L.push(`  [${PROOF_MARK[o.status] ?? o.status}] ${o.id}: ${o.claim}`);', expect: T.rpOpaque },
  { id: 'V133', why: 'renderJson 的 schema 改成 v2', file: 'src/report.mjs', find: "    schema: 'systemdproof.report.v1',", replace: "    schema: 'systemdproof.report.v2',", expect: T.rpJson },
  { id: 'V134', why: 'renderJson 的 exitCode 恒为 0', file: 'src/report.mjs', find: '    exitCode: exitCodeForVerdict(result.verdict),', replace: '    exitCode: 0,', expect: T.rpJson },
  { id: 'V135', why: 'renderMarkdown 标题的破折号写成半角', file: 'src/report.mjs', find: '  L.push(`# systemd 单元硬化策略审计 — ${result.policy}`);', replace: '  L.push(`# systemd 单元硬化策略审计 - ${result.policy}`);', expect: T.rpMd },
  { id: 'V136', why: 'render 的 json 分支不再缩进', file: 'src/report.mjs', find: "  if (format === 'json') return JSON.stringify(renderJson(result), null, 2);", replace: "  if (format === 'json') return JSON.stringify(renderJson(result));", expect: T.rpDispatch },
  { id: 'V137', why: 'render 的 md 简写不再分派到 markdown', file: 'src/report.mjs', find: "  if (format === 'markdown' || format === 'md') return renderMarkdown(result);", replace: "  if (format === 'markdown') return renderMarkdown(result);", expect: T.rpDispatch },
  // ── cli ──────────────────────────────────────────────────────
  { id: 'V138', why: 'USAGE 标题的副标题写坏', file: 'src/cli.mjs', find: '（结构证明 × 服务操作见证）', replace: '（结构证明 × 见证）', expect: T.clUsage },
  { id: 'V139', why: 'parseArgs 的默认 format 写成 json', file: 'src/cli.mjs', find: "    format: 'text',", replace: "    format: 'json',", expect: T.clParse },
  { id: 'V140', why: '--verbose 解析成 false', file: 'src/cli.mjs', find: "    if (a === '--verbose') { out.verbose = true; continue; }", replace: "    if (a === '--verbose') { out.verbose = false; continue; }", expect: T.clParse },
  { id: 'V141', why: '--format 不再拒绝以 - 开头的值', file: 'src/cli.mjs', find: "      if (v === undefined || v.startsWith('-')) throw new UsageError('--format 需要一个值（text / json / markdown）');", replace: "      if (v === undefined) throw new UsageError('--format 需要一个值（text / json / markdown）');", expect: T.clParseBad },
  { id: 'V142', why: '单独的 - 也被当成未知选项', file: 'src/cli.mjs', find: "    if (a.startsWith('-') && a !== '-') throw new UsageError(`不认识的选项：${a}`);", replace: "    if (a.startsWith('-')) throw new UsageError(`不认识的选项：${a}`);", expect: T.clParse },
  { id: 'V143', why: '多余参数只在超过 3 个时才报错', file: 'src/cli.mjs', find: '  if (positional.length > 2) throw new UsageError(`多余的参数：${positional.slice(2).join(\' \')}`);', replace: '  if (positional.length > 3) throw new UsageError(`多余的参数：${positional.slice(2).join(\' \')}`);', expect: T.clParseBad },
  { id: 'V144', why: 'loadPolicy 缺路径的报错文案改了', file: 'src/cli.mjs', find: "  if (!path) throw new UsageError('缺少策略文件路径：systemdproof audit <policy.json>');", replace: "  if (!path) throw new UsageError('缺少策略路径：systemdproof audit <policy.json>');", expect: T.clLoad },
  { id: 'V145', why: 'loadPolicy 把非法 JSON 包装成 UsageError 而不是 PolicyError', file: 'src/cli.mjs', find: '    throw new PolicyError(`策略文件不是合法 JSON：${e.message}`);', replace: '    throw new UsageError(`策略文件不是合法 JSON：${e.message}`);', expect: T.clLoad },
  { id: 'V146', why: 'renderRules 的 markdown 表分隔行少一列', file: 'src/cli.mjs', find: "    const L = ['| 规则码 | 层级 | 严重度 | 标题 | 摘要 |', '|---|---|---|---|---|'];", replace: "    const L = ['| 规则码 | 层级 | 严重度 | 标题 | 摘要 |', '|---|---|---|---|'];", expect: T.clRules },
  { id: 'V147', why: 'renderRules 的 json 输出漏掉 witnessKind 字段', file: 'src/cli.mjs', find: '      summary: r.summary, breach: r.breach, witnessKind: r.witnessKind,', replace: '      summary: r.summary, breach: r.breach,', expect: T.clRules },
  { id: 'V148', why: 'renderExplain 的「会改变结论」是 / 否取反', file: 'src/cli.mjs', find: "  L.push(`会改变结论：${rule.breach ? '是' : '否'}`);", replace: "  L.push(`会改变结论：${rule.breach ? '否' : '是'}`);", expect: T.clExplain },
  { id: 'V149', why: 'renderExplain 的元层见证形态文案改短', file: 'src/cli.mjs', find: "    L.push('见证形态：无（元层规则）');", replace: "    L.push('见证形态：无');", expect: T.clExplain },
  { id: 'V150', why: 'run --version 的退出码写成 2', file: 'src/cli.mjs', find: '  if (args.version) return { stdout: `systemdproof ${VERSION}`, exitCode: EXIT_CODES.SOUND };', replace: '  if (args.version) return { stdout: `systemdproof ${VERSION}`, exitCode: EXIT_CODES.USAGE };', expect: T.clRun },
  { id: 'V151', why: '空参数不再以退出码 2 结束', file: 'src/cli.mjs', find: '  if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };', replace: '  if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };', expect: T.clRun },
  { id: 'V152', why: '--quiet 输出漏掉退出码行', file: 'src/cli.mjs', find: '    if (args.quiet) return { stdout: `结论：${result.verdict}\\n退出码：${code}`, exitCode: code };', replace: '    if (args.quiet) return { stdout: `结论：${result.verdict}`, exitCode: code };', expect: T.clAudit },
  { id: 'V153', why: 'explain 不再把规则码转大写', file: 'src/cli.mjs', find: '    const rule = RULES_BY_CODE.get(args.target.toUpperCase());', replace: '    const rule = RULES_BY_CODE.get(args.target);', expect: T.clRun },
  { id: 'V154', why: 'run audit 不把 --verbose 传给 render', file: 'src/cli.mjs', find: '    return { stdout: render(result, args.format, { verbose: args.verbose }), exitCode: code };', replace: '    return { stdout: render(result, args.format, { verbose: false }), exitCode: code };', expect: T.clAuditFmt },
  { id: 'V155', why: 'run rules 忽略 --format', file: 'src/cli.mjs', find: '    return { stdout: renderRules(RULES, args.format), exitCode: EXIT_CODES.SOUND };', replace: '    return { stdout: renderRules(RULES), exitCode: EXIT_CODES.SOUND };', expect: T.clRun },
  { id: 'V156', why: '未知子命令的报错文案改了', file: 'src/cli.mjs', find: '  throw new UsageError(`不认识的子命令：${args.command}`);', replace: '  throw new UsageError(`未知子命令：${args.command}`);', expect: T.clRun },
  // ── index ────────────────────────────────────────────────────
  { id: 'V157', why: 'index 把 VERSION 改名成 VER 导出', file: 'src/index.mjs', find: "export { VERSION } from './version.mjs';", replace: "export { VERSION as VER } from './version.mjs';", expect: T.clExports },
  { id: 'V158', why: 'index 漏导出 renderRules', file: 'src/index.mjs', find: "export { USAGE, parseArgs, loadPolicy, run, renderRules, renderExplain } from './cli.mjs';", replace: "export { USAGE, parseArgs, loadPolicy, run, renderExplain } from './cli.mjs';", expect: T.clExports },
  { id: 'V159', why: 'index 把 crossCheck 改名导出', file: 'src/index.mjs', find: "export { OBLIGATION_CODES, CODE_TO_OBLIGATION, crossCheck, auditPolicy } from './audit.mjs';", replace: "export { OBLIGATION_CODES, CODE_TO_OBLIGATION, crossCheck as crossCheck2, auditPolicy } from './audit.mjs';", expect: T.clExports },
  // ── bin ──────────────────────────────────────────────────────
  { id: 'V160', why: 'bin 正常路径不补换行', file: 'bin/systemdproof.mjs', find: '  process.stdout.write(`${stdout}\\n`);', replace: '  process.stdout.write(stdout);', expect: T.clBin },
  { id: 'V161', why: 'bin 错误路径退出码写成 1', file: 'bin/systemdproof.mjs', find: '    process.stderr.write(`错误：${e.message}\\n退出码：2\\n`);\n    process.exitCode = 2;', replace: '    process.stderr.write(`错误：${e.message}\\n退出码：2\\n`);\n    process.exitCode = 1;', expect: T.clBin },
  { id: 'V162', why: 'bin 错误前缀写成 error：', file: 'bin/systemdproof.mjs', find: '    process.stderr.write(`错误：${e.message}\\n退出码：2\\n`);', replace: '    process.stderr.write(`error：${e.message}\\n退出码：2\\n`);', expect: T.clBin },
  // ── fixtures ─────────────────────────────────────────────────
  { id: 'V163', why: 'sy101-root-user 夹具的 user 改成 nonroot（不再触发 SY101）', file: 'examples/fixtures/sy101-root-user.json', find: '"user": "root"', replace: '"user": "nonroot"', expect: T.fxVerdict },
  { id: 'V164', why: 'invalid-user-value 夹具改成合法取值（不再被拒绝）', file: 'examples/fixtures/invalid-user-value.json', find: '"user": "nobody"', replace: '"user": "root"', expect: T.fxInvalid },
  { id: 'V165', why: 'invalid-not-json 夹具改成合法 JSON（不再走 JSON 解析错误分支）', file: 'examples/fixtures/invalid-not-json.json', find: '{ "schema": "systemdproof.policy.v1", ', replace: '{ "schema": "systemdproof.policy.v1" }', expect: T.fxNotJson },
  { id: 'V166', why: 'invalid-user-value 夹具的非法取值改成 nobody2（报错原因对不上文件名主题）', file: 'examples/fixtures/invalid-user-value.json', find: '"user": "nobody"', replace: '"user": "nobody2"', expect: T.fxReason },
];

// 对账受控实验：把 check-rules-sync.mjs 的 7 类检查各改坏一处，确认脚本真的报红。
const SYNC_EXPERIMENTS = [
  { id: 'S01', why: 'KIND_OF_CODE 的 SY101 形态改名 → 检查 1 必须报不一致', file: 'src/witness.mjs', find: "  SY101: 'root-user',", replace: "  SY101: 'root-user-x'," },
  { id: 'S02', why: 'KIND_OF_CODE 多出未登记规则码 SY999 → 检查 1/2 必须报', file: 'src/witness.mjs', find: "  SY110: 'syscall-filter-not-allowlist',", replace: "  SY110: 'syscall-filter-not-allowlist',\n  SY999: 'fake-kind'," },
  { id: 'S03', why: 'src 注释里出现未登记规则码 SY999 → 检查 2 必须报', file: 'src/rules.mjs', find: '// 纯叶子模块：规则表 + 发现构造函数。零内部 import。', replace: '// 纯叶子模块：规则表 + 发现构造函数。零内部 import。SY999' },
  { id: 'S04', why: 'README 规则表 SY101 严重度改成 error → 检查 3 必须报', file: 'README.md', find: '| `SY101` | identity | critical | root-user |', replace: '| `SY101` | identity | error | root-user |' },
  { id: 'S05', why: 'README 规则表 SY104 层级改成 filesystem → 检查 3 必须报', file: 'README.md', find: '| `SY104` | capability | critical | dangerous-capability |', replace: '| `SY104` | filesystem | critical | dangerous-capability |' },
  { id: 'S06', why: 'README 规则表 SY107 行重复 → 检查 3 必须报', file: 'README.md', find: '| `SY107` | filesystem | error | home-exposed |', replace: '| `SY107` | filesystem | error | home-exposed |\n| `SY107` | filesystem | error | home-exposed |' },
  { id: 'S07', why: 'README 出现已删除规则码 SY999 → 检查 3 必须报', file: 'README.md', find: '## License', replace: '## License\n\nSY999' },
  { id: 'S08', why: 'README 规则表 SY105 行换成 SY915 → 检查 3 必须报', file: 'README.md', find: '| `SY105` | filesystem | critical | system-paths-writable |', replace: '| `SY915` | filesystem | critical | system-paths-writable |' },
  { id: 'S09', why: 'LAYER_LABELS 的 meta 键改名 → 检查 4 必须报', file: 'src/rules.mjs', find: "  meta: '元层 —— 模型外行为（opaque）或两层证据矛盾时弃权',", replace: "  metadata: '元层 —— 模型外行为（opaque）或两层证据矛盾时弃权'," },
  { id: 'S10', why: 'SY101 的 witnessKind 改成未登记形态 → 检查 4 必须报', file: 'src/rules.mjs', find: "witnessKind: 'root-user',", replace: "witnessKind: 'root-user-x'," },
  { id: 'S11', why: 'SY101 的 witness 从 fixture 改成 mutation → 检查 5 必须报', file: 'src/rules.mjs', find: "    witness: 'fixture', breach: true, witnessKind: 'root-user',", replace: "    witness: 'mutation', breach: true, witnessKind: 'root-user'," },
  { id: 'S12', why: 'ARCHITECTURE 把 L3 的允许 import 改成无内部依赖 → 检查 6 必须报', file: 'ARCHITECTURE.md', find: '| L3 | audit | L0–L2 |', replace: '| L3 | audit | （无内部依赖） |' },
  { id: 'S13', why: 'ARCHITECTURE 把 L3 的模块名写错 → 检查 6 必须报', file: 'ARCHITECTURE.md', find: '| L3 | audit | L0–L2 |', replace: '| L3 | auditor | L0–L2 |' },
  { id: 'S14', why: 'engine（L1）跨层 import proof（L2）→ 检查 6 必须报', file: 'src/engine.mjs', find: "import { UnitError, RequestError } from './errors.mjs';", replace: "import { provePolicy } from './proof.mjs';\nimport { UnitError, RequestError } from './errors.mjs';" },
  { id: 'S15', why: 'engine import 分层表里没有的模块 → 检查 6 必须报', file: 'src/engine.mjs', find: "import { UnitError, RequestError } from './errors.mjs';", replace: "import { UnitError, RequestError } from './nosuch.mjs';" },
  { id: 'S16', why: 'ARCHITECTURE 的 L0 漏掉 systemd → 检查 6 必须报', file: 'ARCHITECTURE.md', find: '| L0 | version, errors, verdict, rules, systemd | （无内部依赖） |', replace: '| L0 | version, errors, verdict, rules | （无内部依赖） |' },
  { id: 'S17', why: 'SY110 探针两个触发值都写错 → 所有夹具都命中不了 SY110，检查 7 必须报', file: 'src/witness.mjs', find: "    code: 'SY110', own: 'systemCallFilter', values: ['denylist', 'none'],", replace: "    code: 'SY110', own: 'systemCallFilter', values: ['denylist-x', 'none-x']," },
  { id: 'S18', why: 'SY112 的 witness 改成 fixture 但没有任何夹具命中 → 检查 7 必须报', file: 'src/rules.mjs', find: "    witness: 'mutation', breach: false, witnessKind: null,", replace: "    witness: 'fixture', breach: false, witnessKind: null," },
];

// ── 执行器 ────────────────────────────────────────────────────
function cleanEnv() {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

function runTests(dir) {
  const files = readdirSync(join(dir, 'test'))
    .filter((n) => n.endsWith('.test.mjs'))
    .sort()
    .map((n) => join('test', n));
  const r = spawnSync(process.execPath, ['--test', ...files], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 32 * 1024 * 1024,
  });
  const text = `${r.stdout ?? ''}\n${r.stderr ?? ''}`;
  const failed = [];
  for (const line of text.split('\n')) {
    const m = /^not ok \d+ - (.+)$/.exec(line);
    if (m) failed.push(m[1].replace(/\\(.)/g, '$1'));
  }
  const total = Number((/# tests (\d+)/.exec(text) ?? [])[1] ?? NaN);
  const pass = Number((/# pass (\d+)/.exec(text) ?? [])[1] ?? NaN);
  return { status: r.status, failed, total, pass, text };
}

function runSync(dir) {
  const r = spawnSync(process.execPath, ['scripts/check-rules-sync.mjs'], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 16 * 1024 * 1024,
  });
  return { status: r.status, out: `${r.stdout ?? ''}\n${r.stderr ?? ''}` };
}

const countOf = (haystack, needle) => haystack.split(needle).length - 1;

function testNames() {
  const names = new Set();
  const dir = join(ROOT, 'test');
  for (const n of readdirSync(dir).filter((x) => x.endsWith('.test.mjs'))) {
    const src = readFileSync(join(dir, n), 'utf8');
    for (const m of src.matchAll(/^test\('([^']+)'/gm)) names.add(m[1]);
  }
  return names;
}

let pickedIds = [];
const picked = (id) => {
  if (pickedIds.length === 0) return true;
  return pickedIds.some((p) => id === p || id.startsWith(p));
};

function lint() {
  const names = testNames();
  let bad = 0;
  for (const m of MUTATIONS) {
    const p = join(ROOT, m.file);
    if (!existsSync(p)) {
      console.log(`  ✘ ${m.id} 文件不存在：${m.file}`);
      bad += 1;
      continue;
    }
    const n = countOf(readFileSync(p, 'utf8'), m.find);
    if (n !== 1) {
      console.log(`  ✘ ${m.id} ${m.file} 里 find 出现 ${n} 次（必须恰好 1 次）：${m.find.slice(0, 60)}`);
      bad += 1;
    }
    if (!names.has(m.expect)) {
      console.log(`  ✘ ${m.id} expect 不是任何测试用例名：${m.expect}`);
      bad += 1;
    }
  }
  for (const e of SYNC_EXPERIMENTS) {
    const p = join(ROOT, e.file);
    if (!existsSync(p)) {
      console.log(`  ✘ ${e.id} 文件不存在：${e.file}`);
      bad += 1;
      continue;
    }
    const n = countOf(readFileSync(p, 'utf8'), e.find);
    if (n !== 1) {
      console.log(`  ✘ ${e.id} ${e.file} 里 find 出现 ${n} 次（必须恰好 1 次）：${e.find.slice(0, 60)}`);
      bad += 1;
    }
  }
  console.log(`lint：${MUTATIONS.length} 条变异 + ${SYNC_EXPERIMENTS.length} 条对账实验，find 不唯一 / expect 不合法 ${bad} 条`);
  process.exitCode = bad === 0 ? 0 : 1;
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes('--lint')) {
    lint();
    return;
  }
  pickedIds = args.filter((a) => !a.startsWith('-'));
  const names = testNames();

  const base = runTests(ROOT);
  if (base.status !== 0 || base.pass !== base.total || base.total !== base.pass) {
    console.error(`基线不是全绿（${base.pass}/${base.total}），变异测试无意义：`);
    for (const f of base.failed.slice(0, 5)) console.error(`  · ${f}`);
    process.exitCode = 2;
    return;
  }

  const selected = MUTATIONS.filter((m) => picked(m.id));
  const selectedSync = SYNC_EXPERIMENTS.filter((e) => picked(e.id));

  const rows = [];
  let killed = 0;
  let survived = 0;
  let misdirected = 0;
  const work = mkdtempSync(join(tmpdir(), 'systemdproof-mutate-'));
  try {
    for (const m of selected) {
      const dir = join(work, m.id);
      mkdirSync(dir, { recursive: true });
      for (const sub of ['src', 'test', 'examples', 'bin']) cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
      cpSync(join(ROOT, 'package.json'), join(dir, 'package.json'));
      const target = join(dir, m.file);
      if (!existsSync(target)) {
        rows.push({ id: m.id, state: '无效', detail: `目标文件不存在：${m.file}` });
        misdirected += 1;
        continue;
      }
      const before = readFileSync(target, 'utf8');
      const n = countOf(before, m.find);
      if (n !== 1) {
        rows.push({ id: m.id, state: '无效', detail: `变异点在 ${m.file} 里出现 ${n} 次（必须恰好 1 次）：${m.find.slice(0, 48)}` });
        misdirected += 1;
        continue;
      }
      writeFileSync(target, before.replace(m.find, () => m.replace));
      const r = runTests(dir);
      writeFileSync(target, before);
      if (!names.has(m.expect)) {
        rows.push({ id: m.id, state: '指错', detail: `${m.why} → expect 不是合法用例名：${m.expect}` });
        misdirected += 1;
      } else if (r.status === 0) {
        rows.push({ id: m.id, state: '存活', detail: `${m.why}（${r.pass}/${r.total} 仍全绿）` });
        survived += 1;
      } else if (!r.failed.some((name) => name === m.expect)) {
        rows.push({ id: m.id, state: '指错', detail: `${m.why} → 红在：${r.failed.slice(0, 2).join(' / ') || '（未捕获）'}；期望 ${m.expect}` });
        misdirected += 1;
      } else {
        rows.push({ id: m.id, state: '被杀', detail: `${m.why} → ${r.failed.length} 条红，含预期用例` });
        killed += 1;
      }
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  const syncRows = [];
  let syncMissed = 0;
  const work2 = mkdtempSync(join(tmpdir(), 'systemdproof-sync-'));
  try {
    for (const e of selectedSync) {
      const dir = join(work2, e.id);
      mkdirSync(dir, { recursive: true });
      for (const sub of ['src', 'scripts', 'test', 'examples', 'bin']) cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
      for (const f of ['package.json', 'README.md', 'ARCHITECTURE.md']) cpSync(join(ROOT, f), join(dir, f));
      const target = join(dir, e.file);
      if (!existsSync(target)) {
        syncRows.push({ id: e.id, state: '漏检', detail: `目标文件不存在：${e.file}` });
        syncMissed += 1;
        continue;
      }
      const before = readFileSync(target, 'utf8');
      const n = countOf(before, e.find);
      if (n !== 1) {
        syncRows.push({ id: e.id, state: '漏检', detail: `变异点在 ${e.file} 里出现 ${n} 次（必须恰好 1 次）：${e.find.slice(0, 48)}` });
        syncMissed += 1;
        continue;
      }
      writeFileSync(target, before.replace(e.find, () => e.replace));
      const r = runSync(dir);
      writeFileSync(target, before);
      if (r.status === 0) {
        syncRows.push({ id: e.id, state: '漏检', detail: `${e.why}（check-rules-sync 仍通过）` });
        syncMissed += 1;
      } else {
        const firstFail = (r.out.match(/· (.+)/) ?? [])[1] ?? '（有失败但没印原因）';
        syncRows.push({ id: e.id, state: '被抓', detail: `${e.why} → ${firstFail}` });
      }
    }
  } finally {
    rmSync(work2, { recursive: true, force: true });
  }

  const ok = survived === 0 && misdirected === 0 && syncMissed === 0;
  const out = [];
  out.push('systemdproof · 变异测试');
  out.push('');
  out.push(`基线 ${base.pass}/${base.total} 全绿，变异 ${selected.length} 条，对账受控实验 ${selectedSync.length} 条`);
  out.push('');
  out.push('【源码变异】');
  for (const row of rows) out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
  out.push('');
  out.push('【对账脚本受控实验】');
  for (const row of syncRows) out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
  out.push('');
  out.push(`被杀 ${killed} / 存活 ${survived} / 指错 ${misdirected} / 对账漏检 ${syncMissed}`);
  out.push(ok ? '结论 全部变异被杀，对账脚本的每条断言都能被证伪' : '结论 有变异存活、expect 指错或对账漏检');
  out.push(`退出码 ${ok ? 0 : 1}`);
  console.log(out.join('\n'));
  process.exitCode = ok ? 0 : 1;
}

main();
