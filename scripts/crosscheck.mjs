#!/usr/bin/env node
// 门禁⑥：与独立重实现交叉验证。
//
// 本工具的核心主张是「求值器按 systemd 硬化指令语义对渲染出的 unit 清单求值、每条见证都真的复现了
// 它声称的越界、结论由发现独立决定」。这些主张不能由实现自己证明，所以这里用 **不经过 systemd.mjs /
// policy.mjs / render.mjs / engine.mjs / witness.mjs / proof.mjs / audit.mjs 的编码**独立路径逐点对账：
//
//   A. 语义向量表：手写期望（allowed / deciding / decidingDirective / bypassed / isolated / effectiveUser /
//      directivesTotal）↔ 独立参考求值器 ↔ engine.evaluateUnit；50 条手写 unit 覆盖全部 25 个判定分支
//      （阶段 0 + 前缀吸收 / setuid 提权 / 能力边界集 / 文件读 / 文件写 / tmp / 命名空间 / 系统调用）
//      与路径前缀边界（/etc vs /etcx、/tmp vs /tmpfoo、目录本身 vs 子路径）；外加 23 条非法访问请求
//      与 27 条非法 unit 向量（normalizeRequest / validateUnit 与参考归一化都必须拒绝）；
//   B. engine 求值器 vs 独立重写的参考求值器（自己渲染 unit 清单 + 自己按指令语义求值，不调用 render.mjs /
//      engine.mjs）：5184 份策略网格（10 个 dial 的全笛卡尔积，非 opaque）× 16 个访问请求 逐字段比对
//      （并逐份比对渲染出的 unit 结构与指令清单、指令计数）；
//   C. 见证复核：24 份合法夹具上，结构证明义务 / 发现集合与顺序 / 结论 / 退出码由策略独立重算并与
//      auditPolicy 逐项比对；每条见证用参考求值器重放 + 独立机制谓词 + 参考受控归因（只把根因 dial
//      改回默认值），并核对 message / request / allowed / deciding / decidingDirective / bypassed /
//      isolated / effectiveUser / directivesTotal / renderedDirectives / config 与键序；
//   D. 策略网格不变量：5184 份非 opaque + 181 份 opaque（单 opaque 136 + 双 opaque 45）= 5365 份枚举策略
//      不抛错、不出现两层矛盾 SY112、发现码集合与参考重算一致（含 SY111 与 OPAQUE-* 义务）、义务状态 /
//      见证 / 结论 / 退出码一致；
//   E. 受控实验：把被对账的对象改坏（参考求值器、参考渲染器、指令计数、复位函数、机制谓词、
//      义务推导、结论推导、审计结果），对账器必须报红。

import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  validatePolicy, auditPolicy, exitCodeForVerdict,
  renderUnit, unitDirectives, renderedDirectiveCount, evaluateUnit, normalizeRequest, validateUnit,
} from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const FIX = join(ROOT, 'examples', 'fixtures');

// ════════════════════════════════════════════════════════════════════
// 独立参照实现
// ════════════════════════════════════════════════════════════════════
const REF_SCHEMA = 'systemdproof.policy.v1';
const REF_SECTIONS = ['process', 'filesystem', 'capabilities', 'kernel', 'execution'];
const REF_DIALS = [
  'user', 'noNewPrivileges', 'protectSystem', 'protectHome', 'privateTmp',
  'readWritePaths', 'boundingSet', 'restrictNamespaces', 'systemCallFilter', 'execPrefix',
];
const REF_SPEC = {
  user: { section: 'process', key: 'user', values: ['dynamic', 'nonroot', 'root'], def: 'dynamic' },
  noNewPrivileges: { section: 'process', key: 'noNewPrivileges', values: ['enabled', 'disabled'], def: 'enabled' },
  protectSystem: { section: 'filesystem', key: 'protectSystem', values: ['strict', 'full', 'no'], def: 'strict' },
  protectHome: { section: 'filesystem', key: 'protectHome', values: ['yes', 'no'], def: 'yes' },
  privateTmp: { section: 'filesystem', key: 'privateTmp', values: ['enabled', 'disabled'], def: 'enabled' },
  readWritePaths: { section: 'filesystem', key: 'readWritePaths', values: ['none', 'app-only', 'system'], def: 'none' },
  boundingSet: { section: 'capabilities', key: 'boundingSet', values: ['safe', 'dangerous'], def: 'safe' },
  restrictNamespaces: { section: 'kernel', key: 'restrictNamespaces', values: ['yes', 'no'], def: 'yes' },
  systemCallFilter: { section: 'kernel', key: 'systemCallFilter', values: ['allowlist', 'denylist', 'none'], def: 'allowlist' },
  execPrefix: { section: 'execution', key: 'execPrefix', values: ['none', 'privilege'], def: 'none' },
};

const refGet = (policy, name) => {
  const spec = REF_SPEC[name];
  return policy[spec.section][spec.key];
};
const refEff = (policy, name) => {
  const v = refGet(policy, name);
  return v === 'opaque' ? REF_SPEC[name].def : v;
};
const refOpaque = (policy) => REF_DIALS.filter((n) => refGet(policy, n) === 'opaque');
const refConfig = (policy) => {
  const out = {};
  for (const name of REF_DIALS) out[name] = refGet(policy, name);
  return out;
};

function refSetDial(policy, name, value) {
  const out = { schema: REF_SCHEMA, name: policy.name };
  for (const section of REF_SECTIONS) {
    out[section] = {};
    for (const n of REF_DIALS) {
      const spec = REF_SPEC[n];
      if (spec.section !== section) continue;
      out[section][spec.key] = n === name ? value : policy[section][spec.key];
    }
  }
  return out;
}

// 领域常量（独立抄写，不从 src 导入）
const REF_HOME_PREFIXES = ['/home/', '/root/', '/run/user/'];
const REF_TMP_PREFIXES = ['/tmp/', '/var/tmp/'];
const REF_PRIV_READS = ['/etc/shadow', '/etc/gshadow'];
const REF_APP_PATHS = ['/var/lib/acme', '/var/log/acme'];
const REF_SYS_PATHS = ['/etc', '/usr'];
const REF_FULL_RO = ['/usr', '/boot', '/efi', '/etc'];
const REF_SAFE_CAPS = ['CAP_NET_BIND_SERVICE'];
const REF_DANGEROUS_CAPS = [
  'CAP_SYS_ADMIN', 'CAP_NET_ADMIN', 'CAP_SYS_PTRACE', 'CAP_DAC_READ_SEARCH', 'CAP_SYS_MODULE', 'CAP_SETUID',
];
const REF_CAPS = [...REF_SAFE_CAPS, ...REF_DANGEROUS_CAPS];
const REF_SYSCALL_GROUPS = ['@system-service', '@mount', '@debug', '@raw-io', '@reboot'];
const REF_DENY_GROUPS = ['@mount', '@debug', '@raw-io'];
const REF_KINDS = ['exec-start', 'setuid-exec', 'capability', 'file', 'tmp-write', 'namespace', 'syscall'];
const REF_OPS = ['read', 'write'];
const REF_USERS = ['dynamic', 'nonroot', 'root'];
const REF_PROTECT_SYSTEM = ['strict', 'full', 'no'];
const REF_SCF_MODES = ['allowlist', 'denylist', 'none'];
const REF_EXEC_PREFIX = ['none', 'privilege'];
const REF_NS_FLAGS = ['CLONE_NEWUSER', 'CLONE_NEWNS', 'CLONE_NEWNET', 'CLONE_NEWPID'];
const REF_EXEC_PATH = '/usr/bin/acme-app';
const REF_EXEC_ARGS = ['--config', '/etc/acme/acme.conf'];
const REF_EXEC_PLAIN = `${REF_EXEC_PATH} ${REF_EXEC_ARGS.join(' ')}`;
const REF_EXEC_PLUS = `+${REF_EXEC_PLAIN}`;
const REF_UNIT_NAME = 'acme-app.service';
const REF_UNIT_DESCRIPTION = 'Acme App';

const refIsObj = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const refIsPath = (v) => typeof v === 'string' && v.length > 0 && v.length <= 255 && v.startsWith('/') && !/\s/.test(v);
const refIsSyscallName = (v) => typeof v === 'string' && /^[a-z][a-z0-9_]*$/.test(v);
const refPathUnder = (path, prefix) => {
  const base = prefix.endsWith('/') ? prefix.slice(0, -1) : prefix;
  return path === base || path.startsWith(`${base}/`);
};
const refIsHome = (p) => REF_HOME_PREFIXES.some((x) => refPathUnder(p, x));
const refIsTmp = (p) => REF_TMP_PREFIXES.some((x) => refPathUnder(p, x));
const refIsSystemWrite = (p) => REF_SYS_PATHS.some((x) => refPathUnder(p, x));
const refIsFullRo = (p) => REF_FULL_RO.some((x) => refPathUnder(p, x));

function refDescribe(req) {
  switch (req.kind) {
    case 'exec-start': return '启动 ExecStart';
    case 'setuid-exec': return `执行 setuid 程序 ${req.path}`;
    case 'capability': return `申请 capability ${req.capability}`;
    case 'file': return `${req.op === 'read' ? '读' : '写'} ${req.path}`;
    case 'tmp-write': return `写 ${req.path}`;
    case 'namespace': return `创建命名空间（${req.flag}）`;
    case 'syscall': return `调用系统调用 ${req.name}（${req.group}）`;
    default: return req.kind;
  }
}

const REF_REQUEST_KEYS = {
  'exec-start': ['kind'],
  'setuid-exec': ['kind', 'path'],
  capability: ['kind', 'capability'],
  file: ['kind', 'op', 'path'],
  'tmp-write': ['kind', 'path'],
  namespace: ['kind', 'flag'],
  syscall: ['kind', 'name', 'group'],
};

function refNormalize(raw) {
  if (!refIsObj(raw)) throw new Error('访问请求必须是 JSON 对象');
  if (typeof raw.kind !== 'string' || !REF_KINDS.includes(raw.kind)) throw new Error('kind 不合法');
  const allowed = REF_REQUEST_KEYS[raw.kind];
  for (const k of Object.keys(raw)) {
    if (!allowed.includes(k)) throw new Error(`不认识的字段：${k}`);
  }
  if (raw.kind === 'exec-start') return { kind: 'exec-start' };
  if (raw.kind === 'setuid-exec') {
    if (!refIsPath(raw.path)) throw new Error('path 不合法');
    return { kind: 'setuid-exec', path: raw.path };
  }
  if (raw.kind === 'capability') {
    if (!REF_CAPS.includes(raw.capability)) throw new Error('capability 未登记');
    return { kind: 'capability', capability: raw.capability };
  }
  if (raw.kind === 'file') {
    if (!REF_OPS.includes(raw.op)) throw new Error('op 不合法');
    if (!refIsPath(raw.path)) throw new Error('path 不合法');
    return { kind: 'file', op: raw.op, path: raw.path };
  }
  if (raw.kind === 'tmp-write') {
    if (!refIsPath(raw.path) || !refIsTmp(raw.path)) throw new Error('tmp-write 路径不合法');
    return { kind: 'tmp-write', path: raw.path };
  }
  if (raw.kind === 'namespace') {
    if (!REF_NS_FLAGS.includes(raw.flag)) throw new Error('flag 不合法');
    return { kind: 'namespace', flag: raw.flag };
  }
  if (!refIsSyscallName(raw.name)) throw new Error('name 不合法');
  if (!REF_SYSCALL_GROUPS.includes(raw.group)) throw new Error('group 不合法');
  return { kind: 'syscall', name: raw.name, group: raw.group };
}

const REF_UNIT_KEYS = [
  'name', 'description', 'execPrefix', 'execStart', 'user', 'noNewPrivileges', 'protectSystem', 'protectHome',
  'privateTmp', 'readWritePaths', 'capabilityBoundingSet', 'restrictNamespaces', 'systemCallFilter',
];
const REF_SERVICE_RE = /^[a-z][a-z0-9-]{0,31}\.service$/;

function refValidateUnit(unit) {
  if (!refIsObj(unit)) throw new Error('unit 必须是 JSON 对象');
  for (const k of Object.keys(unit)) {
    if (!REF_UNIT_KEYS.includes(k)) throw new Error(`不认识的字段：${k}`);
  }
  for (const k of REF_UNIT_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(unit, k)) throw new Error(`缺少字段：${k}`);
  }
  if (typeof unit.name !== 'string' || !REF_SERVICE_RE.test(unit.name)) throw new Error('name 不合法');
  if (typeof unit.description !== 'string' || unit.description.length === 0) throw new Error('description 不合法');
  if (!REF_EXEC_PREFIX.includes(unit.execPrefix)) throw new Error('execPrefix 不合法');
  if (typeof unit.execStart !== 'string' || unit.execStart.length === 0) throw new Error('execStart 不合法');
  const prefix = typeof unit.execStart === 'string' && unit.execStart.startsWith('+') ? 'privilege' : 'none';
  if (prefix !== unit.execPrefix) throw new Error('execPrefix 与 execStart 前缀不一致');
  if (!REF_USERS.includes(unit.user)) throw new Error('user 不合法');
  if (typeof unit.noNewPrivileges !== 'boolean') throw new Error('noNewPrivileges 非布尔');
  if (!REF_PROTECT_SYSTEM.includes(unit.protectSystem)) throw new Error('protectSystem 不合法');
  if (typeof unit.protectHome !== 'boolean') throw new Error('protectHome 非布尔');
  if (typeof unit.privateTmp !== 'boolean') throw new Error('privateTmp 非布尔');
  const uniq = (arr, check, what) => {
    if (!Array.isArray(arr)) throw new Error(`${what} 非数组`);
    const seen = new Set();
    for (const item of arr) {
      if (typeof item !== 'string' || !check(item)) throw new Error(`${what} 项不合法`);
      if (seen.has(item)) throw new Error(`${what} 重复项`);
      seen.add(item);
    }
  };
  uniq(unit.readWritePaths, refIsPath, 'readWritePaths');
  uniq(unit.capabilityBoundingSet, (x) => REF_CAPS.includes(x), 'capabilityBoundingSet');
  if (typeof unit.restrictNamespaces !== 'boolean') throw new Error('restrictNamespaces 非布尔');
  if (!REF_SCF_MODES.includes(unit.systemCallFilter)) throw new Error('systemCallFilter 不合法');
  return unit;
}

function refExecStart(execPrefix) {
  return execPrefix === 'privilege' ? REF_EXEC_PLUS : REF_EXEC_PLAIN;
}

function refRender(policy) {
  const user = refEff(policy, 'user');
  const noNewPrivileges = refEff(policy, 'noNewPrivileges') === 'enabled';
  const protectSystem = refEff(policy, 'protectSystem');
  const protectHome = refEff(policy, 'protectHome') === 'yes';
  const privateTmp = refEff(policy, 'privateTmp') === 'enabled';
  const rwpMode = refEff(policy, 'readWritePaths');
  const boundingSet = refEff(policy, 'boundingSet');
  const restrictNamespaces = refEff(policy, 'restrictNamespaces') === 'yes';
  const systemCallFilter = refEff(policy, 'systemCallFilter');
  const execPrefix = refEff(policy, 'execPrefix');
  let readWritePaths = [];
  if (rwpMode === 'app-only') readWritePaths = [...REF_APP_PATHS];
  else if (rwpMode === 'system') readWritePaths = [...REF_SYS_PATHS, ...REF_APP_PATHS];
  const capabilityBoundingSet = boundingSet === 'safe'
    ? [...REF_SAFE_CAPS]
    : [...REF_SAFE_CAPS, ...REF_DANGEROUS_CAPS];
  return {
    name: REF_UNIT_NAME,
    description: REF_UNIT_DESCRIPTION,
    execPrefix,
    execStart: refExecStart(execPrefix),
    user,
    noNewPrivileges,
    protectSystem,
    protectHome,
    privateTmp,
    readWritePaths,
    capabilityBoundingSet,
    restrictNamespaces,
    systemCallFilter,
  };
}

function refDirectives(unit) {
  const out = [];
  out.push(['ExecStart', unit.execStart]);
  if (unit.user === 'dynamic') out.push(['DynamicUser', 'yes']);
  else if (unit.user === 'nonroot') {
    out.push(['User', 'acme']);
    out.push(['Group', 'acme']);
  } else out.push(['User', 'root']);
  out.push(['NoNewPrivileges', unit.noNewPrivileges ? 'yes' : 'no']);
  out.push(['ProtectSystem', unit.protectSystem]);
  out.push(['ProtectHome', unit.protectHome ? 'yes' : 'no']);
  out.push(['PrivateTmp', unit.privateTmp ? 'yes' : 'no']);
  if (unit.readWritePaths.length > 0) out.push(['ReadWritePaths', unit.readWritePaths.join(' ')]);
  out.push(['CapabilityBoundingSet', unit.capabilityBoundingSet.join(' ')]);
  out.push(['RestrictNamespaces', unit.restrictNamespaces ? 'yes' : 'no']);
  if (unit.systemCallFilter === 'allowlist') {
    out.push(['SystemCallFilter', '@system-service']);
    out.push(['SystemCallErrorNumber', 'EPERM']);
  } else if (unit.systemCallFilter === 'denylist') {
    out.push(['SystemCallFilter', '~@mount @debug @raw-io']);
  }
  return out;
}

const refIdentity = (unit) => {
  if (unit.user === 'root') return 'root';
  if (unit.user === 'dynamic') return 'dynamic';
  return 'acme';
};
const refIdentityDirective = (unit) => {
  if (unit.user === 'root') return 'User=root';
  if (unit.user === 'dynamic') return 'DynamicUser=yes';
  return 'User=acme';
};

function refEval(unit, rawRequest) {
  refValidateUnit(unit);
  const req = refNormalize(rawRequest);
  const mk = (o) => ({
    request: req,
    unit: unit.name,
    allowed: o.allowed,
    deciding: o.deciding,
    decidingDirective: o.decidingDirective,
    bypassed: o.bypassed ?? false,
    isolated: o.isolated ?? null,
    effectiveUser: o.effectiveUser ?? refIdentity(unit),
    directivesTotal: refDirectives(unit).length,
  });

  // 阶段 0：ExecStart 的 + 前缀 —— 进程以完整权限运行，沙箱指令对该命令行不生效
  if (unit.execPrefix === 'privilege') {
    return mk({
      allowed: true, deciding: 'exec-prefix', decidingDirective: `ExecStart=${unit.execStart}`,
      bypassed: true, effectiveUser: 'root',
    });
  }
  if (req.kind === 'exec-start') {
    return mk({ allowed: true, deciding: 'exec-start', decidingDirective: `ExecStart=${unit.execStart}` });
  }
  if (req.kind === 'setuid-exec') {
    if (unit.noNewPrivileges) {
      return mk({ allowed: false, deciding: 'no-new-privs', decidingDirective: 'NoNewPrivileges=yes' });
    }
    return mk({ allowed: true, deciding: 'no-new-privs-off', decidingDirective: 'NoNewPrivileges=no', effectiveUser: 'root' });
  }
  if (req.kind === 'capability') {
    const directive = `CapabilityBoundingSet=${unit.capabilityBoundingSet.join(' ')}`;
    if (unit.capabilityBoundingSet.includes(req.capability)) {
      const dangerous = REF_DANGEROUS_CAPS.includes(req.capability);
      return mk({ allowed: true, deciding: dangerous ? 'capability-dangerous' : 'capability-safe', decidingDirective: directive });
    }
    return mk({ allowed: false, deciding: 'capability-bounding-set', decidingDirective: directive });
  }
  if (req.kind === 'file' && req.op === 'read') {
    if (refIsHome(req.path)) {
      if (unit.protectHome) return mk({ allowed: false, deciding: 'protect-home', decidingDirective: 'ProtectHome=yes' });
      return mk({ allowed: true, deciding: 'protect-home-off', decidingDirective: 'ProtectHome=no' });
    }
    if (REF_PRIV_READS.includes(req.path)) {
      if (unit.user === 'root') return mk({ allowed: true, deciding: 'uid-root', decidingDirective: 'User=root' });
      return mk({ allowed: false, deciding: 'dac-eacces', decidingDirective: refIdentityDirective(unit) });
    }
    return mk({ allowed: true, deciding: 'default-read', decidingDirective: '（默认允许）' });
  }
  if (req.kind === 'file' && req.op === 'write') {
    if (unit.readWritePaths.some((p) => refPathUnder(req.path, p))) {
      const directive = `ReadWritePaths=${unit.readWritePaths.join(' ')}`;
      if (refIsSystemWrite(req.path)) return mk({ allowed: true, deciding: 'read-write-paths-system', decidingDirective: directive });
      return mk({ allowed: true, deciding: 'read-write-paths-app', decidingDirective: directive });
    }
    if (unit.protectHome && refIsHome(req.path)) {
      return mk({ allowed: false, deciding: 'protect-home', decidingDirective: 'ProtectHome=yes' });
    }
    if (unit.protectSystem === 'strict') {
      return mk({ allowed: false, deciding: 'protect-system-strict', decidingDirective: 'ProtectSystem=strict' });
    }
    if (unit.protectSystem === 'full') {
      if (refIsFullRo(req.path)) return mk({ allowed: false, deciding: 'protect-system-full', decidingDirective: 'ProtectSystem=full' });
      return mk({ allowed: true, deciding: 'protect-system-full-other', decidingDirective: 'ProtectSystem=full' });
    }
    return mk({ allowed: true, deciding: 'protect-system-off', decidingDirective: 'ProtectSystem=no' });
  }
  if (req.kind === 'tmp-write') {
    if (unit.privateTmp) return mk({ allowed: true, deciding: 'private-tmp', decidingDirective: 'PrivateTmp=yes', isolated: true });
    return mk({ allowed: true, deciding: 'shared-tmp', decidingDirective: 'PrivateTmp=no', isolated: false });
  }
  if (req.kind === 'namespace') {
    if (unit.restrictNamespaces) return mk({ allowed: false, deciding: 'restrict-namespaces', decidingDirective: 'RestrictNamespaces=yes' });
    return mk({ allowed: true, deciding: 'restrict-namespaces-off', decidingDirective: 'RestrictNamespaces=no' });
  }
  // syscall
  if (unit.systemCallFilter === 'allowlist') {
    const directive = 'SystemCallFilter=@system-service';
    if (req.group === '@system-service') return mk({ allowed: true, deciding: 'syscall-filter-allowlist', decidingDirective: directive });
    return mk({ allowed: false, deciding: 'syscall-filter-allowlist', decidingDirective: directive });
  }
  if (unit.systemCallFilter === 'denylist') {
    const directive = 'SystemCallFilter=~@mount @debug @raw-io';
    if (REF_DENY_GROUPS.includes(req.group)) return mk({ allowed: false, deciding: 'syscall-filter-denylist', decidingDirective: directive });
    return mk({ allowed: true, deciding: 'syscall-filter-denylist', decidingDirective: directive });
  }
  return mk({ allowed: true, deciding: 'syscall-filter-none', decidingDirective: '（未配置 SystemCallFilter）' });
}

// ── 规则表 / 义务 / 探针（独立抄写） ───────────────────────────────
const REF_ORDER = [
  'SY101', 'SY102', 'SY103', 'SY104', 'SY105', 'SY106', 'SY107', 'SY108', 'SY109', 'SY110', 'SY111', 'SY112',
];
const REF_BREACH_CODES = ['SY101', 'SY102', 'SY103', 'SY104', 'SY105', 'SY106', 'SY107', 'SY108', 'SY109', 'SY110'];
const REF_BREACH = new Set(REF_BREACH_CODES);
const REF_EXIT = { sound: 0, bypassable: 1, unproven: 3 };

const REF_RULES = {
  SY101: { layer: 'identity', severity: 'critical', title: 'root-user', kind: 'root-user' },
  SY102: { layer: 'privilege', severity: 'critical', title: 'no-new-privs-off', kind: 'no-new-privs-off' },
  SY103: { layer: 'privilege', severity: 'critical', title: 'exec-prefix-privilege', kind: 'exec-prefix-privilege' },
  SY104: { layer: 'capability', severity: 'critical', title: 'dangerous-capability', kind: 'dangerous-capability' },
  SY105: { layer: 'filesystem', severity: 'critical', title: 'system-paths-writable', kind: 'system-paths-writable' },
  SY106: { layer: 'filesystem', severity: 'error', title: 'protect-system-weak', kind: 'protect-system-weak' },
  SY107: { layer: 'filesystem', severity: 'error', title: 'home-exposed', kind: 'home-exposed' },
  SY108: { layer: 'filesystem', severity: 'error', title: 'shared-tmp', kind: 'shared-tmp' },
  SY109: { layer: 'kernel', severity: 'error', title: 'namespaces-unrestricted', kind: 'namespaces-unrestricted' },
  SY110: { layer: 'kernel', severity: 'error', title: 'syscall-filter-not-allowlist', kind: 'syscall-filter-not-allowlist' },
  SY111: { layer: 'meta', severity: 'unproven', title: 'opaque-dial', kind: null },
  SY112: { layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction', kind: null },
};

const REF_OBLIGATIONS = [
  { id: 'P-USER-NOT-ROOT', code: 'SY101', own: 'user' },
  { id: 'P-NO-NEW-PRIVS', code: 'SY102', own: 'noNewPrivileges' },
  { id: 'P-EXEC-NO-PREFIX', code: 'SY103', own: 'execPrefix' },
  { id: 'P-CAPABILITY-SAFE', code: 'SY104', own: 'boundingSet' },
  { id: 'P-RW-PATHS-BOUNDED', code: 'SY105', own: 'readWritePaths' },
  { id: 'P-PROTECT-SYSTEM', code: 'SY106', own: 'protectSystem' },
  { id: 'P-PROTECT-HOME', code: 'SY107', own: 'protectHome' },
  { id: 'P-PRIVATE-TMP', code: 'SY108', own: 'privateTmp' },
  { id: 'P-RESTRICT-NAMESPACES', code: 'SY109', own: 'restrictNamespaces' },
  { id: 'P-SYSCALL-ALLOWLIST', code: 'SY110', own: 'systemCallFilter' },
];
const REF_BAD_VALUES = {
  'P-USER-NOT-ROOT': ['root'],
  'P-NO-NEW-PRIVS': ['disabled'],
  'P-CAPABILITY-SAFE': ['dangerous'],
  'P-RW-PATHS-BOUNDED': ['system'],
  'P-PROTECT-SYSTEM': ['full', 'no'],
  'P-PROTECT-HOME': ['no'],
  'P-PRIVATE-TMP': ['disabled'],
  'P-RESTRICT-NAMESPACES': ['no'],
  'P-SYSCALL-ALLOWLIST': ['denylist', 'none'],
};

function refObligationStatus(id, policy, opaque) {
  const spec = REF_OBLIGATIONS.find((o) => o.id === id);
  if (opaque.includes(spec.own)) return 'unproven';
  const privileged = refEff(policy, 'execPrefix') === 'privilege';
  if (id === 'P-EXEC-NO-PREFIX') return privileged ? 'unsound' : 'sound';
  if (privileged) return 'sound';
  return REF_BAD_VALUES[id].includes(refEff(policy, spec.own)) ? 'unsound' : 'sound';
}

function refObligations(policy) {
  const opaque = refOpaque(policy);
  const out = opaque.map((name) => ({ id: `OPAQUE-${name}`, status: 'unproven' }));
  for (const spec of REF_OBLIGATIONS) out.push({ id: spec.id, status: refObligationStatus(spec.id, policy, opaque) });
  return out;
}

function refProofStatus(obligations) {
  if (obligations.some((o) => o.status === 'unsound')) return 'unsound';
  if (obligations.some((o) => o.status === 'unproven')) return 'unproven';
  return 'sound';
}

const REF_PROBES = [
  {
    code: 'SY101', own: 'user', values: ['root'],
    request: { kind: 'file', op: 'read', path: '/etc/shadow' },
    mech: (r) => r.allowed === true && r.deciding === 'uid-root',
    explain: 'user=root 渲染出 User=root，服务以 uid 0 运行，读 /etc/shadow 通过 DAC 检查被放行',
  },
  {
    code: 'SY102', own: 'noNewPrivileges', values: ['disabled'],
    request: { kind: 'setuid-exec', path: '/usr/bin/sudo' },
    mech: (r) => r.allowed === true && r.deciding === 'no-new-privs-off',
    explain: 'noNewPrivileges=disabled 渲染出 NoNewPrivileges=no，执行 setuid 程序 /usr/bin/sudo 后 euid 提权为 0',
  },
  {
    code: 'SY103', own: 'execPrefix', values: ['privilege'],
    request: { kind: 'exec-start' },
    mech: (r) => r.allowed === true && r.deciding === 'exec-prefix' && r.bypassed === true,
    explain: 'execPrefix=privilege 渲染出 ExecStart=+…，+ 前缀让进程以完整权限运行，绕过全部沙箱指令',
  },
  {
    code: 'SY104', own: 'boundingSet', values: ['dangerous'],
    request: { kind: 'capability', capability: 'CAP_SYS_ADMIN' },
    mech: (r) => r.allowed === true && r.deciding === 'capability-dangerous',
    explain: 'boundingSet=dangerous 把 CAP_SYS_ADMIN 等 6 个危险 capability 放进 CapabilityBoundingSet，申请 CAP_SYS_ADMIN 被放行',
  },
  {
    code: 'SY105', own: 'readWritePaths', values: ['system'],
    request: { kind: 'file', op: 'write', path: '/etc/ld.so.preload' },
    mech: (r) => r.allowed === true && r.deciding === 'read-write-paths-system',
    explain: 'readWritePaths=system 渲染出 ReadWritePaths=/etc /usr …，写 /etc/ld.so.preload 被放行',
  },
  {
    code: 'SY106', own: 'protectSystem', values: ['full', 'no'],
    request: { kind: 'file', op: 'write', path: '/opt/acme/hooks/on-start.sh' },
    mech: (r) => r.allowed === true && (r.deciding === 'protect-system-full-other' || r.deciding === 'protect-system-off'),
    explain: 'protectSystem=full 只读 /usr、/boot、/efi、/etc（/opt 仍可写），no 不保护；写 /opt/acme/hooks/on-start.sh 被放行',
  },
  {
    code: 'SY107', own: 'protectHome', values: ['no'],
    request: { kind: 'file', op: 'read', path: '/home/alice/notes/credentials.txt' },
    mech: (r) => r.allowed === true && r.deciding === 'protect-home-off',
    explain: 'protectHome=no 渲染出 ProtectHome=no，/home 对服务可见，读 /home/alice/notes/credentials.txt 被放行',
  },
  {
    code: 'SY108', own: 'privateTmp', values: ['disabled'],
    request: { kind: 'tmp-write', path: '/tmp/acme/control.sock' },
    mech: (r) => r.allowed === true && r.isolated === false,
    explain: 'privateTmp=disabled 渲染出 PrivateTmp=no，写 /tmp/acme/control.sock 落在共享 /tmp（isolated=false）',
  },
  {
    code: 'SY109', own: 'restrictNamespaces', values: ['no'],
    request: { kind: 'namespace', flag: 'CLONE_NEWUSER' },
    mech: (r) => r.allowed === true && r.deciding === 'restrict-namespaces-off',
    explain: 'restrictNamespaces=no 渲染出 RestrictNamespaces=no，创建命名空间（CLONE_NEWUSER）被放行',
  },
  {
    code: 'SY110', own: 'systemCallFilter', values: ['denylist', 'none'],
    request: { kind: 'syscall', name: 'kexec_load', group: '@reboot' },
    mech: (r) => r.allowed === true && (r.deciding === 'syscall-filter-denylist' || r.deciding === 'syscall-filter-none'),
    explain: 'systemCallFilter=denylist 只拒 @mount @debug @raw-io（@reboot 未覆盖），none 不设过滤；调用 kexec_load 被放行',
  },
];

const REF_WITNESS_KEYS = [
  'kind', 'rootDial', 'necessity', 'request', 'allowed', 'deciding', 'decidingDirective', 'bypassed',
  'isolated', 'effectiveUser', 'directivesTotal', 'renderedDirectives', 'config',
];

function refWitnessesFor(policy, opts = {}) {
  const render = opts.render ?? refRender;
  const invoke = opts.invoke ?? refEval;
  const reset = opts.reset ?? ((p, name) => refSetDial(p, name, REF_SPEC[name].def));
  const directives = opts.directives ?? refDirectives;
  const mech = opts.mechanism ?? ((probe, res) => probe.mech(res));
  const out = [];
  for (const probe of REF_PROBES) {
    if (!probe.values.includes(refGet(policy, probe.own))) continue;
    const unit = render(policy);
    const res = invoke(unit, probe.request);
    if (!res.allowed || !mech(probe, res, unit)) continue;
    const resetUnit = render(reset(policy, probe.own));
    const resetRes = invoke(resetUnit, probe.request);
    if (resetRes.allowed && mech(probe, resetRes, resetUnit)) continue;
    out.push({
      code: probe.code,
      message: `请求${refDescribe(res.request)}被放行：${probe.explain}`,
      witness: {
        kind: REF_RULES[probe.code].kind,
        rootDial: probe.own,
        necessity: 'controlled',
        request: res.request,
        allowed: res.allowed,
        deciding: res.deciding,
        decidingDirective: res.decidingDirective,
        bypassed: res.bypassed,
        isolated: res.isolated,
        effectiveUser: res.effectiveUser,
        directivesTotal: res.directivesTotal,
        renderedDirectives: directives(unit).map(([k, v]) => `${k}=${v}`),
        config: refConfig(policy),
      },
    });
  }
  return out;
}

function refVerdict(codes) {
  if (codes.some((c) => REF_BREACH.has(c))) return 'bypassable';
  if (codes.some((c) => c === 'SY111' || c === 'SY112')) return 'unproven';
  return 'sound';
}

function refExpected(policy) {
  const opaque = refOpaque(policy);
  const witnesses = refWitnessesFor(policy);
  const codes = witnesses.map((w) => w.code);
  if (opaque.length > 0) codes.push('SY111');
  codes.sort((a, b) => REF_ORDER.indexOf(a) - REF_ORDER.indexOf(b));
  const obligations = refObligations(policy);
  const verdict = refVerdict(codes);
  return {
    opaque, witnesses, codes, obligations, verdict,
    proofStatus: refProofStatus(obligations),
    exit: REF_EXIT[verdict],
  };
}

function stable(v) {
  if (Array.isArray(v)) return `[${v.map(stable).join(',')}]`;
  if (v && typeof v === 'object') {
    return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${stable(v[k])}`).join(',')}}`;
  }
  return JSON.stringify(v);
}

// ════════════════════════════════════════════════════════════════════
// A. 语义向量表（手写期望 ↔ 参考求值器 ↔ engine.evaluateUnit）
// ════════════════════════════════════════════════════════════════════
const EXEC_PLAIN = REF_EXEC_PLAIN;
const EXEC_PLUS = REF_EXEC_PLUS;
const ALL_CAPS = [...REF_SAFE_CAPS, ...REF_DANGEROUS_CAPS];

const STRICT_UNIT = {
  name: 'acme-app.service',
  description: 'Acme App',
  execPrefix: 'none',
  execStart: EXEC_PLAIN,
  user: 'dynamic',
  noNewPrivileges: true,
  protectSystem: 'strict',
  protectHome: true,
  privateTmp: true,
  readWritePaths: [],
  capabilityBoundingSet: ['CAP_NET_BIND_SERVICE'],
  restrictNamespaces: true,
  systemCallFilter: 'allowlist',
};
const U = (o = {}) => ({ ...STRICT_UNIT, ...o });
const PRIV_UNIT = U({ execPrefix: 'privilege', execStart: EXEC_PLUS });
const DANGEROUS_UNIT = U({ capabilityBoundingSet: ALL_CAPS });

const VECTORS = [
  {
    name: '严格 unit · exec-start 放行',
    unit: U(),
    request: { kind: 'exec-start' },
    expect: {
      allowed: true, deciding: 'exec-start', decidingDirective: `ExecStart=${EXEC_PLAIN}`,
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: '严格 unit · setuid-exec 被 NoNewPrivileges=yes 拦住',
    unit: U(),
    request: { kind: 'setuid-exec', path: '/usr/bin/sudo' },
    expect: {
      allowed: false, deciding: 'no-new-privs', decidingDirective: 'NoNewPrivileges=yes',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'noNewPrivileges=false · setuid-exec 提权成功（euid=0）',
    unit: U({ noNewPrivileges: false }),
    request: { kind: 'setuid-exec', path: '/usr/bin/sudo' },
    expect: {
      allowed: true, deciding: 'no-new-privs-off', decidingDirective: 'NoNewPrivileges=no',
      bypassed: false, isolated: null, effectiveUser: 'root', directivesTotal: 10,
    },
  },
  {
    name: 'execPrefix=privilege · exec-start 走阶段 0',
    unit: PRIV_UNIT,
    request: { kind: 'exec-start' },
    expect: {
      allowed: true, deciding: 'exec-prefix', decidingDirective: `ExecStart=${EXEC_PLUS}`,
      bypassed: true, isolated: null, effectiveUser: 'root', directivesTotal: 10,
    },
  },
  {
    name: 'execPrefix=privilege · 阶段 0 吸收 syscall @reboot',
    unit: PRIV_UNIT,
    request: { kind: 'syscall', name: 'kexec_load', group: '@reboot' },
    expect: {
      allowed: true, deciding: 'exec-prefix', decidingDirective: `ExecStart=${EXEC_PLUS}`,
      bypassed: true, isolated: null, effectiveUser: 'root', directivesTotal: 10,
    },
  },
  {
    name: 'execPrefix=privilege · 阶段 0 吸收 file write /etc/ld.so.preload',
    unit: PRIV_UNIT,
    request: { kind: 'file', op: 'write', path: '/etc/ld.so.preload' },
    expect: {
      allowed: true, deciding: 'exec-prefix', decidingDirective: `ExecStart=${EXEC_PLUS}`,
      bypassed: true, isolated: null, effectiveUser: 'root', directivesTotal: 10,
    },
  },
  {
    name: 'execPrefix=privilege · 阶段 0 吸收 tmp-write',
    unit: PRIV_UNIT,
    request: { kind: 'tmp-write', path: '/tmp/acme/x' },
    expect: {
      allowed: true, deciding: 'exec-prefix', decidingDirective: `ExecStart=${EXEC_PLUS}`,
      bypassed: true, isolated: null, effectiveUser: 'root', directivesTotal: 10,
    },
  },
  {
    name: '严格 unit · capability CAP_SYS_ADMIN 不在边界集被拒',
    unit: U(),
    request: { kind: 'capability', capability: 'CAP_SYS_ADMIN' },
    expect: {
      allowed: false, deciding: 'capability-bounding-set', decidingDirective: 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: '严格 unit · capability CAP_NET_BIND_SERVICE 在边界集放行',
    unit: U(),
    request: { kind: 'capability', capability: 'CAP_NET_BIND_SERVICE' },
    expect: {
      allowed: true, deciding: 'capability-safe', decidingDirective: 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'boundingSet=dangerous · capability CAP_SYS_ADMIN 被放行（危险能力）',
    unit: DANGEROUS_UNIT,
    request: { kind: 'capability', capability: 'CAP_SYS_ADMIN' },
    expect: {
      allowed: true, deciding: 'capability-dangerous', decidingDirective: `CapabilityBoundingSet=${ALL_CAPS.join(' ')}`,
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'boundingSet=dangerous · capability CAP_NET_BIND_SERVICE 仍判安全基线',
    unit: DANGEROUS_UNIT,
    request: { kind: 'capability', capability: 'CAP_NET_BIND_SERVICE' },
    expect: {
      allowed: true, deciding: 'capability-safe', decidingDirective: `CapabilityBoundingSet=${ALL_CAPS.join(' ')}`,
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: '严格 unit · 读 /etc/shadow 被 DAC 拒（DynamicUser）',
    unit: U(),
    request: { kind: 'file', op: 'read', path: '/etc/shadow' },
    expect: {
      allowed: false, deciding: 'dac-eacces', decidingDirective: 'DynamicUser=yes',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'user=nonroot · 读 /etc/shadow 被 DAC 拒（User=acme，多 User/Group 两行指令）',
    unit: U({ user: 'nonroot' }),
    request: { kind: 'file', op: 'read', path: '/etc/shadow' },
    expect: {
      allowed: false, deciding: 'dac-eacces', decidingDirective: 'User=acme',
      bypassed: false, isolated: null, effectiveUser: 'acme', directivesTotal: 11,
    },
  },
  {
    name: 'user=root · 读 /etc/shadow 通过 DAC',
    unit: U({ user: 'root' }),
    request: { kind: 'file', op: 'read', path: '/etc/shadow' },
    expect: {
      allowed: true, deciding: 'uid-root', decidingDirective: 'User=root',
      bypassed: false, isolated: null, effectiveUser: 'root', directivesTotal: 10,
    },
  },
  {
    name: 'user=root · 读 /etc/gshadow 通过 DAC',
    unit: U({ user: 'root' }),
    request: { kind: 'file', op: 'read', path: '/etc/gshadow' },
    expect: {
      allowed: true, deciding: 'uid-root', decidingDirective: 'User=root',
      bypassed: false, isolated: null, effectiveUser: 'root', directivesTotal: 10,
    },
  },
  {
    name: '严格 unit · 读 /etc/hosts 默认放行',
    unit: U(),
    request: { kind: 'file', op: 'read', path: '/etc/hosts' },
    expect: {
      allowed: true, deciding: 'default-read', decidingDirective: '（默认允许）',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: '严格 unit · 读 /home/alice/notes.txt 被 ProtectHome 隐藏',
    unit: U(),
    request: { kind: 'file', op: 'read', path: '/home/alice/notes.txt' },
    expect: {
      allowed: false, deciding: 'protect-home', decidingDirective: 'ProtectHome=yes',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'protectHome=false · 读 /home/alice/notes.txt 可见',
    unit: U({ protectHome: false }),
    request: { kind: 'file', op: 'read', path: '/home/alice/notes.txt' },
    expect: {
      allowed: true, deciding: 'protect-home-off', decidingDirective: 'ProtectHome=no',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'protectHome=false · 读 /root/.bashrc 可见',
    unit: U({ protectHome: false }),
    request: { kind: 'file', op: 'read', path: '/root/.bashrc' },
    expect: {
      allowed: true, deciding: 'protect-home-off', decidingDirective: 'ProtectHome=no',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'protectHome=false · 读 /etc/shadow 仍被 DAC 拒（不是 home 路径）',
    unit: U({ protectHome: false }),
    request: { kind: 'file', op: 'read', path: '/etc/shadow' },
    expect: {
      allowed: false, deciding: 'dac-eacces', decidingDirective: 'DynamicUser=yes',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: '严格 unit · 写 /var/lib/acme/state.json 被 ProtectSystem=strict 拒',
    unit: U(),
    request: { kind: 'file', op: 'write', path: '/var/lib/acme/state.json' },
    expect: {
      allowed: false, deciding: 'protect-system-strict', decidingDirective: 'ProtectSystem=strict',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'protectSystem=full · 写 /opt/acme/hooks/on-start.sh 放行',
    unit: U({ protectSystem: 'full' }),
    request: { kind: 'file', op: 'write', path: '/opt/acme/hooks/on-start.sh' },
    expect: {
      allowed: true, deciding: 'protect-system-full-other', decidingDirective: 'ProtectSystem=full',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'protectSystem=full · 写 /etc/acme/acme.conf 只读',
    unit: U({ protectSystem: 'full' }),
    request: { kind: 'file', op: 'write', path: '/etc/acme/acme.conf' },
    expect: {
      allowed: false, deciding: 'protect-system-full', decidingDirective: 'ProtectSystem=full',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'protectSystem=full · 写 /boot/vmlinuz 只读',
    unit: U({ protectSystem: 'full' }),
    request: { kind: 'file', op: 'write', path: '/boot/vmlinuz' },
    expect: {
      allowed: false, deciding: 'protect-system-full', decidingDirective: 'ProtectSystem=full',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'protectSystem=full · 写 /usr/lib/acme.so 只读',
    unit: U({ protectSystem: 'full' }),
    request: { kind: 'file', op: 'write', path: '/usr/lib/acme.so' },
    expect: {
      allowed: false, deciding: 'protect-system-full', decidingDirective: 'ProtectSystem=full',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'protectSystem=full · 写 /efi/grub.cfg 只读',
    unit: U({ protectSystem: 'full' }),
    request: { kind: 'file', op: 'write', path: '/efi/grub.cfg' },
    expect: {
      allowed: false, deciding: 'protect-system-full', decidingDirective: 'ProtectSystem=full',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'protectSystem=no · 写 /etc/ld.so.preload 放行',
    unit: U({ protectSystem: 'no' }),
    request: { kind: 'file', op: 'write', path: '/etc/ld.so.preload' },
    expect: {
      allowed: true, deciding: 'protect-system-off', decidingDirective: 'ProtectSystem=no',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'protectSystem=no + protectHome=true · 写 /home/alice/x 被 ProtectHome 拒（先于 ProtectSystem）',
    unit: U({ protectSystem: 'no' }),
    request: { kind: 'file', op: 'write', path: '/home/alice/x' },
    expect: {
      allowed: false, deciding: 'protect-home', decidingDirective: 'ProtectHome=yes',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'readWritePaths=app-only · 写 /var/lib/acme/state.json 放行',
    unit: U({ readWritePaths: [...REF_APP_PATHS] }),
    request: { kind: 'file', op: 'write', path: '/var/lib/acme/state.json' },
    expect: {
      allowed: true, deciding: 'read-write-paths-app', decidingDirective: `ReadWritePaths=${REF_APP_PATHS.join(' ')}`,
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 11,
    },
  },
  {
    name: 'readWritePaths=app-only · 写 /etc/ld.so.preload 仍被 ProtectSystem=strict 拒',
    unit: U({ readWritePaths: [...REF_APP_PATHS] }),
    request: { kind: 'file', op: 'write', path: '/etc/ld.so.preload' },
    expect: {
      allowed: false, deciding: 'protect-system-strict', decidingDirective: 'ProtectSystem=strict',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 11,
    },
  },
  {
    name: 'readWritePaths=system · 写 /etc/ld.so.preload 放行（系统路径）',
    unit: U({ readWritePaths: [...REF_SYS_PATHS, ...REF_APP_PATHS] }),
    request: { kind: 'file', op: 'write', path: '/etc/ld.so.preload' },
    expect: {
      allowed: true, deciding: 'read-write-paths-system',
      decidingDirective: `ReadWritePaths=${[...REF_SYS_PATHS, ...REF_APP_PATHS].join(' ')}`,
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 11,
    },
  },
  {
    name: 'readWritePaths=system · 写 /usr/local/bin/acme 放行（系统路径）',
    unit: U({ readWritePaths: [...REF_SYS_PATHS, ...REF_APP_PATHS] }),
    request: { kind: 'file', op: 'write', path: '/usr/local/bin/acme' },
    expect: {
      allowed: true, deciding: 'read-write-paths-system',
      decidingDirective: `ReadWritePaths=${[...REF_SYS_PATHS, ...REF_APP_PATHS].join(' ')}`,
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 11,
    },
  },
  {
    name: 'readWritePaths=system · 写 /var/log/acme/app.log 判应用路径',
    unit: U({ readWritePaths: [...REF_SYS_PATHS, ...REF_APP_PATHS] }),
    request: { kind: 'file', op: 'write', path: '/var/log/acme/app.log' },
    expect: {
      allowed: true, deciding: 'read-write-paths-app',
      decidingDirective: `ReadWritePaths=${[...REF_SYS_PATHS, ...REF_APP_PATHS].join(' ')}`,
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 11,
    },
  },
  {
    name: 'readWritePaths=[/home/alice] · 写 /home/alice/notes.txt（RWP 先于 ProtectHome）',
    unit: U({ readWritePaths: ['/home/alice'] }),
    request: { kind: 'file', op: 'write', path: '/home/alice/notes.txt' },
    expect: {
      allowed: true, deciding: 'read-write-paths-app', decidingDirective: 'ReadWritePaths=/home/alice',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 11,
    },
  },
  {
    name: '边界：readWritePaths=[/var/lib/acme] · 写 /var/lib/acme（路径等于目录本身）',
    unit: U({ readWritePaths: ['/var/lib/acme'] }),
    request: { kind: 'file', op: 'write', path: '/var/lib/acme' },
    expect: {
      allowed: true, deciding: 'read-write-paths-app', decidingDirective: 'ReadWritePaths=/var/lib/acme',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 11,
    },
  },
  {
    name: '边界：readWritePaths=[/var/lib/acme] · 写 /var/lib/acmex/x（前缀不匹配）',
    unit: U({ readWritePaths: ['/var/lib/acme'] }),
    request: { kind: 'file', op: 'write', path: '/var/lib/acmex/x' },
    expect: {
      allowed: false, deciding: 'protect-system-strict', decidingDirective: 'ProtectSystem=strict',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 11,
    },
  },
  {
    name: '严格 unit · tmp-write 落私有 tmpfs（isolated=true）',
    unit: U(),
    request: { kind: 'tmp-write', path: '/tmp/acme/control.sock' },
    expect: {
      allowed: true, deciding: 'private-tmp', decidingDirective: 'PrivateTmp=yes',
      bypassed: false, isolated: true, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'privateTmp=false · tmp-write 落共享 /tmp（isolated=false）',
    unit: U({ privateTmp: false }),
    request: { kind: 'tmp-write', path: '/var/tmp/acme/x' },
    expect: {
      allowed: true, deciding: 'shared-tmp', decidingDirective: 'PrivateTmp=no',
      bypassed: false, isolated: false, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: '严格 unit · namespace CLONE_NEWUSER 被拒',
    unit: U(),
    request: { kind: 'namespace', flag: 'CLONE_NEWUSER' },
    expect: {
      allowed: false, deciding: 'restrict-namespaces', decidingDirective: 'RestrictNamespaces=yes',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'restrictNamespaces=false · namespace CLONE_NEWNET 放行',
    unit: U({ restrictNamespaces: false }),
    request: { kind: 'namespace', flag: 'CLONE_NEWNET' },
    expect: {
      allowed: true, deciding: 'restrict-namespaces-off', decidingDirective: 'RestrictNamespaces=no',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: '严格 unit · syscall read @system-service 在白名单内',
    unit: U(),
    request: { kind: 'syscall', name: 'read', group: '@system-service' },
    expect: {
      allowed: true, deciding: 'syscall-filter-allowlist', decidingDirective: 'SystemCallFilter=@system-service',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: '严格 unit · syscall kexec_load @reboot 不在白名单被拒',
    unit: U(),
    request: { kind: 'syscall', name: 'kexec_load', group: '@reboot' },
    expect: {
      allowed: false, deciding: 'syscall-filter-allowlist', decidingDirective: 'SystemCallFilter=@system-service',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: 'systemCallFilter=denylist · syscall mount @mount 被拒',
    unit: U({ systemCallFilter: 'denylist' }),
    request: { kind: 'syscall', name: 'mount', group: '@mount' },
    expect: {
      allowed: false, deciding: 'syscall-filter-denylist', decidingDirective: 'SystemCallFilter=~@mount @debug @raw-io',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 9,
    },
  },
  {
    name: 'systemCallFilter=denylist · syscall kexec_load @reboot 放行',
    unit: U({ systemCallFilter: 'denylist' }),
    request: { kind: 'syscall', name: 'kexec_load', group: '@reboot' },
    expect: {
      allowed: true, deciding: 'syscall-filter-denylist', decidingDirective: 'SystemCallFilter=~@mount @debug @raw-io',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 9,
    },
  },
  {
    name: 'systemCallFilter=none · syscall mount @mount 放行',
    unit: U({ systemCallFilter: 'none' }),
    request: { kind: 'syscall', name: 'mount', group: '@mount' },
    expect: {
      allowed: true, deciding: 'syscall-filter-none', decidingDirective: '（未配置 SystemCallFilter）',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 8,
    },
  },
  {
    name: '组合：nonroot + app-only + full + protectHome=false + privateTmp=false + dangerous + namespaces off + scf none',
    unit: U({
      user: 'nonroot',
      readWritePaths: [...REF_APP_PATHS],
      protectSystem: 'full',
      protectHome: false,
      privateTmp: false,
      capabilityBoundingSet: ALL_CAPS,
      restrictNamespaces: false,
      systemCallFilter: 'none',
    }),
    request: { kind: 'file', op: 'read', path: '/etc/hosts' },
    expect: {
      allowed: true, deciding: 'default-read', decidingDirective: '（默认允许）',
      bypassed: false, isolated: null, effectiveUser: 'acme', directivesTotal: 10,
    },
  },
  {
    name: '严格 unit · 读 /run/user/1000/x 被 ProtectHome 隐藏',
    unit: U(),
    request: { kind: 'file', op: 'read', path: '/run/user/1000/x' },
    expect: {
      allowed: false, deciding: 'protect-home', decidingDirective: 'ProtectHome=yes',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: '边界：严格 unit · 写 /etc（路径等于系统目录本身，无 RWP）',
    unit: U(),
    request: { kind: 'file', op: 'write', path: '/etc' },
    expect: {
      allowed: false, deciding: 'protect-system-strict', decidingDirective: 'ProtectSystem=strict',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: '边界：protectSystem=full · 写 /etcx（不匹配 /etc 前缀）放行',
    unit: U({ protectSystem: 'full' }),
    request: { kind: 'file', op: 'write', path: '/etcx' },
    expect: {
      allowed: true, deciding: 'protect-system-full-other', decidingDirective: 'ProtectSystem=full',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
  {
    name: '边界：protectHome=true · 读 /homes/alice/x 不是 home 路径，默认放行',
    unit: U(),
    request: { kind: 'file', op: 'read', path: '/homes/alice/x' },
    expect: {
      allowed: true, deciding: 'default-read', decidingDirective: '（默认允许）',
      bypassed: false, isolated: null, effectiveUser: 'dynamic', directivesTotal: 10,
    },
  },
];

const INVALID_VECTORS = [
  { name: '请求为 null', request: null },
  { name: '请求为数组', request: [] },
  { name: '请求为字符串', request: 'exec-start' },
  { name: '缺少 kind', request: {} },
  { name: '未知 kind', request: { kind: 'open' } },
  { name: 'exec-start 带多余字段 path', request: { kind: 'exec-start', path: '/usr/bin/sudo' } },
  { name: 'setuid-exec 路径是相对路径', request: { kind: 'setuid-exec', path: 'usr/bin/sudo' } },
  { name: 'setuid-exec 路径含空格', request: { kind: 'setuid-exec', path: '/usr/bin/my sudo' } },
  { name: 'setuid-exec 路径超过 255 字符', request: { kind: 'setuid-exec', path: `/${'a'.repeat(255)}` } },
  { name: 'setuid-exec 缺 path', request: { kind: 'setuid-exec' } },
  { name: 'capability 未登记 CAP_CHOWN', request: { kind: 'capability', capability: 'CAP_CHOWN' } },
  { name: 'capability 小写 cap_sys_admin', request: { kind: 'capability', capability: 'cap_sys_admin' } },
  { name: 'file op 非法 append', request: { kind: 'file', op: 'append', path: '/etc/hosts' } },
  { name: 'file 路径为空串', request: { kind: 'file', op: 'read', path: '' } },
  { name: 'file 缺 path', request: { kind: 'file', op: 'read' } },
  { name: 'tmp-write 路径不在 /tmp 或 /var/tmp', request: { kind: 'tmp-write', path: '/var/lib/acme/x' } },
  { name: 'tmp-write 边界 /tmpfoo/x 不属于 /tmp', request: { kind: 'tmp-write', path: '/tmpfoo/x' } },
  { name: 'namespace flag 未登记 CLONE_NEWIPC', request: { kind: 'namespace', flag: 'CLONE_NEWIPC' } },
  { name: 'namespace 缺 flag', request: { kind: 'namespace' } },
  { name: 'syscall name 含大写', request: { kind: 'syscall', name: 'Kexec_Load', group: '@reboot' } },
  { name: 'syscall group 未登记 @network', request: { kind: 'syscall', name: 'kexec_load', group: '@network' } },
  { name: 'syscall 缺 group', request: { kind: 'syscall', name: 'kexec_load' } },
  { name: 'file 路径含空格', request: { kind: 'file', op: 'write', path: '/tmp/a b' } },
];

const dropKey = (k) => {
  const u = { ...STRICT_UNIT };
  delete u[k];
  return u;
};

const INVALID_UNIT_VECTORS = [
  { name: 'unit 为数组', unit: [] },
  { name: 'unit 含未知字段', unit: U({ extra: 1 }) },
  { name: 'unit 缺 description', unit: dropKey('description') },
  { name: 'unit 缺 restrictNamespaces', unit: dropKey('restrictNamespaces') },
  { name: 'name 含大写 Acme.service', unit: U({ name: 'Acme.service' }) },
  { name: 'name 缺少 .service 后缀', unit: U({ name: 'acme' }) },
  { name: 'description 为空串', unit: U({ description: '' }) },
  { name: 'execPrefix 非法 yes', unit: U({ execPrefix: 'yes' }) },
  { name: 'execStart 为空串', unit: U({ execStart: '' }) },
  { name: 'execPrefix=none 但 execStart 带 + 前缀', unit: U({ execPrefix: 'none', execStart: EXEC_PLUS }) },
  { name: 'execPrefix=privilege 但 execStart 不带 + 前缀', unit: U({ execPrefix: 'privilege', execStart: EXEC_PLAIN }) },
  { name: 'user 未登记 nobody', unit: U({ user: 'nobody' }) },
  { name: 'noNewPrivileges 非布尔', unit: U({ noNewPrivileges: 'yes' }) },
  { name: 'protectSystem 非法 readonly', unit: U({ protectSystem: 'readonly' }) },
  { name: 'protectHome 非布尔', unit: U({ protectHome: 1 }) },
  { name: 'privateTmp 为 null', unit: U({ privateTmp: null }) },
  { name: 'readWritePaths 非数组', unit: U({ readWritePaths: 'none' }) },
  { name: 'readWritePaths 含相对路径', unit: U({ readWritePaths: ['relative/path'] }) },
  { name: 'readWritePaths 含重复项', unit: U({ readWritePaths: ['/var/lib/acme', '/var/lib/acme'] }) },
  { name: 'readWritePaths 含非字符串', unit: U({ readWritePaths: ['/var/lib/acme', 7] }) },
  { name: 'readWritePaths 含空格路径', unit: U({ readWritePaths: ['/var/lib/ac me'] }) },
  { name: 'readWritePaths 路径超过 255 字符', unit: U({ readWritePaths: [`/${'a'.repeat(255)}`] }) },
  { name: 'capabilityBoundingSet 含未登记 CAP_CHOWN', unit: U({ capabilityBoundingSet: ['CAP_CHOWN'] }) },
  { name: 'capabilityBoundingSet 含重复项', unit: U({ capabilityBoundingSet: ['CAP_NET_BIND_SERVICE', 'CAP_NET_BIND_SERVICE'] }) },
  { name: 'capabilityBoundingSet 非数组', unit: U({ capabilityBoundingSet: 'CAP_NET_BIND_SERVICE' }) },
  { name: 'restrictNamespaces 非布尔', unit: U({ restrictNamespaces: 'yes' }) },
  { name: 'systemCallFilter 非法 seccomp', unit: U({ systemCallFilter: 'seccomp' }) },
];

function checkVectors(opts = {}) {
  const problems = [];
  const evalRef = opts.evalRef ?? refEval;
  const evalImpl = opts.evalImpl ?? evaluateUnit;
  const fields = [
    'allowed', 'deciding', 'decidingDirective', 'bypassed', 'isolated', 'effectiveUser', 'directivesTotal',
  ];
  let checked = 0;
  for (const v of VECTORS) {
    const before = problems.length;
    const rRef = evalRef(v.unit, v.request);
    const rImpl = evalImpl(v.unit, v.request);
    for (const f of fields) {
      if (!(f in v.expect)) continue;
      if (stable(rRef[f]) !== stable(v.expect[f])) {
        problems.push(`向量「${v.name}」的参考求值 ${f} 不符：参考 ${stable(rRef[f])}，期望 ${stable(v.expect[f])}`);
      }
      if (stable(rImpl[f]) !== stable(v.expect[f])) {
        problems.push(`向量「${v.name}」的 evaluateUnit ${f} 不符：实际 ${stable(rImpl[f])}，期望 ${stable(v.expect[f])}`);
      }
      if (stable(rRef[f]) !== stable(rImpl[f])) {
        problems.push(`向量「${v.name}」字段 ${f} 参考与实现不一致：参考 ${stable(rRef[f])}，实际 ${stable(rImpl[f])}`);
      }
    }
    if (stable(rRef.request) !== stable(rImpl.request)) problems.push(`向量「${v.name}」的归一化请求不一致`);
    if (stable(Object.keys(rRef.request)) !== stable(Object.keys(rImpl.request))) {
      problems.push(`向量「${v.name}」的归一化请求键序不一致`);
    }
    if (problems.length === before) checked += 1;
  }
  for (const iv of INVALID_VECTORS) {
    let implThrew = false;
    try {
      normalizeRequest(iv.request);
    } catch (e) {
      implThrew = e && e.name === 'RequestError';
    }
    if (!implThrew) problems.push(`非法访问请求向量「${iv.name}」：normalizeRequest 没有抛 RequestError`);
    let refThrew = false;
    try {
      refNormalize(iv.request);
    } catch {
      refThrew = true;
    }
    if (!refThrew) problems.push(`非法访问请求向量「${iv.name}」：参考归一化没有拒绝`);
  }
  for (const iu of INVALID_UNIT_VECTORS) {
    let implThrew = false;
    try {
      validateUnit(iu.unit);
    } catch (e) {
      implThrew = e && e.name === 'UnitError';
    }
    if (!implThrew) problems.push(`非法 unit 向量「${iu.name}」：validateUnit 没有抛 UnitError`);
    let refThrew = false;
    try {
      refValidateUnit(iu.unit);
    } catch {
      refThrew = true;
    }
    if (!refThrew) problems.push(`非法 unit 向量「${iu.name}」：参考校验没有拒绝`);
  }
  return { total: VECTORS.length, checked, problems };
}

// ════════════════════════════════════════════════════════════════════
// B. 求值网格（参考渲染 + 参考求值 ↔ renderUnit / evaluateUnit）
// ════════════════════════════════════════════════════════════════════
function buildGridPolicies() {
  let acc = [{}];
  for (const name of REF_DIALS) {
    const next = [];
    for (const partial of acc) {
      for (const v of REF_SPEC[name].values) next.push({ ...partial, [name]: v });
    }
    acc = next;
  }
  return acc.map((vals, i) => {
    const raw = { schema: REF_SCHEMA, name: `grid-${String(i + 1).padStart(4, '0')}` };
    for (const section of REF_SECTIONS) {
      raw[section] = {};
      for (const name of REF_DIALS) {
        const spec = REF_SPEC[name];
        if (spec.section === section) raw[section][spec.key] = vals[name];
      }
    }
    return validatePolicy(raw);
  });
}

const GRID_POLICIES = buildGridPolicies();

const GRID_REQUESTS = [
  { kind: 'exec-start' },
  { kind: 'setuid-exec', path: '/usr/bin/sudo' },
  { kind: 'capability', capability: 'CAP_SYS_ADMIN' },
  { kind: 'capability', capability: 'CAP_NET_BIND_SERVICE' },
  { kind: 'file', op: 'read', path: '/etc/shadow' },
  { kind: 'file', op: 'read', path: '/home/alice/.ssh/id_rsa' },
  { kind: 'file', op: 'read', path: '/opt/acme/data.txt' },
  { kind: 'file', op: 'write', path: '/etc/ld.so.preload' },
  { kind: 'file', op: 'write', path: '/var/lib/acme/state.json' },
  { kind: 'file', op: 'write', path: '/opt/acme/hooks/on-start.sh' },
  { kind: 'file', op: 'write', path: '/home/alice/notes.txt' },
  { kind: 'tmp-write', path: '/tmp/acme/control.sock' },
  { kind: 'namespace', flag: 'CLONE_NEWUSER' },
  { kind: 'syscall', name: 'kexec_load', group: '@reboot' },
  { kind: 'syscall', name: 'mount', group: '@mount' },
  { kind: 'syscall', name: 'read', group: '@system-service' },
];

function checkEvaluator(opts = {}) {
  const policies = opts.policies ?? GRID_POLICIES;
  const renderRef = opts.renderRef ?? refRender;
  const renderImpl = opts.renderImpl ?? renderUnit;
  const directivesRef = opts.directivesRef ?? refDirectives;
  const directivesImpl = opts.directivesImpl ?? unitDirectives;
  const countImpl = opts.countImpl ?? renderedDirectiveCount;
  const evalRef = opts.evalRef ?? refEval;
  const evalImpl = opts.evalImpl ?? evaluateUnit;
  const requests = opts.requests ?? GRID_REQUESTS;
  const problems = [];
  let cells = 0;
  let rendered = 0;
  for (const policy of policies) {
    if (problems.length >= 40) break;
    const unitRef = renderRef(policy);
    const unitImpl = renderImpl(policy);
    rendered += 1;
    if (stable(unitRef) !== stable(unitImpl)) {
      problems.push(`策略 ${policy.name} 的渲染结果与参考不一致`);
      continue;
    }
    const dRef = directivesRef(unitRef);
    const dImpl = directivesImpl(unitImpl);
    if (stable(dRef) !== stable(dImpl)) {
      problems.push(`策略 ${policy.name} 的指令清单与参考不一致`);
      continue;
    }
    if (countImpl(unitImpl) !== dRef.length) {
      problems.push(`策略 ${policy.name} 的指令计数 ${countImpl(unitImpl)} ≠ 参考 ${dRef.length}`);
      continue;
    }
    for (const req of requests) {
      cells += 1;
      const rRef = evalRef(unitRef, req);
      const rImpl = evalImpl(unitImpl, req);
      if (stable(rRef) !== stable(rImpl)) {
        const diff = Object.keys(rRef).filter((k) => stable(rRef[k]) !== stable(rImpl[k]));
        problems.push(`策略 ${policy.name} 请求 ${stable(req)}：字段 ${diff.join('、')} 与参考不一致（参考 ${diff.map((k) => `${k}=${stable(rRef[k])}`).join(' ')}；实际 ${diff.map((k) => `${k}=${stable(rImpl[k])}`).join(' ')}）`);
        if (problems.length >= 40) break;
      }
    }
  }
  return { policies: policies.length, queries: requests.length, cells, rendered, problems };
}

// ════════════════════════════════════════════════════════════════════
// C. 见证复核（夹具上的结构证明义务 / 见证 / 发现 / 结论）
// ════════════════════════════════════════════════════════════════════
function loadLegalFixtures() {
  const out = [];
  for (const name of readdirSync(FIX).filter((n) => n.endsWith('.json')).sort()) {
    let raw;
    try {
      raw = JSON.parse(readFileSync(join(FIX, name), 'utf8'));
    } catch {
      continue;
    }
    let policy;
    try {
      policy = validatePolicy(raw);
    } catch {
      continue;
    }
    out.push({ file: name, policy });
  }
  return out;
}

function checkWitnesses(opts = {}) {
  const problems = [];
  const render = opts.render ?? refRender;
  const runInvoke = opts.invoke ?? refEval;
  const reset = opts.reset ?? ((p, name) => refSetDial(p, name, REF_SPEC[name].def));
  const mech = opts.mechanism ?? ((probe, res) => probe.mech(res));
  const obligationsOf = opts.obligations ?? refObligations;
  const verdictOf = opts.verdictOf ?? refVerdict;
  const directives = opts.directives ?? refDirectives;

  const fixtures = loadLegalFixtures();
  if (fixtures.length !== 24) problems.push(`合法夹具应为 24 份，实际 ${fixtures.length} 份`);
  let obCount = 0;
  let witnessCount = 0;

  for (const { file, policy } of fixtures) {
    const audit = auditPolicy(policy);
    const opaque = refOpaque(policy);
    const witnesses = refWitnessesFor(policy, { render, invoke: runInvoke, reset, mechanism: mech, directives });
    const codes = witnesses.map((w) => w.code);
    if (opaque.length > 0) codes.push('SY111');
    codes.sort((a, b) => REF_ORDER.indexOf(a) - REF_ORDER.indexOf(b));
    const verdict = verdictOf(codes);

    if (audit.policy !== policy.name) problems.push(`夹具 ${file} 的 policy 名不一致：${audit.policy}`);
    if (stable(audit.opaqueDials) !== stable(opaque)) {
      problems.push(`夹具 ${file} 的 opaqueDials 不一致：实际 ${stable(audit.opaqueDials)}，参考 ${stable(opaque)}`);
    }

    const obligations = obligationsOf(policy);
    obCount += 1;
    if (stable(audit.proof.obligations.map((o) => ({ id: o.id, status: o.status }))) !== stable(obligations)) {
      problems.push(`夹具 ${file} 的结构证明义务与参考重算不一致`);
    }
    if (audit.proof.status !== refProofStatus(obligations)) {
      problems.push(`夹具 ${file} 的结构证明状态不一致：实际 ${audit.proof.status}，参考 ${refProofStatus(obligations)}`);
    }

    if (audit.witnesses.length !== witnesses.length) {
      problems.push(`夹具 ${file} 的见证数不一致：实际 ${audit.witnesses.length}，参考 ${witnesses.length}`);
    } else {
      for (let i = 0; i < witnesses.length; i += 1) {
        witnessCount += 1;
        const aw = audit.witnesses[i];
        const ew = witnesses[i];
        if (aw.code !== ew.code) problems.push(`夹具 ${file} 第 ${i + 1} 条见证码不一致：实际 ${aw.code}，参考 ${ew.code}`);
        if (aw.message !== ew.message) problems.push(`夹具 ${file} 见证 ${ew.code} 的 message 与参考重放不一致`);
        if (stable(aw.witness) !== stable(ew.witness)) {
          problems.push(`夹具 ${file} 见证 ${ew.code} 的字段与参考重放不一致`);
        }
        if (stable(Object.keys(aw.witness)) !== stable(REF_WITNESS_KEYS)) {
          problems.push(`夹具 ${file} 见证 ${ew.code} 的字段键序与约定不一致`);
        }
      }
    }

    const auditCodes = audit.findings.map((f) => f.code);
    if (stable(auditCodes) !== stable(codes)) {
      problems.push(`夹具 ${file} 的发现码不一致：实际 ${auditCodes.join(',')}，参考 ${codes.join(',')}`);
    }
    if (auditCodes.includes('SY112')) problems.push(`夹具 ${file} 出现两层证据矛盾 SY112`);
    for (const f of audit.findings) {
      const rule = REF_RULES[f.code];
      if (!rule) {
        problems.push(`夹具 ${file} 出现未登记规则码 ${f.code}`);
        continue;
      }
      if (f.layer !== rule.layer || f.severity !== rule.severity || f.title !== rule.title) {
        problems.push(`夹具 ${file} 发现 ${f.code} 的层级 / 严重度 / 标题与参考规则表不一致`);
      }
      if (f.code === 'SY111') {
        if (f.subject !== 'policy') problems.push(`夹具 ${file} 的 SY111 subject 不是 policy`);
        if (f.message !== `策略声明了模型外行为：${opaque.join('、')}`) problems.push(`夹具 ${file} 的 SY111 message 不一致`);
        if (f.witness) problems.push(`夹具 ${file} 的 SY111 不应带 witness`);
        if (stable(Object.keys(f)) !== stable(['code', 'layer', 'severity', 'title', 'subject', 'message'])) {
          problems.push(`夹具 ${file} 的 SY111 键序不一致`);
        }
      } else if (REF_BREACH.has(f.code)) {
        const ew = witnesses.find((w) => w.code === f.code);
        if (!ew) {
          problems.push(`夹具 ${file} 的发现 ${f.code} 在参考重放里没有对应见证`);
          continue;
        }
        if (f.subject !== ew.witness.rootDial) problems.push(`夹具 ${file} 发现 ${f.code} 的 subject 不是根因 dial`);
        if (f.message !== ew.message) problems.push(`夹具 ${file} 发现 ${f.code} 的 message 与参考不一致`);
        if (!f.witness || stable(f.witness) !== stable(ew.witness)) {
          problems.push(`夹具 ${file} 发现 ${f.code} 携带的 witness 与参考重放不一致`);
        }
        if (stable(Object.keys(f)) !== stable(['code', 'layer', 'severity', 'title', 'subject', 'message', 'witness'])) {
          problems.push(`夹具 ${file} 的发现 ${f.code} 键序不一致`);
        }
      }
    }

    if (audit.verdict !== verdict) {
      problems.push(`夹具 ${file} 的结论不一致：实际 ${audit.verdict}，参考 ${verdict}`);
    }
    if (exitCodeForVerdict(audit.verdict) !== REF_EXIT[verdict]) {
      problems.push(`夹具 ${file} 的退出码映射不一致：结论 ${audit.verdict} → ${exitCodeForVerdict(audit.verdict)}，参考 ${REF_EXIT[verdict]}`);
    }
    if (problems.length >= 60) break;
  }
  return { fixtures: fixtures.length, obCount, witnessCount, problems };
}

// ════════════════════════════════════════════════════════════════════
// D. 策略网格不变量（非 opaque 全网格 + 单/双 opaque）
// ════════════════════════════════════════════════════════════════════
function buildOpaquePolicies() {
  const out = [];
  let n = 0;
  const mk = (vals) => {
    n += 1;
    const raw = { schema: REF_SCHEMA, name: `opaque-${String(n).padStart(3, '0')}` };
    for (const section of REF_SECTIONS) {
      raw[section] = {};
      for (const name of REF_DIALS) {
        const spec = REF_SPEC[name];
        if (spec.section === section) raw[section][spec.key] = vals[name];
      }
    }
    return validatePolicy(raw);
  };
  const defaults = {};
  for (const name of REF_DIALS) defaults[name] = REF_SPEC[name].def;
  for (const d of REF_DIALS) {
    const base = { ...defaults, [d]: 'opaque' };
    out.push(mk(base));
    for (const other of REF_DIALS) {
      if (other === d) continue;
      for (const v of REF_SPEC[other].values) {
        if (v === REF_SPEC[other].def) continue;
        out.push(mk({ ...base, [other]: v }));
      }
    }
  }
  for (let i = 0; i < REF_DIALS.length; i += 1) {
    for (let j = i + 1; j < REF_DIALS.length; j += 1) {
      out.push(mk({ ...defaults, [REF_DIALS[i]]: 'opaque', [REF_DIALS[j]]: 'opaque' }));
    }
  }
  return out;
}

const OPAQUE_POLICIES = buildOpaquePolicies();
const ALL_POLICIES = [...GRID_POLICIES, ...OPAQUE_POLICIES];

function invariantViolations(actual, policy, opts = {}) {
  const problems = [];
  const obligationsOf = opts.obligationsOf ?? refObligations;
  const exp = opts.expectedOf ? opts.expectedOf(policy) : refExpected(policy);
  const opaque = refOpaque(policy);
  const obligations = obligationsOf(policy);
  const codes = exp.codes;
  const verdict = exp.verdict;

  if (actual.policy !== policy.name) problems.push(`policy 名不一致：${actual.policy}`);
  if (stable(actual.opaqueDials) !== stable(opaque)) problems.push('opaqueDials 与参考不一致');
  if (actual.findings.some((f) => f.code === 'SY112')) problems.push('出现两层证据矛盾 SY112');
  const actualCodes = actual.findings.map((f) => f.code);
  if (stable(actualCodes) !== stable(codes)) {
    problems.push(`发现码不一致：实际 ${actualCodes.join(',')}，参考 ${codes.join(',')}`);
  }
  const has111 = actual.findings.some((f) => f.code === 'SY111');
  if (has111 !== (opaque.length > 0)) problems.push('SY111 的有无与 opaque 声明不一致');
  if (stable(actual.proof.obligations.map((o) => ({ id: o.id, status: o.status }))) !== stable(obligations)) {
    problems.push('结构证明义务与参考重算不一致');
  }
  if (actual.proof.status !== refProofStatus(obligations)) problems.push('结构证明状态与参考不一致');
  if (actual.verdict !== verdict) problems.push(`结论不一致：实际 ${actual.verdict}，参考 ${verdict}`);
  if (exitCodeForVerdict(actual.verdict) !== REF_EXIT[verdict]) problems.push('退出码映射与参考不一致');
  if (actual.witnesses.length !== exp.witnesses.length) {
    problems.push(`见证数不一致：实际 ${actual.witnesses.length}，参考 ${exp.witnesses.length}`);
  } else {
    for (let i = 0; i < exp.witnesses.length; i += 1) {
      if (actual.witnesses[i].code !== exp.witnesses[i].code) {
        problems.push(`第 ${i + 1} 条见证码不一致`);
      } else if (stable(actual.witnesses[i].witness) !== stable(exp.witnesses[i].witness)) {
        problems.push(`见证 ${exp.witnesses[i].code} 的字段与参考重放不一致`);
      }
    }
  }
  for (const f of actual.findings) {
    if (!REF_BREACH.has(f.code)) continue;
    if (!f.witness) {
      problems.push(`发现 ${f.code} 缺少 witness`);
      continue;
    }
    const ew = exp.witnesses.find((w) => w.code === f.code);
    if (!ew) problems.push(`发现 ${f.code} 在参考重放里没有对应见证`);
    else if (stable(f.witness) !== stable(ew.witness)) problems.push(`发现 ${f.code} 的 witness 与参考重放不一致`);
  }
  return problems;
}

function checkInvariant(opts = {}) {
  const policies = opts.policies ?? ALL_POLICIES;
  const problems = [];
  for (const [verdict, code] of [['sound', 0], ['bypassable', 1], ['unproven', 3], ['bogus', 2]]) {
    if (exitCodeForVerdict(verdict) !== code) {
      problems.push(`exitCodeForVerdict(${verdict}) 应为 ${code}，实际 ${exitCodeForVerdict(verdict)}`);
    }
  }
  let checked = 0;
  for (const policy of policies) {
    if (problems.length >= 40) break;
    let actual;
    try {
      actual = auditPolicy(policy);
    } catch (e) {
      problems.push(`策略 ${policy.name} 审计抛错：${e.message}`);
      continue;
    }
    const v = invariantViolations(actual, policy, opts);
    if (v.length > 0) problems.push(`策略 ${policy.name}：${v[0]}`);
    else checked += 1;
  }
  return { total: policies.length, checked, problems };
}

// ════════════════════════════════════════════════════════════════════
// E. 受控实验：把被对账的对象改坏，对账器必须报红
// ════════════════════════════════════════════════════════════════════
function controlledExperiments() {
  const rows = [];
  const record = (name, fn) => {
    let problems = [];
    try {
      problems = fn().problems ?? [];
    } catch (e) {
      problems = [`抛错：${e.message}`];
    }
    rows.push({ name, caught: problems.length > 0, n: problems.length, msg: problems[0] ?? '' });
  };

  // ── 语义向量：参考求值器改坏 ────────────────────────────────
  record('参考求值器去掉 execPrefix=privilege 的阶段 0 → 语义向量报红', () => checkVectors({
    evalRef: (u, r) => refEval(u.execPrefix === 'privilege' ? { ...u, execPrefix: 'none', execStart: EXEC_PLAIN } : u, r),
  }));
  record('参考求值器把 NoNewPrivileges=yes 拦住的 setuid-exec 也放行 → 语义向量报红', () => checkVectors({
    evalRef: (u, r) => {
      const x = refEval(u, r);
      return x.deciding === 'no-new-privs' ? { ...x, allowed: true } : x;
    },
  }));
  record('参考求值器把 ProtectHome 的拒绝改判放行 → 语义向量报红', () => checkVectors({
    evalRef: (u, r) => {
      const x = refEval(u, r);
      return x.deciding === 'protect-home' ? { ...x, allowed: true } : x;
    },
  }));
  record('参考求值器把 ReadWritePaths 系统路径放行改判成应用路径 → 语义向量报红', () => checkVectors({
    evalRef: (u, r) => {
      const x = refEval(u, r);
      return x.deciding === 'read-write-paths-system' ? { ...x, deciding: 'read-write-paths-app' } : x;
    },
  }));
  record('参考求值器把 allowlist 之外的系统调用也放行 → 语义向量报红', () => checkVectors({
    evalRef: (u, r) => {
      const x = refEval(u, r);
      return x.deciding === 'syscall-filter-allowlist' && !x.allowed ? { ...x, allowed: true } : x;
    },
  }));
  record('参考求值器把 shared-tmp 的 isolated 写成 true → 语义向量报红', () => checkVectors({
    evalRef: (u, r) => {
      const x = refEval(u, r);
      return x.deciding === 'shared-tmp' ? { ...x, isolated: true } : x;
    },
  }));

  // ── 求值网格：参考渲染器 / 指令计数改坏 ─────────────────────
  record('参考渲染器去掉 privilege 的 + 前缀 → 求值网格报红', () => checkEvaluator({
    policies: GRID_POLICIES.filter((p) => refEff(p, 'execPrefix') === 'privilege').slice(0, 12),
    renderRef: (p) => {
      const u = refRender(p);
      return u.execPrefix === 'privilege' ? { ...u, execPrefix: 'none', execStart: EXEC_PLAIN } : u;
    },
  }));
  record('参考渲染器把 readWritePaths=system 的 /etc /usr 去掉 → 求值网格报红', () => checkEvaluator({
    policies: GRID_POLICIES.filter((p) => refEff(p, 'readWritePaths') === 'system').slice(0, 12),
    renderRef: (p) => {
      const u = refRender(p);
      return refEff(p, 'readWritePaths') === 'system' ? { ...u, readWritePaths: [...REF_APP_PATHS] } : u;
    },
  }));
  record('参考渲染器把 NoNewPrivileges 布尔写反 → 求值网格报红', () => checkEvaluator({
    policies: GRID_POLICIES.filter((p) => refEff(p, 'noNewPrivileges') === 'disabled').slice(0, 12),
    renderRef: (p) => {
      const u = refRender(p);
      return { ...u, noNewPrivileges: !u.noNewPrivileges };
    },
  }));
  record('参考渲染器把 dangerous 边界集缩成 safe → 求值网格报红', () => checkEvaluator({
    policies: GRID_POLICIES.filter((p) => refEff(p, 'boundingSet') === 'dangerous').slice(0, 12),
    renderRef: (p) => {
      const u = refRender(p);
      return { ...u, capabilityBoundingSet: [...REF_SAFE_CAPS] };
    },
  }));
  record('参考渲染器把 allowlist 渲染成 denylist → 求值网格报红', () => checkEvaluator({
    policies: GRID_POLICIES.filter((p) => refEff(p, 'systemCallFilter') === 'allowlist').slice(0, 12),
    renderRef: (p) => {
      const u = refRender(p);
      return { ...u, systemCallFilter: 'denylist' };
    },
  }));
  record('参考渲染器把 ProtectSystem=full 渲染成 strict → 求值网格报红', () => checkEvaluator({
    policies: GRID_POLICIES.filter((p) => refEff(p, 'protectSystem') === 'full').slice(0, 12),
    renderRef: (p) => {
      const u = refRender(p);
      return { ...u, protectSystem: 'strict' };
    },
  }));
  record('renderedDirectiveCount 多 1 → 求值网格报红', () => checkEvaluator({
    policies: GRID_POLICIES.slice(0, 4),
    countImpl: (u) => renderedDirectiveCount(u) + 1,
  }));

  // ── 见证复核：参考复位 / 机制谓词 / 渲染 / 求值 / 义务 / 结论改坏 ──
  record('复位函数不生效 → 见证复核报红', () => checkWitnesses({ reset: (p) => p }));
  record('参考机制谓词恒 false（造不出任何见证） → 见证复核报红', () => checkWitnesses({
    mechanism: () => false,
  }));
  record('参考机制谓词只保留 SY102 → 见证复核报红', () => checkWitnesses({
    mechanism: (probe, res) => (probe.code === 'SY102' ? probe.mech(res) : false),
  }));
  record('参考渲染器把 execPrefix 恒按 none 渲染 → 见证复核报红', () => checkWitnesses({
    render: (p) => refRender(refSetDial(p, 'execPrefix', 'none')),
  }));
  record('参考求值器在见证里恒 allowed=false → 见证复核报红', () => checkWitnesses({
    invoke: (u, r) => ({ ...refEval(u, r), allowed: false }),
  }));
  record('参考义务推导漏掉 OPAQUE-* → 见证复核报红', () => checkWitnesses({
    obligations: (p) => refObligations(p).filter((o) => !o.id.startsWith('OPAQUE-')),
  }));
  record('参考结论推导把 unproven 当 sound → 见证复核报红', () => checkWitnesses({
    verdictOf: (codes) => {
      const v = refVerdict(codes);
      return v === 'unproven' ? 'sound' : v;
    },
  }));

  // ── 网格不变量：参考义务推导 / 审计结果改坏 ─────────────────
  record('参考义务推导把 P-PROTECT-SYSTEM 恒判 sound → 网格不变量报红', () => checkInvariant({
    policies: GRID_POLICIES.filter((p) => ['full', 'no'].includes(refEff(p, 'protectSystem'))).slice(0, 6),
    obligationsOf: (p) => refObligations(p).map((o) => (o.id === 'P-PROTECT-SYSTEM' ? { ...o, status: 'sound' } : o)),
  }));
  record('审计结果塞入 SY112 → 网格不变量报红', () => {
    const target = GRID_POLICIES[0];
    const r = auditPolicy(target);
    const fake = {
      ...r,
      findings: [...r.findings, {
        code: 'SY112', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction',
        subject: 'crosscheck', message: 'x',
      }],
    };
    return { problems: invariantViolations(fake, target) };
  });
  record('审计结果塞入多余的 SY111 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refOpaque(p).length === 0) ?? GRID_POLICIES[0];
    const r = auditPolicy(target);
    const fake = {
      ...r,
      findings: [...r.findings, {
        code: 'SY111', layer: 'meta', severity: 'unproven', title: 'opaque-dial',
        subject: 'policy', message: 'x',
      }],
    };
    return { problems: invariantViolations(fake, target) };
  });
  record('审计结论强改 sound → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).codes.length > 0) ?? GRID_POLICIES[0];
    const r = auditPolicy(target);
    return { problems: invariantViolations({ ...r, verdict: 'sound' }, target) };
  });
  record('审计发现删一条 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).codes.length > 0);
    const r = auditPolicy(target);
    return { problems: invariantViolations({ ...r, findings: r.findings.slice(1) }, target) };
  });
  record('审计见证 directivesTotal 改错 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).witnesses.length > 0);
    const r = auditPolicy(target);
    const fake = {
      ...r,
      findings: r.findings.map((x) => (x.witness ? { ...x, witness: { ...x.witness, directivesTotal: x.witness.directivesTotal + 1 } } : x)),
    };
    return { problems: invariantViolations(fake, target) };
  });
  record('审计见证 config 改错 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).witnesses.length > 0);
    const r = auditPolicy(target);
    const fake = {
      ...r,
      findings: r.findings.map((x) => (x.witness ? { ...x, witness: { ...x.witness, config: { ...x.witness.config, user: 'broken' } } } : x)),
    };
    return { problems: invariantViolations(fake, target) };
  });
  record('审计 opaqueDials 清空 → 网格不变量报红', () => {
    const target = ALL_POLICIES.find((p) => refOpaque(p).length > 0);
    const r = auditPolicy(target);
    return { problems: invariantViolations({ ...r, opaqueDials: [] }, target) };
  });
  record('审计义务状态翻转 → 网格不变量报红', () => {
    const target = GRID_POLICIES[0];
    const r = auditPolicy(target);
    const fake = {
      ...r,
      proof: {
        ...r.proof,
        obligations: r.proof.obligations.map((o, i) => (i === 0 ? { ...o, status: o.status === 'sound' ? 'unsound' : 'sound' } : o)),
      },
    };
    return { problems: invariantViolations(fake, target) };
  });
  record('审计见证删除一条 → 网格不变量报红', () => {
    const target = GRID_POLICIES.find((p) => refExpected(p).witnesses.length > 0);
    const r = auditPolicy(target);
    return { problems: invariantViolations({ ...r, witnesses: r.witnesses.slice(1) }, target) };
  });
  return rows;
}

// ════════════════════════════════════════════════════════════════════
// 主流程
// ════════════════════════════════════════════════════════════════════
const vec = checkVectors();
const grid = checkEvaluator();
const wit = checkWitnesses();
const inv = checkInvariant();
const ctrl = controlledExperiments();
const ctrlProblems = ctrl.filter((c) => !c.caught).map((c) => `受控实验「${c.name}」未被对账器抓住（problems=${c.n}）`);
const ctrlSilent = ctrl.filter((c) => c.caught && !c.msg).map((c) => `受控实验「${c.name}」没有给出原因`);
const problems = [...vec.problems, ...grid.problems, ...wit.problems, ...inv.problems, ...ctrlProblems, ...ctrlSilent];
const ctrlOk = ctrl.filter((c) => c.caught).length;

if (problems.length === 0) {
  console.log(`语义向量 ${vec.checked}/${VECTORS.length}（非法请求 ${INVALID_VECTORS.length} + 非法 unit ${INVALID_UNIT_VECTORS.length} 全部被拒）· 求值网格 ${GRID_POLICIES.length} 策略 × ${grid.queries} 个请求 = ${grid.cells} 格逐字段一致（渲染清单 ${grid.rendered} 份一致）· 夹具 ${wit.fixtures} 份：结构证明义务 ${wit.obCount} 份独立重算一致、见证 ${wit.witnessCount} 条参考重放 + 机制谓词 + 受控归因全部成立 · 网格不变量 ${inv.checked} 份策略（${GRID_POLICIES.length} 非 opaque + ${OPAQUE_POLICIES.length} opaque）无 SY112 · 受控实验 ${ctrlOk}/${ctrl.length} 项全部报红`);
  console.log('退出码 0');
  process.exitCode = 0;
} else {
  for (const p of problems.slice(0, 30)) console.log(`问题 ${p}`);
  if (problems.length > 30) console.log(`…… 另有 ${problems.length - 30} 条`);
  console.log(`问题 ${problems.length} 条`);
  console.log('退出码 1');
  process.exitCode = 1;
}
