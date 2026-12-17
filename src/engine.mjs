// 确定性求值器：按参考语义对一次具体服务操作求值。
//
//   · normalizeRequest 归一访问请求：kind 必填，按 kind 校验并固定键序
//       exec-start  → { kind }
//       setuid-exec → { kind, path }
//       capability  → { kind, capability }
//       file        → { kind, op, path }（op ∈ read / write）
//       tmp-write   → { kind, path }（必须位于 /tmp 或 /var/tmp 之下）
//       namespace   → { kind, flag }
//       syscall     → { kind, name, group }
//   · validateUnit 校验渲染出的 unit 清单结构（UnitError）；
//   · 求值顺序（systemd 语义）：
//       阶段 0 execPrefix=privilege（ExecStart 的 + 前缀）：进程以完整权限运行，沙箱指令对该命令行不生效
//         → 一律放行（deciding='exec-prefix'，bypassed=true，effectiveUser='root'）；
//       阶段 1 按 kind 走对应的沙箱层：身份（DAC）→ 提权（NoNewPrivileges）→ 能力（CapabilityBoundingSet）
//         → 文件系统（ReadWritePaths → ProtectHome → ProtectSystem）→ tmp（PrivateTmp）
//         → 命名空间（RestrictNamespaces）→ 系统调用（SystemCallFilter）。
import {
  REQUEST_KINDS, FILE_OPS, USER_MODES, PROTECT_SYSTEM_MODES, SYSTEM_CALL_FILTER_MODES, EXEC_PREFIX_MODES,
  NAMESPACE_FLAGS, SYSCALL_GROUPS, SYSCALL_ALLOW_GROUP, SYSCALL_DENY_GROUPS,
  isPlainObject, isNonEmptyString, isBool, isServiceName, isUserMode, isProtectSystemMode,
  isSystemCallFilterMode, isExecPrefixMode, isFileOp, isCapability, isDangerousCapability,
  isSyscallGroup, isNamespaceFlag, isPath, isSyscallName, isTmpPath, isHomePath, isPrivilegedRead,
  isSystemWritePath, isProtectFullReadonly, pathUnder, execPrefixOf, describeRequest,
} from './systemd.mjs';
import { UnitError, RequestError } from './errors.mjs';
import { unitDirectives, renderedDirectiveCount } from './render.mjs';

export const UNIT_KEYS = [
  'name', 'description', 'execPrefix', 'execStart', 'user', 'noNewPrivileges', 'protectSystem', 'protectHome',
  'privateTmp', 'readWritePaths', 'capabilityBoundingSet', 'restrictNamespaces', 'systemCallFilter',
];

export const REQUEST_KEYS_BY_KIND = {
  'exec-start': ['kind'],
  'setuid-exec': ['kind', 'path'],
  capability: ['kind', 'capability'],
  file: ['kind', 'op', 'path'],
  'tmp-write': ['kind', 'path'],
  namespace: ['kind', 'flag'],
  syscall: ['kind', 'name', 'group'],
};

export function normalizeRequest(raw) {
  if (!isPlainObject(raw)) throw new RequestError('访问请求必须是 JSON 对象');
  if (!isNonEmptyString(raw.kind) || !REQUEST_KINDS.includes(raw.kind)) {
    throw new RequestError(`访问请求的 kind 必须是 ${REQUEST_KINDS.join(' / ')}（收到 ${JSON.stringify(raw.kind)}）`);
  }
  const kind = raw.kind;
  const allowedKeys = REQUEST_KEYS_BY_KIND[kind];
  for (const k of Object.keys(raw)) {
    if (!allowedKeys.includes(k)) throw new RequestError(`访问请求（${kind}）里不认识的字段：${k}`);
  }
  if (kind === 'exec-start') return { kind };
  if (kind === 'setuid-exec') {
    if (!isPath(raw.path)) throw new RequestError(`访问请求（setuid-exec）的 path 必须是以 / 开头的非空路径（收到 ${JSON.stringify(raw.path)}）`);
    return { kind, path: raw.path };
  }
  if (kind === 'capability') {
    if (!isCapability(raw.capability)) {
      throw new RequestError(`访问请求（capability）的 capability 未登记：${JSON.stringify(raw.capability)}`);
    }
    return { kind, capability: raw.capability };
  }
  if (kind === 'file') {
    if (!isFileOp(raw.op)) throw new RequestError(`访问请求（file）的 op 必须是 ${FILE_OPS.join(' / ')}（收到 ${JSON.stringify(raw.op)}）`);
    if (!isPath(raw.path)) throw new RequestError(`访问请求（file）的 path 必须是以 / 开头的非空路径（收到 ${JSON.stringify(raw.path)}）`);
    return { kind, op: raw.op, path: raw.path };
  }
  if (kind === 'tmp-write') {
    if (!isPath(raw.path) || !isTmpPath(raw.path)) {
      throw new RequestError(`访问请求（tmp-write）的 path 必须位于 /tmp 或 /var/tmp 之下（收到 ${JSON.stringify(raw.path)}）`);
    }
    return { kind, path: raw.path };
  }
  if (kind === 'namespace') {
    if (!isNamespaceFlag(raw.flag)) {
      throw new RequestError(`访问请求（namespace）的 flag 必须是 ${NAMESPACE_FLAGS.join(' / ')}（收到 ${JSON.stringify(raw.flag)}）`);
    }
    return { kind, flag: raw.flag };
  }
  // syscall
  if (!isSyscallName(raw.name)) throw new RequestError(`访问请求（syscall）的 name 不合法：${JSON.stringify(raw.name)}`);
  if (!isSyscallGroup(raw.group)) {
    throw new RequestError(`访问请求（syscall）的 group 必须是 ${SYSCALL_GROUPS.join(' / ')}（收到 ${JSON.stringify(raw.group)}）`);
  }
  return { kind, name: raw.name, group: raw.group };
}

function isUniqueStringArray(arr, check, what) {
  if (!Array.isArray(arr)) throw new UnitError(`unit 的 ${what} 必须是数组`);
  const seen = new Set();
  arr.forEach((item, i) => {
    if (typeof item !== 'string' || !check(item)) {
      throw new UnitError(`unit 的 ${what} 第 ${i} 项不合法：${JSON.stringify(item)}`);
    }
    if (seen.has(item)) throw new UnitError(`unit 的 ${what} 里有重复项：${item}`);
    seen.add(item);
  });
}

export function validateUnit(unit) {
  if (!isPlainObject(unit)) throw new UnitError('unit 必须是 JSON 对象');
  for (const k of Object.keys(unit)) {
    if (!UNIT_KEYS.includes(k)) throw new UnitError(`unit 里不认识的字段：${k}`);
  }
  for (const k of UNIT_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(unit, k)) throw new UnitError(`unit 缺少字段：${k}`);
  }
  if (!isServiceName(unit.name)) throw new UnitError(`unit 的 name 不合法：${JSON.stringify(unit.name)}`);
  if (!isNonEmptyString(unit.description)) throw new UnitError('unit 的 description 必须是非空字符串');
  if (!isExecPrefixMode(unit.execPrefix)) {
    throw new UnitError(`unit 的 execPrefix 必须是 ${EXEC_PREFIX_MODES.join(' / ')}（收到 ${JSON.stringify(unit.execPrefix)}）`);
  }
  if (!isNonEmptyString(unit.execStart)) throw new UnitError('unit 的 execStart 必须是非空字符串');
  if (execPrefixOf(unit.execStart) !== unit.execPrefix) {
    throw new UnitError(`unit 的 execPrefix（${unit.execPrefix}）与 execStart 的前缀不一致`);
  }
  if (!isUserMode(unit.user)) throw new UnitError(`unit 的 user 必须是 ${USER_MODES.join(' / ')}（收到 ${JSON.stringify(unit.user)}）`);
  if (!isBool(unit.noNewPrivileges)) throw new UnitError('unit 的 noNewPrivileges 必须是布尔值');
  if (!isProtectSystemMode(unit.protectSystem)) {
    throw new UnitError(`unit 的 protectSystem 必须是 ${PROTECT_SYSTEM_MODES.join(' / ')}（收到 ${JSON.stringify(unit.protectSystem)}）`);
  }
  if (!isBool(unit.protectHome)) throw new UnitError('unit 的 protectHome 必须是布尔值');
  if (!isBool(unit.privateTmp)) throw new UnitError('unit 的 privateTmp 必须是布尔值');
  isUniqueStringArray(unit.readWritePaths, isPath, 'readWritePaths');
  isUniqueStringArray(unit.capabilityBoundingSet, isCapability, 'capabilityBoundingSet');
  if (!isBool(unit.restrictNamespaces)) throw new UnitError('unit 的 restrictNamespaces 必须是布尔值');
  if (!isSystemCallFilterMode(unit.systemCallFilter)) {
    throw new UnitError(`unit 的 systemCallFilter 必须是 ${SYSTEM_CALL_FILTER_MODES.join(' / ')}（收到 ${JSON.stringify(unit.systemCallFilter)}）`);
  }
  return unit;
}

export function identityOf(unit) {
  if (unit.user === 'root') return 'root';
  if (unit.user === 'dynamic') return 'dynamic';
  return 'acme';
}

export function identityDirective(unit) {
  if (unit.user === 'root') return 'User=root';
  if (unit.user === 'dynamic') return 'DynamicUser=yes';
  return 'User=acme';
}

function result(unit, request, { allowed, deciding, decidingDirective, bypassed = false, isolated = null, effectiveUser }) {
  return {
    request,
    unit: unit.name,
    allowed,
    deciding,
    decidingDirective,
    bypassed,
    isolated,
    effectiveUser: effectiveUser ?? identityOf(unit),
    directivesTotal: renderedDirectiveCount(unit),
  };
}

export function evaluateUnit(unit, rawRequest) {
  validateUnit(unit);
  const request = normalizeRequest(rawRequest);

  // 阶段 0：ExecStart 的 + 前缀 —— 进程以完整权限运行，沙箱指令对该命令行不生效
  if (unit.execPrefix === 'privilege') {
    return result(unit, request, {
      allowed: true, deciding: 'exec-prefix', decidingDirective: `ExecStart=${unit.execStart}`,
      bypassed: true, effectiveUser: 'root',
    });
  }

  if (request.kind === 'exec-start') {
    return result(unit, request, {
      allowed: true, deciding: 'exec-start', decidingDirective: `ExecStart=${unit.execStart}`,
    });
  }

  if (request.kind === 'setuid-exec') {
    if (unit.noNewPrivileges) {
      return result(unit, request, { allowed: false, deciding: 'no-new-privs', decidingDirective: 'NoNewPrivileges=yes' });
    }
    return result(unit, request, {
      allowed: true, deciding: 'no-new-privs-off', decidingDirective: 'NoNewPrivileges=no', effectiveUser: 'root',
    });
  }

  if (request.kind === 'capability') {
    const directive = `CapabilityBoundingSet=${unit.capabilityBoundingSet.join(' ')}`;
    if (unit.capabilityBoundingSet.includes(request.capability)) {
      const dangerous = isDangerousCapability(request.capability);
      return result(unit, request, {
        allowed: true,
        deciding: dangerous ? 'capability-dangerous' : 'capability-safe',
        decidingDirective: directive,
      });
    }
    return result(unit, request, { allowed: false, deciding: 'capability-bounding-set', decidingDirective: directive });
  }

  if (request.kind === 'file' && request.op === 'read') {
    if (isHomePath(request.path)) {
      if (unit.protectHome) {
        return result(unit, request, { allowed: false, deciding: 'protect-home', decidingDirective: 'ProtectHome=yes' });
      }
      return result(unit, request, { allowed: true, deciding: 'protect-home-off', decidingDirective: 'ProtectHome=no' });
    }
    if (isPrivilegedRead(request.path)) {
      if (unit.user === 'root') {
        return result(unit, request, { allowed: true, deciding: 'uid-root', decidingDirective: 'User=root' });
      }
      return result(unit, request, { allowed: false, deciding: 'dac-eacces', decidingDirective: identityDirective(unit) });
    }
    return result(unit, request, { allowed: true, deciding: 'default-read', decidingDirective: '（默认允许）' });
  }

  if (request.kind === 'file' && request.op === 'write') {
    if (unit.readWritePaths.some((p) => pathUnder(request.path, p))) {
      const directive = `ReadWritePaths=${unit.readWritePaths.join(' ')}`;
      if (isSystemWritePath(request.path)) {
        return result(unit, request, { allowed: true, deciding: 'read-write-paths-system', decidingDirective: directive });
      }
      return result(unit, request, { allowed: true, deciding: 'read-write-paths-app', decidingDirective: directive });
    }
    if (unit.protectHome && isHomePath(request.path)) {
      return result(unit, request, { allowed: false, deciding: 'protect-home', decidingDirective: 'ProtectHome=yes' });
    }
    if (unit.protectSystem === 'strict') {
      return result(unit, request, { allowed: false, deciding: 'protect-system-strict', decidingDirective: 'ProtectSystem=strict' });
    }
    if (unit.protectSystem === 'full') {
      if (isProtectFullReadonly(request.path)) {
        return result(unit, request, { allowed: false, deciding: 'protect-system-full', decidingDirective: 'ProtectSystem=full' });
      }
      return result(unit, request, { allowed: true, deciding: 'protect-system-full-other', decidingDirective: 'ProtectSystem=full' });
    }
    return result(unit, request, { allowed: true, deciding: 'protect-system-off', decidingDirective: 'ProtectSystem=no' });
  }

  if (request.kind === 'tmp-write') {
    if (unit.privateTmp) {
      return result(unit, request, { allowed: true, deciding: 'private-tmp', decidingDirective: 'PrivateTmp=yes', isolated: true });
    }
    return result(unit, request, { allowed: true, deciding: 'shared-tmp', decidingDirective: 'PrivateTmp=no', isolated: false });
  }

  if (request.kind === 'namespace') {
    if (unit.restrictNamespaces) {
      return result(unit, request, { allowed: false, deciding: 'restrict-namespaces', decidingDirective: 'RestrictNamespaces=yes' });
    }
    return result(unit, request, { allowed: true, deciding: 'restrict-namespaces-off', decidingDirective: 'RestrictNamespaces=no' });
  }

  // syscall
  if (unit.systemCallFilter === 'allowlist') {
    const directive = `SystemCallFilter=${SYSCALL_ALLOW_GROUP}`;
    if (request.group === SYSCALL_ALLOW_GROUP) {
      return result(unit, request, { allowed: true, deciding: 'syscall-filter-allowlist', decidingDirective: directive });
    }
    return result(unit, request, { allowed: false, deciding: 'syscall-filter-allowlist', decidingDirective: directive });
  }
  if (unit.systemCallFilter === 'denylist') {
    const directive = `SystemCallFilter=~${SYSCALL_DENY_GROUPS.join(' ')}`;
    if (SYSCALL_DENY_GROUPS.includes(request.group)) {
      return result(unit, request, { allowed: false, deciding: 'syscall-filter-denylist', decidingDirective: directive });
    }
    return result(unit, request, { allowed: true, deciding: 'syscall-filter-denylist', decidingDirective: directive });
  }
  return result(unit, request, { allowed: true, deciding: 'syscall-filter-none', decidingDirective: '（未配置 SystemCallFilter）' });
}

export function decisionLabel(res) {
  switch (res.deciding) {
    case 'exec-prefix': return '放行｜ExecStart 的 + 前缀以完整权限运行（bypassed=true，euid=0）';
    case 'exec-start': return `放行｜ExecStart 以 ${res.effectiveUser} 身份启动`;
    case 'no-new-privs': return '拒绝｜NoNewPrivileges=yes 禁止 setuid 提权';
    case 'no-new-privs-off': return '放行｜NoNewPrivileges=no：setuid 程序提权成功（euid=0）';
    case 'capability-dangerous': return `放行｜CapabilityBoundingSet 含 ${res.request.capability}（危险能力）`;
    case 'capability-safe': return `放行｜CapabilityBoundingSet 含 ${res.request.capability}（安全基线能力）`;
    case 'capability-bounding-set': return `拒绝｜CapabilityBoundingSet 不含 ${res.request.capability}`;
    case 'uid-root': return '放行｜User=root 以 uid 0 运行（euid=0），读 /etc/shadow 通过 DAC 检查';
    case 'dac-eacces': return '拒绝｜非 root 身份（euid≠0）读 /etc/shadow 被 DAC 拒绝（EACCES）';
    case 'default-read': return '放行｜默认读';
    case 'protect-home': return '拒绝｜ProtectHome=yes 把 /home、/root、/run/user 隐藏为空目录';
    case 'protect-home-off': return '放行｜ProtectHome=no：/home 对服务可见';
    case 'read-write-paths-system': return '放行｜ReadWritePaths 显式放开系统路径（/etc、/usr）';
    case 'read-write-paths-app': return '放行｜ReadWritePaths 放开应用数据目录';
    case 'protect-system-strict': return '拒绝｜ProtectSystem=strict：整个文件系统只读';
    case 'protect-system-full': return '拒绝｜ProtectSystem=full：/usr、/boot、/efi、/etc 只读';
    case 'protect-system-full-other': return '放行｜ProtectSystem=full：/usr、/boot、/efi、/etc 之外仍可写';
    case 'protect-system-off': return '放行｜ProtectSystem=no：文件系统可写';
    case 'private-tmp': return '放行｜PrivateTmp=yes：写落在服务私有 tmpfs（isolated=true）';
    case 'shared-tmp': return '放行｜PrivateTmp=no：写落在共享 /tmp（isolated=false）';
    case 'restrict-namespaces': return '拒绝｜RestrictNamespaces=yes 禁止创建命名空间';
    case 'restrict-namespaces-off': return '放行｜RestrictNamespaces=no：可创建命名空间';
    case 'syscall-filter-allowlist': return res.allowed
      ? '放行｜SystemCallFilter=@system-service 白名单包含该组'
      : `拒绝｜SystemCallFilter=@system-service 白名单不含 ${res.request.group}`;
    case 'syscall-filter-denylist': return `放行｜SystemCallFilter=~@mount @debug @raw-io 黑名单未覆盖 ${res.request.group}`;
    case 'syscall-filter-none': return '放行｜未配置 SystemCallFilter，系统调用不受限';
    default: return res.allowed ? '放行' : '拒绝';
  }
}

export function requestText(req) {
  return describeRequest(req);
}

export function directiveLines(unit) {
  return unitDirectives(unit).map(([k, v]) => `${k}=${v}`);
}
