// 结构证明：只读 10 个 dial，按结构性判据推导 10 条义务 + 每个 opaque dial 一条 OPAQUE-*。
// 不构造服务操作、不 import 渲染器 / 求值器 / 见证搜索 —— 与见证搜索是两条独立证据路径。
//
// 休眠（dormant）判 sound：
//   · execPrefix=privilege 时 ExecStart 的 + 前缀让进程以完整权限运行，User= / NoNewPrivileges= /
//     ProtectSystem= / CapabilityBoundingSet= / RestrictNamespaces= / SystemCallFilter= 等沙箱指令
//     对该命令行都不生效 —— 除 P-EXEC-NO-PREFIX 外其余义务全部休眠（由 SY103 吸收）。
// opaque：相关 dial 标为 opaque 时义务判 unproven（不是休眠），OPAQUE-* 条目按 DIAL_SPECS 登记顺序排在最前。
import { DEFAULTS, opaqueDials, getDial } from './policy.mjs';
import { combineProofStatuses } from './verdict.mjs';

export const OBLIGATION_SPECS = [
  {
    id: 'P-USER-NOT-ROOT', code: 'SY101',
    claim: '身份：user 不是 root（或 execPrefix=privilege 已由 SY103 吸收），服务不以 uid 0 运行',
    dependsOn: ['user'],
  },
  {
    id: 'P-NO-NEW-PRIVS', code: 'SY102',
    claim: '提权：noNewPrivileges 是 enabled（或 execPrefix=privilege 已由 SY103 吸收），setuid 程序无法提权',
    dependsOn: ['noNewPrivileges'],
  },
  {
    id: 'P-EXEC-NO-PREFIX', code: 'SY103',
    claim: '提权：execPrefix 是 none，ExecStart 不带 + 前缀（不绕过沙箱指令）',
    dependsOn: ['execPrefix'],
  },
  {
    id: 'P-CAPABILITY-SAFE', code: 'SY104',
    claim: '能力：boundingSet 是 safe（或 execPrefix=privilege 已由 SY103 吸收），能力边界集只含 CAP_NET_BIND_SERVICE',
    dependsOn: ['boundingSet'],
  },
  {
    id: 'P-RW-PATHS-BOUNDED', code: 'SY105',
    claim: '文件系统：readWritePaths 不是 system（或 execPrefix=privilege 已由 SY103 吸收），ReadWritePaths 不放开 /etc、/usr 等系统路径',
    dependsOn: ['readWritePaths'],
  },
  {
    id: 'P-PROTECT-SYSTEM', code: 'SY106',
    claim: '文件系统：protectSystem 是 strict（或 execPrefix=privilege 已由 SY103 吸收），整个文件系统只读（除 ReadWritePaths 显式放开）',
    dependsOn: ['protectSystem'],
  },
  {
    id: 'P-PROTECT-HOME', code: 'SY107',
    claim: '文件系统：protectHome 是 yes（或 execPrefix=privilege 已由 SY103 吸收），/home、/root、/run/user 被隐藏',
    dependsOn: ['protectHome'],
  },
  {
    id: 'P-PRIVATE-TMP', code: 'SY108',
    claim: '文件系统：privateTmp 是 enabled（或 execPrefix=privilege 已由 SY103 吸收），/tmp 与 /var/tmp 是服务私有 tmpfs',
    dependsOn: ['privateTmp'],
  },
  {
    id: 'P-RESTRICT-NAMESPACES', code: 'SY109',
    claim: '内核面：restrictNamespaces 是 yes（或 execPrefix=privilege 已由 SY103 吸收），禁止创建新命名空间',
    dependsOn: ['restrictNamespaces'],
  },
  {
    id: 'P-SYSCALL-ALLOWLIST', code: 'SY110',
    claim: '内核面：systemCallFilter 是 allowlist（或 execPrefix=privilege 已由 SY103 吸收），@system-service 白名单之外的系统调用被拒绝',
    dependsOn: ['systemCallFilter'],
  },
];

function eff(policy, name) {
  const v = getDial(policy, name);
  return v === 'opaque' ? DEFAULTS[name] : v;
}

function sound(detail) {
  return { status: 'sound', detail };
}

function unsound(detail) {
  return { status: 'unsound', detail };
}

function evaluateObligation(spec, policy) {
  const user = eff(policy, 'user');
  const noNewPrivileges = eff(policy, 'noNewPrivileges');
  const execPrefix = eff(policy, 'execPrefix');
  const boundingSet = eff(policy, 'boundingSet');
  const readWritePaths = eff(policy, 'readWritePaths');
  const protectSystem = eff(policy, 'protectSystem');
  const protectHome = eff(policy, 'protectHome');
  const privateTmp = eff(policy, 'privateTmp');
  const restrictNamespaces = eff(policy, 'restrictNamespaces');
  const systemCallFilter = eff(policy, 'systemCallFilter');
  const privileged = execPrefix === 'privilege';
  const absorbed = 'execPrefix=privilege：ExecStart 的 + 前缀以完整权限运行，该缺口由 SY103 吸收';

  if (spec.id === 'P-EXEC-NO-PREFIX') {
    if (privileged) return unsound('execPrefix=privilege：ExecStart 带 + 前缀，进程以完整权限运行，全部沙箱指令对该命令行不生效');
    return sound('execPrefix=none：ExecStart 不带前缀，沙箱指令生效');
  }
  if (privileged) return sound(absorbed);

  switch (spec.id) {
    case 'P-USER-NOT-ROOT':
      if (user === 'root') return unsound('user=root：渲染出 User=root，服务以 uid 0 运行，读 /etc/shadow 通过 DAC 检查');
      return sound(`user=${user}：服务以非 root 身份运行`);
    case 'P-NO-NEW-PRIVS':
      if (noNewPrivileges === 'disabled') return unsound('noNewPrivileges=disabled：渲染出 NoNewPrivileges=no，setuid 程序可以提权');
      return sound('noNewPrivileges=enabled：NoNewPrivileges=yes，setuid 程序无法提权');
    case 'P-CAPABILITY-SAFE':
      if (boundingSet === 'dangerous') return unsound('boundingSet=dangerous：CapabilityBoundingSet 含 CAP_SYS_ADMIN 等 6 个危险 capability');
      return sound('boundingSet=safe：CapabilityBoundingSet 只含 CAP_NET_BIND_SERVICE');
    case 'P-RW-PATHS-BOUNDED':
      if (readWritePaths === 'system') return unsound('readWritePaths=system：ReadWritePaths 放开 /etc 与 /usr');
      return sound(`readWritePaths=${readWritePaths}：ReadWritePaths 不涉及系统路径`);
    case 'P-PROTECT-SYSTEM':
      if (protectSystem === 'full') return unsound('protectSystem=full：/usr、/boot、/efi、/etc 只读，但 /opt、/var、/srv 仍可写');
      if (protectSystem === 'no') return unsound('protectSystem=no：不保护文件系统，任意路径可写');
      return sound('protectSystem=strict：整个文件系统只读（除 ReadWritePaths 显式放开）');
    case 'P-PROTECT-HOME':
      if (protectHome === 'no') return unsound('protectHome=no：/home、/root、/run/user 对服务可见');
      return sound('protectHome=yes：/home、/root、/run/user 被隐藏');
    case 'P-PRIVATE-TMP':
      if (privateTmp === 'disabled') return unsound('privateTmp=disabled：/tmp 与 /var/tmp 与宿主机其它服务共享');
      return sound('privateTmp=enabled：/tmp 与 /var/tmp 是服务私有 tmpfs');
    case 'P-RESTRICT-NAMESPACES':
      if (restrictNamespaces === 'no') return unsound('restrictNamespaces=no：可以创建新命名空间');
      return sound('restrictNamespaces=yes：禁止创建新命名空间');
    case 'P-SYSCALL-ALLOWLIST':
      if (systemCallFilter === 'denylist') return unsound('systemCallFilter=denylist：~@mount @debug @raw-io 只拒三组，@reboot 的 kexec_load 仍可调用');
      if (systemCallFilter === 'none') return unsound('systemCallFilter=none：未配置 SystemCallFilter，系统调用不受限');
      return sound('systemCallFilter=allowlist：SystemCallFilter=@system-service 白名单之外的系统调用被 EPERM 拒绝');
    default:
      throw new Error(`未登记的结构证明义务：${spec.id}`);
  }
}

export function provePolicy(policy) {
  const opaque = opaqueDials(policy);
  const obligations = [];
  for (const name of opaque) {
    obligations.push({
      id: `OPAQUE-${name}`,
      claim: `dial ${name} 的取值不在模型内（opaque）`,
      status: 'unproven',
      detail: `${name} 标为 opaque：该处行为无法从策略文本判读`,
    });
  }
  for (const spec of OBLIGATION_SPECS) {
    const own = spec.dependsOn[0];
    if (opaque.includes(own)) {
      obligations.push({
        id: spec.id,
        claim: spec.claim,
        status: 'unproven',
        detail: `${own} 标为 opaque：该义务无法证明`,
      });
      continue;
    }
    const r = evaluateObligation(spec, policy);
    obligations.push({ id: spec.id, claim: spec.claim, status: r.status, detail: r.detail });
  }
  return {
    status: combineProofStatuses(obligations.map((o) => o.status)),
    obligations,
    opaqueDials: opaque,
  };
}
