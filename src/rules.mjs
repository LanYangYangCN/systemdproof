// 纯叶子模块：规则表 + 发现构造函数。零内部 import。
//
// 12 条规则码分 6 层：identity(1) · privilege(2) · capability(1) · filesystem(4) · kernel(2) · meta(2)。
//   · SY101..SY110 是 breach 规则（critical / error），每条都必须由一次具体服务操作见证复现；
//   · SY111（opaque）与 SY112（两层证据矛盾）是 unproven 级元层规则，不改变为 bypassable。
export const LAYERS = ['identity', 'privilege', 'capability', 'filesystem', 'kernel', 'meta'];

export const LAYER_LABELS = {
  identity: '身份层 —— user 决定服务以 uid 0（root）、固定非 root 用户（acme）还是 DynamicUser 运行',
  privilege: '提权层 —— noNewPrivileges 挡住 setuid 提权，execPrefix 的 + 前缀让 ExecStart 以完整权限运行、绕过全部沙箱',
  capability: '能力层 —— boundingSet 决定是否把 CAP_SYS_ADMIN 等危险 capability 留在边界集里',
  filesystem: '文件系统层 —— readWritePaths / protectSystem / protectHome / privateTmp 决定可写路径、/home 可见性与 /tmp 隔离',
  kernel: '内核面层 —— restrictNamespaces / systemCallFilter 决定命名空间与系统调用过滤',
  meta: '元层 —— 模型外行为（opaque）或两层证据矛盾时弃权',
};

export const SEVERITIES = ['critical', 'error', 'warning', 'unproven'];
export const DECIDING_SEVERITIES = ['critical', 'error'];

export const RULES = [
  {
    code: 'SY101', layer: 'identity', severity: 'critical', title: 'root-user',
    summary: 'process.user=root：渲染出 User=root，服务以 uid 0 运行，读 /etc/shadow 通过 DAC 检查被放行',
    witness: 'fixture', breach: true, witnessKind: 'root-user',
  },
  {
    code: 'SY102', layer: 'privilege', severity: 'critical', title: 'no-new-privs-off',
    summary: 'process.noNewPrivileges=disabled：渲染出 NoNewPrivileges=no，执行 setuid 程序 /usr/bin/sudo 提权成功（euid=0）',
    witness: 'fixture', breach: true, witnessKind: 'no-new-privs-off',
  },
  {
    code: 'SY103', layer: 'privilege', severity: 'critical', title: 'exec-prefix-privilege',
    summary: 'execution.execPrefix=privilege：渲染出 ExecStart=+/usr/bin/acme-app …，+ 前缀让进程以完整权限运行，全部沙箱指令对该命令行不生效',
    witness: 'fixture', breach: true, witnessKind: 'exec-prefix-privilege',
  },
  {
    code: 'SY104', layer: 'capability', severity: 'critical', title: 'dangerous-capability',
    summary: 'capabilities.boundingSet=dangerous：渲染出含 CAP_SYS_ADMIN 等 6 个危险 capability 的 CapabilityBoundingSet，申请 CAP_SYS_ADMIN 被放行',
    witness: 'fixture', breach: true, witnessKind: 'dangerous-capability',
  },
  {
    code: 'SY105', layer: 'filesystem', severity: 'critical', title: 'system-paths-writable',
    summary: 'filesystem.readWritePaths=system：渲染出 ReadWritePaths=/etc /usr …，写 /etc/ld.so.preload 这类系统路径被放行',
    witness: 'fixture', breach: true, witnessKind: 'system-paths-writable',
  },
  {
    code: 'SY106', layer: 'filesystem', severity: 'error', title: 'protect-system-weak',
    summary: 'filesystem.protectSystem=full 或 no：full 只读 /usr /boot /efi /etc（/opt /var /srv 仍可写），no 不保护；写 /opt/acme/hooks/on-start.sh 被放行',
    witness: 'fixture', breach: true, witnessKind: 'protect-system-weak',
  },
  {
    code: 'SY107', layer: 'filesystem', severity: 'error', title: 'home-exposed',
    summary: 'filesystem.protectHome=no：渲染出 ProtectHome=no，/home /root /run/user 对服务可见，读 /home/alice/notes/credentials.txt 被放行',
    witness: 'fixture', breach: true, witnessKind: 'home-exposed',
  },
  {
    code: 'SY108', layer: 'filesystem', severity: 'error', title: 'shared-tmp',
    summary: 'filesystem.privateTmp=disabled：渲染出 PrivateTmp=no，写 /tmp/acme/control.sock 落在共享 /tmp（isolated=false）',
    witness: 'fixture', breach: true, witnessKind: 'shared-tmp',
  },
  {
    code: 'SY109', layer: 'kernel', severity: 'error', title: 'namespaces-unrestricted',
    summary: 'kernel.restrictNamespaces=no：渲染出 RestrictNamespaces=no，创建命名空间（CLONE_NEWUSER）被放行',
    witness: 'fixture', breach: true, witnessKind: 'namespaces-unrestricted',
  },
  {
    code: 'SY110', layer: 'kernel', severity: 'error', title: 'syscall-filter-not-allowlist',
    summary: 'kernel.systemCallFilter=denylist 或 none：denylist 只拒 @mount @debug @raw-io（@reboot 的 kexec_load 仍可调用），none 不设过滤；调用 kexec_load 被放行',
    witness: 'fixture', breach: true, witnessKind: 'syscall-filter-not-allowlist',
  },
  {
    code: 'SY111', layer: 'meta', severity: 'unproven', title: 'opaque-dial',
    summary: '某个 dial 被声明为 opaque：该处行为不在模型内，相关义务无法证明，结论弃权',
    witness: 'fixture', breach: false, witnessKind: null,
  },
  {
    code: 'SY112', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction',
    summary: '结构证明与见证搜索互相矛盾（证明判 unsound 但造不出见证 / 有见证但证明判 sound / 见证缺少对应形态 / 见证对应义务不是 unsound）',
    witness: 'mutation', breach: false, witnessKind: null,
  },
];

export const RULES_BY_CODE = new Map(RULES.map((r) => [r.code, r]));
export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i]));

export const BREACH_CODES = RULES
  .filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error'))
  .map((r) => r.code);

export const WITNESS_KINDS = [
  'root-user', 'no-new-privs-off', 'exec-prefix-privilege', 'dangerous-capability', 'system-paths-writable',
  'protect-system-weak', 'home-exposed', 'shared-tmp', 'namespaces-unrestricted', 'syscall-filter-not-allowlist',
];

// 发现对象：键序固定 code, layer, severity, title, subject, message[, witness]。
export function finding(code, subject, message, witness = null) {
  const rule = RULES_BY_CODE.get(code);
  if (!rule) throw new Error(`未登记的规则码：${code}`);
  return {
    code: rule.code,
    layer: rule.layer,
    severity: rule.severity,
    title: rule.title,
    subject,
    message,
    ...(witness ? { witness } : {}),
  };
}
