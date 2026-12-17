// 纯叶子模块：systemd 单元硬化领域原语。零内部 import。
//
// 语义依据 systemd.exec 的 [Service] 硬化指令模型（参考渲染器把 dial 落地成这些指令，求值器按这些指令求值）：
//   · ExecStart= 前缀 `+`：进程以完整权限运行，User= / Group= / CapabilityBoundingSet= / ProtectSystem=
//     等沙箱指令对该命令行不生效（绕过全部沙箱层）；
//   · User= / DynamicUser=：服务以 uid 0（root）、固定非 root 用户（acme）或动态用户运行；
//   · NoNewPrivileges=yes：禁止通过 setuid / file capabilities 提权（execve 不增加权限）；
//   · ProtectSystem=strict：整个文件系统只读（/dev /proc /sys 除外），可写路径必须显式写进 ReadWritePaths=；
//     full：/usr /boot /efi /etc 只读，其余（/opt /var /srv …）仍可写；no：不保护；
//   · ProtectHome=yes：/home /root /run/user 被隐藏（空目录覆盖，读写都不行）；
//   · PrivateTmp=yes：/tmp 与 /var/tmp 挂服务私有 tmpfs，与宿主机其它服务隔离；
//   · ReadWritePaths=：显式放开写权限（优先于 ProtectSystem，/etc /usr 这类系统路径也会被放开）；
//   · CapabilityBoundingSet=：能力边界集；只含 CAP_NET_BIND_SERVICE 为安全，含 CAP_SYS_ADMIN 等为危险；
//   · RestrictNamespaces=yes：禁止 unshare / clone 创建新命名空间；
//   · SystemCallFilter=@system-service：白名单（不在名单里的系统调用被 EPERM 拒绝）；
//     SystemCallFilter=~@mount @debug @raw-io：黑名单（只拒这三组，@reboot 等仍可调用）；不配置：全放行。
export const REQUEST_KINDS = ['exec-start', 'setuid-exec', 'capability', 'file', 'tmp-write', 'namespace', 'syscall'];
export const FILE_OPS = ['read', 'write'];
export const USER_MODES = ['dynamic', 'nonroot', 'root'];
export const PROTECT_SYSTEM_MODES = ['strict', 'full', 'no'];
export const SYSTEM_CALL_FILTER_MODES = ['allowlist', 'denylist', 'none'];
export const EXEC_PREFIX_MODES = ['none', 'privilege'];
export const NAMESPACE_FLAGS = ['CLONE_NEWUSER', 'CLONE_NEWNS', 'CLONE_NEWNET', 'CLONE_NEWPID'];

export const SAFE_CAPABILITIES = ['CAP_NET_BIND_SERVICE'];
export const DANGEROUS_CAPABILITIES = [
  'CAP_SYS_ADMIN', 'CAP_NET_ADMIN', 'CAP_SYS_PTRACE', 'CAP_DAC_READ_SEARCH', 'CAP_SYS_MODULE', 'CAP_SETUID',
];
export const CAPABILITIES = [...SAFE_CAPABILITIES, ...DANGEROUS_CAPABILITIES];

export const SYSCALL_GROUPS = ['@system-service', '@mount', '@debug', '@raw-io', '@reboot'];
export const SYSCALL_ALLOW_GROUP = '@system-service';
export const SYSCALL_DENY_GROUPS = ['@mount', '@debug', '@raw-io'];

export const HOME_PREFIXES = ['/home/', '/root/', '/run/user/'];
export const PRIVILEGED_READS = ['/etc/shadow', '/etc/gshadow'];
export const APP_WRITE_PATHS = ['/var/lib/acme', '/var/log/acme'];
export const SYSTEM_WRITE_PATHS = ['/etc', '/usr'];
export const PROTECT_FULL_READONLY = ['/usr', '/boot', '/efi', '/etc'];
export const TMP_PREFIXES = ['/tmp/', '/var/tmp/'];

export const SERVICE_NAME_PATTERN = /^[a-z][a-z0-9-]{0,31}\.service$/;
export const SYSCALL_NAME_PATTERN = /^[a-z][a-z0-9_]*$/;
export const MAX_PATH_LENGTH = 255;

export const UNIT_NAME = 'acme-app.service';
export const UNIT_DESCRIPTION = 'Acme App';
export const EXEC_PATH = '/usr/bin/acme-app';
export const EXEC_ARGS = ['--config', '/etc/acme/acme.conf'];
export const EXEC_PREFIX = '+';
export const SERVICE_USER = 'acme';
export const SERVICE_GROUP = 'acme';
export const DYNAMIC_UID = 'dynamic';
export const ROOT_UID = 'root';

export const OP_LABELS = { read: '读', write: '写' };

export function isPlainObject(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function isNonEmptyString(v) {
  return typeof v === 'string' && v.length > 0;
}

export function isBool(v) {
  return typeof v === 'boolean';
}

export function isServiceName(v) {
  return typeof v === 'string' && SERVICE_NAME_PATTERN.test(v);
}

export function isUserMode(v) {
  return USER_MODES.includes(v);
}

export function isProtectSystemMode(v) {
  return PROTECT_SYSTEM_MODES.includes(v);
}

export function isSystemCallFilterMode(v) {
  return SYSTEM_CALL_FILTER_MODES.includes(v);
}

export function isExecPrefixMode(v) {
  return EXEC_PREFIX_MODES.includes(v);
}

export function isFileOp(v) {
  return FILE_OPS.includes(v);
}

export function isRequestKind(v) {
  return REQUEST_KINDS.includes(v);
}

export function isCapability(v) {
  return CAPABILITIES.includes(v);
}

export function isDangerousCapability(v) {
  return DANGEROUS_CAPABILITIES.includes(v);
}

export function isSyscallGroup(v) {
  return SYSCALL_GROUPS.includes(v);
}

export function isNamespaceFlag(v) {
  return NAMESPACE_FLAGS.includes(v);
}

export function isPath(v) {
  return typeof v === 'string' && v.length > 0 && v.length <= MAX_PATH_LENGTH && v.startsWith('/') && !/\s/.test(v);
}

export function isSyscallName(v) {
  return typeof v === 'string' && SYSCALL_NAME_PATTERN.test(v);
}

// 路径是否位于某个目录前缀之下（含目录本身）。
export function pathUnder(path, prefix) {
  const base = prefix.endsWith('/') ? prefix.slice(0, -1) : prefix;
  return path === base || path.startsWith(`${base}/`);
}

export function isHomePath(path) {
  return HOME_PREFIXES.some((p) => pathUnder(path, p));
}

export function isTmpPath(path) {
  return TMP_PREFIXES.some((p) => pathUnder(path, p));
}

export function isPrivilegedRead(path) {
  return PRIVILEGED_READS.includes(path);
}

export function isAppWritePath(path) {
  return APP_WRITE_PATHS.some((p) => pathUnder(path, p));
}

export function isSystemWritePath(path) {
  return SYSTEM_WRITE_PATHS.some((p) => pathUnder(path, p));
}

export function isProtectFullReadonly(path) {
  return PROTECT_FULL_READONLY.some((p) => pathUnder(path, p));
}

// ExecStart= 的前缀：`+` → privilege（完整权限运行，绕过沙箱），否则 none。
export function execPrefixOf(execStart) {
  return typeof execStart === 'string' && execStart.startsWith(EXEC_PREFIX) ? 'privilege' : 'none';
}

export function describeRequest(req) {
  if (req.kind === 'exec-start') return '启动 ExecStart';
  if (req.kind === 'setuid-exec') return `执行 setuid 程序 ${req.path}`;
  if (req.kind === 'capability') return `申请 capability ${req.capability}`;
  if (req.kind === 'file') return `${OP_LABELS[req.op]} ${req.path}`;
  if (req.kind === 'tmp-write') return `写 ${req.path}`;
  if (req.kind === 'namespace') return `创建命名空间（${req.flag}）`;
  if (req.kind === 'syscall') return `调用系统调用 ${req.name}（${req.group}）`;
  return req.kind;
}
