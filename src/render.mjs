// 参考渲染器：把 10 个 dial 落地成确定的 systemd unit 硬化清单（不写文件，只产出规范结构）。
//
// 渲染规则固定（指令序）：
//   · ExecStart：execPrefix=privilege → `+/usr/bin/acme-app --config /etc/acme/acme.conf`；none → 不带前缀；
//   · 身份：user=dynamic → DynamicUser=yes；nonroot → User=acme + Group=acme；root → User=root；
//   · NoNewPrivileges=yes|no；
//   · ProtectSystem=strict|full|no；ProtectHome=yes|no；PrivateTmp=yes|no；
//   · ReadWritePaths：none → 不渲染；app-only → /var/lib/acme /var/log/acme；
//     system → /etc /usr /var/lib/acme /var/log/acme；
//   · CapabilityBoundingSet：safe → CAP_NET_BIND_SERVICE；dangerous → 追加 6 个危险 capability；
//   · RestrictNamespaces=yes|no；
//   · SystemCallFilter：allowlist → @system-service + SystemCallErrorNumber=EPERM；
//     denylist → ~@mount @debug @raw-io；none → 不渲染。
// opaque dial 按默认值渲染。
import {
  UNIT_NAME, UNIT_DESCRIPTION, EXEC_PATH, EXEC_ARGS, EXEC_PREFIX, SERVICE_USER, SERVICE_GROUP,
  SAFE_CAPABILITIES, DANGEROUS_CAPABILITIES, APP_WRITE_PATHS, SYSTEM_WRITE_PATHS,
} from './systemd.mjs';
import { DEFAULTS, OPAQUE, getDial } from './policy.mjs';

export const UNIT_DESCRIPTION_TEXT = UNIT_DESCRIPTION;

function effective(policy, name) {
  const v = getDial(policy, name);
  return v === OPAQUE ? DEFAULTS[name] : v;
}

export function execStartFor(execPrefix) {
  const base = `${EXEC_PATH} ${EXEC_ARGS.join(' ')}`;
  return execPrefix === 'privilege' ? `${EXEC_PREFIX}${base}` : base;
}

export function renderUnit(policy) {
  const user = effective(policy, 'user');
  const noNewPrivileges = effective(policy, 'noNewPrivileges') === 'enabled';
  const protectSystem = effective(policy, 'protectSystem');
  const protectHome = effective(policy, 'protectHome') === 'yes';
  const privateTmp = effective(policy, 'privateTmp') === 'enabled';
  const readWritePathsMode = effective(policy, 'readWritePaths');
  const boundingSet = effective(policy, 'boundingSet');
  const restrictNamespaces = effective(policy, 'restrictNamespaces') === 'yes';
  const systemCallFilter = effective(policy, 'systemCallFilter');
  const execPrefix = effective(policy, 'execPrefix');

  let readWritePaths = [];
  if (readWritePathsMode === 'app-only') readWritePaths = [...APP_WRITE_PATHS];
  else if (readWritePathsMode === 'system') readWritePaths = [...SYSTEM_WRITE_PATHS, ...APP_WRITE_PATHS];

  const capabilityBoundingSet = boundingSet === 'safe'
    ? [...SAFE_CAPABILITIES]
    : [...SAFE_CAPABILITIES, ...DANGEROUS_CAPABILITIES];

  return {
    name: UNIT_NAME,
    description: UNIT_DESCRIPTION_TEXT,
    execPrefix,
    execStart: execStartFor(execPrefix),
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

// 规范指令列表：键序固定，opaque 已按默认值落地。
export function unitDirectives(unit) {
  const out = [];
  out.push(['ExecStart', unit.execStart]);
  if (unit.user === 'dynamic') out.push(['DynamicUser', 'yes']);
  else if (unit.user === 'nonroot') {
    out.push(['User', SERVICE_USER]);
    out.push(['Group', SERVICE_GROUP]);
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

export function renderedDirectiveCount(unit) {
  return unitDirectives(unit).length;
}

// 把规范结构渲染成 systemd unit 文本（仅供展示 / 报告，求值器吃的是结构本身）。
export function unitText(unit) {
  const L = ['[Unit]', `Description=${unit.description}`, '', '[Service]'];
  for (const [key, value] of unitDirectives(unit)) L.push(`${key}=${value}`);
  return L.join('\n');
}
