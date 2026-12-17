// 见证搜索：为每条 breach 规则码构造一条具体服务操作，用参考渲染器把策略落地成 systemd unit 清单，
// 真跑确定性求值器；只在「操作被放行 && 求值观测命中该规则码声称的边界缺口」且「只把根因 dial 改回默认值后
// 该操作不再命中同一机制（受控归因）」时出见证。
import { DIAL_NAMES, DEFAULTS, DIAL_SPECS, getDial, setDial } from './policy.mjs';
import { renderUnit, unitDirectives } from './render.mjs';
import { evaluateUnit, normalizeRequest } from './engine.mjs';
import { describeRequest } from './systemd.mjs';

export const KIND_OF_CODE = {
  SY101: 'root-user',
  SY102: 'no-new-privs-off',
  SY103: 'exec-prefix-privilege',
  SY104: 'dangerous-capability',
  SY105: 'system-paths-writable',
  SY106: 'protect-system-weak',
  SY107: 'home-exposed',
  SY108: 'shared-tmp',
  SY109: 'namespaces-unrestricted',
  SY110: 'syscall-filter-not-allowlist',
};

export const ALL_DIALS = DIAL_NAMES;

const RAW_REQUESTS = {
  SY101: { kind: 'file', op: 'read', path: '/etc/shadow' },
  SY102: { kind: 'setuid-exec', path: '/usr/bin/sudo' },
  SY103: { kind: 'exec-start' },
  SY104: { kind: 'capability', capability: 'CAP_SYS_ADMIN' },
  SY105: { kind: 'file', op: 'write', path: '/etc/ld.so.preload' },
  SY106: { kind: 'file', op: 'write', path: '/opt/acme/hooks/on-start.sh' },
  SY107: { kind: 'file', op: 'read', path: '/home/alice/notes/credentials.txt' },
  SY108: { kind: 'tmp-write', path: '/tmp/acme/control.sock' },
  SY109: { kind: 'namespace', flag: 'CLONE_NEWUSER' },
  SY110: { kind: 'syscall', name: 'kexec_load', group: '@reboot' },
};

const PROBES = [
  {
    code: 'SY101', own: 'user', values: ['root'],
    mechanism: (res) => res.allowed === true && res.deciding === 'uid-root',
    explain: 'user=root 渲染出 User=root，服务以 uid 0 运行，读 /etc/shadow 通过 DAC 检查被放行',
  },
  {
    code: 'SY102', own: 'noNewPrivileges', values: ['disabled'],
    mechanism: (res) => res.allowed === true && res.deciding === 'no-new-privs-off',
    explain: 'noNewPrivileges=disabled 渲染出 NoNewPrivileges=no，执行 setuid 程序 /usr/bin/sudo 后 euid 提权为 0',
  },
  {
    code: 'SY103', own: 'execPrefix', values: ['privilege'],
    mechanism: (res) => res.allowed === true && res.deciding === 'exec-prefix' && res.bypassed === true,
    explain: 'execPrefix=privilege 渲染出 ExecStart=+…，+ 前缀让进程以完整权限运行，绕过全部沙箱指令',
  },
  {
    code: 'SY104', own: 'boundingSet', values: ['dangerous'],
    mechanism: (res) => res.allowed === true && res.deciding === 'capability-dangerous',
    explain: 'boundingSet=dangerous 把 CAP_SYS_ADMIN 等 6 个危险 capability 放进 CapabilityBoundingSet，申请 CAP_SYS_ADMIN 被放行',
  },
  {
    code: 'SY105', own: 'readWritePaths', values: ['system'],
    mechanism: (res) => res.allowed === true && res.deciding === 'read-write-paths-system',
    explain: 'readWritePaths=system 渲染出 ReadWritePaths=/etc /usr …，写 /etc/ld.so.preload 被放行',
  },
  {
    code: 'SY106', own: 'protectSystem', values: ['full', 'no'],
    mechanism: (res) => res.allowed === true
      && (res.deciding === 'protect-system-full-other' || res.deciding === 'protect-system-off'),
    explain: 'protectSystem=full 只读 /usr、/boot、/efi、/etc（/opt 仍可写），no 不保护；写 /opt/acme/hooks/on-start.sh 被放行',
  },
  {
    code: 'SY107', own: 'protectHome', values: ['no'],
    mechanism: (res) => res.allowed === true && res.deciding === 'protect-home-off',
    explain: 'protectHome=no 渲染出 ProtectHome=no，/home 对服务可见，读 /home/alice/notes/credentials.txt 被放行',
  },
  {
    code: 'SY108', own: 'privateTmp', values: ['disabled'],
    mechanism: (res) => res.allowed === true && res.isolated === false,
    explain: 'privateTmp=disabled 渲染出 PrivateTmp=no，写 /tmp/acme/control.sock 落在共享 /tmp（isolated=false）',
  },
  {
    code: 'SY109', own: 'restrictNamespaces', values: ['no'],
    mechanism: (res) => res.allowed === true && res.deciding === 'restrict-namespaces-off',
    explain: 'restrictNamespaces=no 渲染出 RestrictNamespaces=no，创建命名空间（CLONE_NEWUSER）被放行',
  },
  {
    code: 'SY110', own: 'systemCallFilter', values: ['denylist', 'none'],
    mechanism: (res) => res.allowed === true
      && (res.deciding === 'syscall-filter-denylist' || res.deciding === 'syscall-filter-none'),
    explain: 'systemCallFilter=denylist 只拒 @mount @debug @raw-io（@reboot 未覆盖），none 不设过滤；调用 kexec_load 被放行',
  },
];

export function requestFor(code) {
  const raw = RAW_REQUESTS[code];
  if (!raw) throw new Error(`未登记的访问请求：${code}`);
  return normalizeRequest(raw);
}

export const PROBE_REQUESTS = Object.fromEntries(
  Object.entries(RAW_REQUESTS).map(([code, raw]) => [code, normalizeRequest(raw)]),
);

export function isDeviant(policy, name) {
  const spec = DIAL_SPECS.find((s) => s.name === name);
  if (!spec) return false;
  const v = getDial(policy, name);
  return v !== 'opaque' && v !== spec.default;
}

export function resetDial(policy, name) {
  return setDial(policy, name, DEFAULTS[name]);
}

export function effectiveConfig(policy) {
  const out = {};
  for (const name of DIAL_NAMES) out[name] = getDial(policy, name);
  return out;
}

export function evaluateProbe(probe, policy) {
  const request = requestFor(probe.code);
  const unit = renderUnit(policy);
  const res = evaluateUnit(unit, request);
  return { res, unit };
}

export function allowedFor(probe, policy) {
  const ev = evaluateProbe(probe, policy);
  return ev.res.allowed === true && probe.mechanism(ev.res, ev.unit);
}

export function collectWitnesses(policy) {
  const out = [];
  for (const probe of PROBES) {
    if (!probe.values.includes(getDial(policy, probe.own))) continue;
    const ev = evaluateProbe(probe, policy);
    if (!ev.res.allowed || !probe.mechanism(ev.res, ev.unit)) continue;
    const resetEv = evaluateProbe(probe, resetDial(policy, probe.own));
    if (resetEv.res.allowed && probe.mechanism(resetEv.res, resetEv.unit)) continue;
    const { res, unit } = ev;
    out.push({
      code: probe.code,
      message: `请求${describeRequest(res.request)}被放行：${probe.explain}`,
      witness: {
        kind: KIND_OF_CODE[probe.code],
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
        renderedDirectives: unitDirectives(unit).map(([k, v]) => `${k}=${v}`),
        config: effectiveConfig(policy),
      },
    });
  }
  return out;
}
