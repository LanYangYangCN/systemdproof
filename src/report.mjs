// 报告渲染：text / json / markdown 三种格式，全部确定性（无时钟、无路径、无随机）。
// 屏幕渲染也是输出契约：首行策略名、次行结论、分组发现、末行退出码行。
import { LAYER_LABELS } from './rules.mjs';
import { exitCodeForVerdict } from './verdict.mjs';
import { describeRequest } from './systemd.mjs';

export const VERDICT_MARK = { sound: '✔', bypassable: '✘', unproven: '？' };
export const PROOF_MARK = { sound: '成立', unsound: '不成立', unproven: '未决' };

const SEVERITY_TAGS = { critical: '严重', error: '错误', warning: '提示', unproven: '未决' };

export function severityTag(severity) {
  return SEVERITY_TAGS[severity] ?? severity;
}

export function layerShort(layer) {
  const label = LAYER_LABELS[layer];
  return label ? label.split(' —— ')[0] : layer;
}

export function requestLabel(w) {
  return describeRequest(w.request);
}

// 把求值观测（deciding + decidingDirective + 判定位）翻译成一句人能读的话。
// 每一种 deciding 都必须有对应分支：漏一种就会退化成「放行/拒绝」这种无法归因的文案。
export function observationLabel(w) {
  const d = w.decidingDirective ? `（${w.decidingDirective}）` : '';
  switch (w.deciding) {
    case 'exec-prefix':
      return `放行｜ExecStart 的 + 前缀以完整权限运行${d}，bypassed=true，euid=0`;
    case 'exec-start':
      return `放行｜ExecStart 以 ${w.effectiveUser} 身份启动${d}`;
    case 'no-new-privs':
      return `拒绝｜NoNewPrivileges=yes 禁止 setuid 提权${d}`;
    case 'no-new-privs-off':
      return `放行｜NoNewPrivileges=no：setuid 程序提权成功（euid=0）${d}`;
    case 'capability-dangerous':
      return `放行｜CapabilityBoundingSet 含 ${w.request.capability}（危险能力）${d}`;
    case 'capability-safe':
      return `放行｜CapabilityBoundingSet 含 ${w.request.capability}（安全基线能力）${d}`;
    case 'capability-bounding-set':
      return `拒绝｜CapabilityBoundingSet 不含 ${w.request.capability}${d}`;
    case 'uid-root':
      return `放行｜User=root 以 uid 0 运行（euid=0），读 ${w.request.path} 通过 DAC 检查${d}`;
    case 'dac-eacces':
      return `拒绝｜非 root 身份（euid≠0）读 ${w.request.path} 被 DAC 拒绝（EACCES）${d}`;
    case 'default-read':
      return `放行｜默认读${d}`;
    case 'protect-home':
      return `拒绝｜ProtectHome=yes 把 /home、/root、/run/user 隐藏为空目录${d}`;
    case 'protect-home-off':
      return `放行｜ProtectHome=no：/home 对服务可见${d}`;
    case 'read-write-paths-system':
      return `放行｜ReadWritePaths 显式放开系统路径（/etc、/usr）${d}`;
    case 'read-write-paths-app':
      return `放行｜ReadWritePaths 放开应用数据目录${d}`;
    case 'protect-system-strict':
      return `拒绝｜ProtectSystem=strict：整个文件系统只读${d}`;
    case 'protect-system-full':
      return `拒绝｜ProtectSystem=full：/usr、/boot、/efi、/etc 只读${d}`;
    case 'protect-system-full-other':
      return `放行｜ProtectSystem=full：/usr、/boot、/efi、/etc 之外仍可写${d}`;
    case 'protect-system-off':
      return `放行｜ProtectSystem=no：文件系统可写${d}`;
    case 'private-tmp':
      return `放行｜PrivateTmp=yes：写落在服务私有 tmpfs（isolated=true）${d}`;
    case 'shared-tmp':
      return `放行｜PrivateTmp=no：写落在共享 /tmp（isolated=false）${d}`;
    case 'restrict-namespaces':
      return `拒绝｜RestrictNamespaces=yes 禁止创建命名空间${d}`;
    case 'restrict-namespaces-off':
      return `放行｜RestrictNamespaces=no：可创建命名空间${d}`;
    case 'syscall-filter-allowlist':
      return w.allowed
        ? `放行｜SystemCallFilter=@system-service 白名单包含该组${d}`
        : `拒绝｜SystemCallFilter=@system-service 白名单不含 ${w.request.group}${d}`;
    case 'syscall-filter-denylist':
      return w.allowed
        ? `放行｜SystemCallFilter=~@mount @debug @raw-io 黑名单未覆盖 ${w.request.group}${d}`
        : `拒绝｜SystemCallFilter=~@mount @debug @raw-io 黑名单命中 ${w.request.group}${d}`;
    case 'syscall-filter-none':
      return `放行｜未配置 SystemCallFilter，系统调用不受限${d}`;
    default:
      return w.allowed ? '放行' : '拒绝';
  }
}

export function necessityLabel(w) {
  if (w.necessity === 'controlled') return `只把 ${w.rootDial} 改回默认值后，该请求不再命中同一机制（受控）`;
  return `归因方式：${w.necessity}`;
}

export function renderFinding(f, verbose = false) {
  const L = [];
  L.push(`  [${severityTag(f.severity)}] ${f.code} ${f.title}（${layerShort(f.layer)}）`);
  L.push(`      ${f.message}`);
  if (f.witness) {
    L.push(`      请求：${requestLabel(f.witness)}`);
    L.push(`      观测：${observationLabel(f.witness)}`);
    L.push(`      归因：${necessityLabel(f.witness)}`);
    if (verbose) {
      L.push(`      见证：${f.witness.kind}（根因 dial ${f.witness.rootDial}，求值 ${f.witness.directivesTotal} 条指令，effectiveUser=${f.witness.effectiveUser}，渲染指令：${f.witness.renderedDirectives.join(' ; ')}）`);
    }
  }
  return L.join('\n');
}

export function renderText(result, { verbose = false } = {}) {
  const mark = VERDICT_MARK[result.verdict] ?? '?';
  const findings = result.findings;
  const deciding = findings.filter((f) => f.severity === 'critical' || f.severity === 'error');
  const advisory = findings.filter((f) => f.severity === 'warning');
  const unproven = findings.filter((f) => f.severity === 'unproven');
  const L = [];
  L.push(`策略：${result.policy}`);
  L.push(`结论：${mark} ${result.verdict}（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${findings.length} 条）`);
  if (deciding.length > 0) {
    L.push('');
    L.push(`── 会改变结论的发现（${deciding.length}）──────────────────────────────`);
    for (const f of deciding) L.push(renderFinding(f, verbose));
  }
  if (advisory.length > 0) {
    L.push('');
    L.push(`── 提示（${advisory.length}）· 不改变结论，仅供排查 ──`);
    for (const f of advisory) L.push(renderFinding(f, verbose));
  }
  if (unproven.length > 0) {
    L.push('');
    L.push(`── 模型外行为与弃权（${unproven.length}）────────────────────────────`);
    for (const f of unproven) L.push(renderFinding(f, verbose));
  }
  if (findings.length === 0) {
    L.push('');
    L.push('未发现任何会改变结论的发现。');
    L.push('结构证明的每条义务都成立，见证搜索也未构造出「被 unit 放行、却越过策略声称把守的隔离边界」的服务操作。');
  }
  if (result.opaqueDials.length > 0) {
    L.push('');
    L.push(`  声明为 opaque 的 dial：${result.opaqueDials.join('、')}`);
    L.push('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。');
  }
  if (verbose) {
    L.push('');
    L.push(`── 结构证明义务（${result.proof.obligations.length}）──`);
    for (const o of result.proof.obligations) {
      L.push(`  [${PROOF_MARK[o.status] ?? o.status}] ${o.id}：${o.claim}`);
      L.push(`      ${o.detail}`);
    }
  }
  if (findings.length > 0) L.push('');
  L.push(`退出码：${exitCodeForVerdict(result.verdict)}`);
  return L.join('\n');
}

export function renderJson(result) {
  return {
    schema: 'systemdproof.report.v1',
    policy: result.policy,
    verdict: result.verdict,
    exitCode: exitCodeForVerdict(result.verdict),
    proof: result.proof,
    witnessCount: result.witnesses.length,
    opaqueDials: result.opaqueDials,
    findings: result.findings,
  };
}

export function renderMarkdown(result) {
  const mark = VERDICT_MARK[result.verdict] ?? '?';
  const L = [];
  L.push(`# systemd 单元硬化策略审计 — ${result.policy}`);
  L.push('');
  L.push(`**结论：${mark} ${result.verdict}**（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条）`);
  L.push('');
  L.push('## 结构证明义务');
  L.push('');
  L.push('| 义务 | 状态 | 判据 |');
  L.push('|---|---|---|');
  for (const o of result.proof.obligations) {
    L.push(`| \`${o.id}\` | ${o.status} | ${o.claim} |`);
  }
  L.push('');
  L.push('## 发现');
  L.push('');
  if (result.findings.length === 0) {
    L.push('未发现任何会改变结论的发现。');
  } else {
    L.push('| 规则码 | 严重度 | 标题 | 主题 | 说明 |');
    L.push('|---|---|---|---|---|');
    for (const f of result.findings) {
      L.push(`| \`${f.code}\` | ${f.severity} | ${f.title} | ${f.subject} | ${f.message} |`);
    }
  }
  L.push('');
  L.push('## 可复现服务操作见证');
  L.push('');
  if (result.witnesses.length === 0) {
    L.push('未构造出任何见证。');
  } else {
    for (const w of result.witnesses) {
      L.push(`- **${w.code}** \`${w.witness.kind}\`（根因 \`${w.witness.rootDial}\`，${w.witness.necessity}）：${requestLabel(w.witness)} → ${observationLabel(w.witness)}`);
    }
  }
  return L.join('\n');
}

export function render(result, format = 'text', options = {}) {
  if (format === 'json') return JSON.stringify(renderJson(result), null, 2);
  if (format === 'markdown' || format === 'md') return renderMarkdown(result);
  return renderText(result, options);
}
