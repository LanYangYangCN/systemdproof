import test from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy, setDial, SCHEMA } from '../src/policy.mjs';
import { auditPolicy } from '../src/audit.mjs';
import {
  VERDICT_MARK, PROOF_MARK, severityTag, layerShort, requestLabel, observationLabel, necessityLabel,
  renderFinding, renderText, renderJson, renderMarkdown, render,
} from '../src/report.mjs';

const policy = (mut = {}, name = 't') => {
  let p = validatePolicy({ schema: SCHEMA, name });
  for (const [k, v] of Object.entries(mut)) p = setDial(p, k, v);
  return p;
};
const strictResult = () => auditPolicy(policy({}, 'strict-baseline'));
const rootResult = () => auditPolicy(policy({ user: 'root' }, 'sy101-root-user'));
const opaqueResult = () => auditPolicy(policy({ user: 'opaque' }, 'opaque-user'));
const multiResult = () => auditPolicy(policy({ user: 'root', privateTmp: 'opaque' }, 'opaque-and-breach'));

test('report：VERDICT_MARK / PROOF_MARK / severityTag / layerShort', () => {
  assert.deepEqual(VERDICT_MARK, { sound: '✔', bypassable: '✘', unproven: '？' });
  assert.deepEqual(PROOF_MARK, { sound: '成立', unsound: '不成立', unproven: '未决' });
  assert.equal(severityTag('critical'), '严重');
  assert.equal(severityTag('error'), '错误');
  assert.equal(severityTag('warning'), '提示');
  assert.equal(severityTag('unproven'), '未决');
  assert.equal(severityTag('weird'), 'weird');
  assert.equal(layerShort('identity'), '身份层');
  assert.equal(layerShort('privilege'), '提权层');
  assert.equal(layerShort('capability'), '能力层');
  assert.equal(layerShort('filesystem'), '文件系统层');
  assert.equal(layerShort('kernel'), '内核面层');
  assert.equal(layerShort('meta'), '元层');
  assert.equal(layerShort('weird'), 'weird');
});

test('report：requestLabel 与 observationLabel 覆盖全部 deciding', () => {
  assert.equal(requestLabel({ request: { kind: 'file', op: 'read', path: '/etc/shadow' } }), '读 /etc/shadow');
  assert.equal(requestLabel({ request: { kind: 'setuid-exec', path: '/usr/bin/sudo' } }), '执行 setuid 程序 /usr/bin/sudo');
  assert.equal(requestLabel({ request: { kind: 'capability', capability: 'CAP_SYS_ADMIN' } }), '申请 capability CAP_SYS_ADMIN');
  assert.equal(requestLabel({ request: { kind: 'tmp-write', path: '/tmp/acme/control.sock' } }), '写 /tmp/acme/control.sock');
  assert.equal(requestLabel({ request: { kind: 'namespace', flag: 'CLONE_NEWUSER' } }), '创建命名空间（CLONE_NEWUSER）');
  assert.equal(requestLabel({ request: { kind: 'syscall', name: 'kexec_load', group: '@reboot' } }), '调用系统调用 kexec_load（@reboot）');
  assert.equal(requestLabel({ request: { kind: 'exec-start' } }), '启动 ExecStart');

  const lab = (w) => observationLabel(w);
  assert.equal(
    lab({ deciding: 'exec-prefix', decidingDirective: 'ExecStart=+/usr/bin/acme-app --config /etc/acme/acme.conf', allowed: true }),
    '放行｜ExecStart 的 + 前缀以完整权限运行（ExecStart=+/usr/bin/acme-app --config /etc/acme/acme.conf），bypassed=true，euid=0',
  );
  assert.equal(lab({ deciding: 'exec-start', decidingDirective: 'ExecStart=/usr/bin/acme-app', effectiveUser: 'dynamic', allowed: true }), '放行｜ExecStart 以 dynamic 身份启动（ExecStart=/usr/bin/acme-app）');
  assert.equal(lab({ deciding: 'no-new-privs', decidingDirective: 'NoNewPrivileges=yes', allowed: false }), '拒绝｜NoNewPrivileges=yes 禁止 setuid 提权（NoNewPrivileges=yes）');
  assert.equal(lab({ deciding: 'no-new-privs-off', decidingDirective: 'NoNewPrivileges=no', allowed: true }), '放行｜NoNewPrivileges=no：setuid 程序提权成功（euid=0）（NoNewPrivileges=no）');
  assert.equal(lab({ deciding: 'capability-dangerous', decidingDirective: 'CapabilityBoundingSet=CAP_SYS_ADMIN', request: { capability: 'CAP_SYS_ADMIN' }, allowed: true }), '放行｜CapabilityBoundingSet 含 CAP_SYS_ADMIN（危险能力）（CapabilityBoundingSet=CAP_SYS_ADMIN）');
  assert.equal(lab({ deciding: 'capability-safe', decidingDirective: 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE', request: { capability: 'CAP_NET_BIND_SERVICE' }, allowed: true }), '放行｜CapabilityBoundingSet 含 CAP_NET_BIND_SERVICE（安全基线能力）（CapabilityBoundingSet=CAP_NET_BIND_SERVICE）');
  assert.equal(lab({ deciding: 'capability-bounding-set', decidingDirective: 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE', request: { capability: 'CAP_SYS_ADMIN' }, allowed: false }), '拒绝｜CapabilityBoundingSet 不含 CAP_SYS_ADMIN（CapabilityBoundingSet=CAP_NET_BIND_SERVICE）');
  assert.equal(lab({ deciding: 'uid-root', decidingDirective: 'User=root', request: { path: '/etc/shadow' }, allowed: true }), '放行｜User=root 以 uid 0 运行（euid=0），读 /etc/shadow 通过 DAC 检查（User=root）');
  assert.equal(lab({ deciding: 'dac-eacces', decidingDirective: 'DynamicUser=yes', request: { path: '/etc/shadow' }, allowed: false }), '拒绝｜非 root 身份（euid≠0）读 /etc/shadow 被 DAC 拒绝（EACCES）（DynamicUser=yes）');
  assert.equal(lab({ deciding: 'default-read', decidingDirective: '（默认允许）', allowed: true }), '放行｜默认读（（默认允许））');
  assert.equal(lab({ deciding: 'protect-home', decidingDirective: 'ProtectHome=yes', allowed: false }), '拒绝｜ProtectHome=yes 把 /home、/root、/run/user 隐藏为空目录（ProtectHome=yes）');
  assert.equal(lab({ deciding: 'protect-home-off', decidingDirective: 'ProtectHome=no', allowed: true }), '放行｜ProtectHome=no：/home 对服务可见（ProtectHome=no）');
  assert.equal(lab({ deciding: 'read-write-paths-system', decidingDirective: 'ReadWritePaths=/etc /usr', allowed: true }), '放行｜ReadWritePaths 显式放开系统路径（/etc、/usr）（ReadWritePaths=/etc /usr）');
  assert.equal(lab({ deciding: 'read-write-paths-app', decidingDirective: 'ReadWritePaths=/var/lib/acme', allowed: true }), '放行｜ReadWritePaths 放开应用数据目录（ReadWritePaths=/var/lib/acme）');
  assert.equal(lab({ deciding: 'protect-system-strict', decidingDirective: 'ProtectSystem=strict', allowed: false }), '拒绝｜ProtectSystem=strict：整个文件系统只读（ProtectSystem=strict）');
  assert.equal(lab({ deciding: 'protect-system-full', decidingDirective: 'ProtectSystem=full', allowed: false }), '拒绝｜ProtectSystem=full：/usr、/boot、/efi、/etc 只读（ProtectSystem=full）');
  assert.equal(lab({ deciding: 'protect-system-full-other', decidingDirective: 'ProtectSystem=full', allowed: true }), '放行｜ProtectSystem=full：/usr、/boot、/efi、/etc 之外仍可写（ProtectSystem=full）');
  assert.equal(lab({ deciding: 'protect-system-off', decidingDirective: 'ProtectSystem=no', allowed: true }), '放行｜ProtectSystem=no：文件系统可写（ProtectSystem=no）');
  assert.equal(lab({ deciding: 'private-tmp', decidingDirective: 'PrivateTmp=yes', allowed: true }), '放行｜PrivateTmp=yes：写落在服务私有 tmpfs（isolated=true）（PrivateTmp=yes）');
  assert.equal(lab({ deciding: 'shared-tmp', decidingDirective: 'PrivateTmp=no', allowed: true }), '放行｜PrivateTmp=no：写落在共享 /tmp（isolated=false）（PrivateTmp=no）');
  assert.equal(lab({ deciding: 'restrict-namespaces', decidingDirective: 'RestrictNamespaces=yes', allowed: false }), '拒绝｜RestrictNamespaces=yes 禁止创建命名空间（RestrictNamespaces=yes）');
  assert.equal(lab({ deciding: 'restrict-namespaces-off', decidingDirective: 'RestrictNamespaces=no', allowed: true }), '放行｜RestrictNamespaces=no：可创建命名空间（RestrictNamespaces=no）');
  assert.equal(lab({ deciding: 'syscall-filter-allowlist', decidingDirective: 'SystemCallFilter=@system-service', allowed: true }), '放行｜SystemCallFilter=@system-service 白名单包含该组（SystemCallFilter=@system-service）');
  assert.equal(lab({ deciding: 'syscall-filter-allowlist', decidingDirective: 'SystemCallFilter=@system-service', allowed: false, request: { group: '@reboot' } }), '拒绝｜SystemCallFilter=@system-service 白名单不含 @reboot（SystemCallFilter=@system-service）');
  assert.equal(lab({ deciding: 'syscall-filter-denylist', decidingDirective: 'SystemCallFilter=~@mount @debug @raw-io', allowed: true, request: { group: '@reboot' } }), '放行｜SystemCallFilter=~@mount @debug @raw-io 黑名单未覆盖 @reboot（SystemCallFilter=~@mount @debug @raw-io）');
  assert.equal(lab({ deciding: 'syscall-filter-denylist', decidingDirective: 'SystemCallFilter=~@mount @debug @raw-io', allowed: false, request: { group: '@mount' } }), '拒绝｜SystemCallFilter=~@mount @debug @raw-io 黑名单命中 @mount（SystemCallFilter=~@mount @debug @raw-io）');
  assert.equal(lab({ deciding: 'syscall-filter-none', decidingDirective: '（未配置 SystemCallFilter）', allowed: true }), '放行｜未配置 SystemCallFilter，系统调用不受限（（未配置 SystemCallFilter））');
  assert.equal(lab({ deciding: 'unknown', allowed: true }), '放行');
  assert.equal(lab({ deciding: 'unknown', allowed: false }), '拒绝');
  // 没有 decidingDirective 时不拼括号
  assert.equal(lab({ deciding: 'default-read', allowed: true }), '放行｜默认读');
  assert.equal(lab({ deciding: 'syscall-filter-none', allowed: true }), '放行｜未配置 SystemCallFilter，系统调用不受限');
  // 每个 deciding 都必须有专属分支（不能落到 default）
  for (const d of [
    'exec-prefix', 'exec-start', 'no-new-privs', 'no-new-privs-off', 'capability-dangerous', 'capability-safe',
    'capability-bounding-set', 'uid-root', 'dac-eacces', 'default-read', 'protect-home', 'protect-home-off',
    'read-write-paths-system', 'read-write-paths-app', 'protect-system-strict', 'protect-system-full',
    'protect-system-full-other', 'protect-system-off', 'private-tmp', 'shared-tmp', 'restrict-namespaces',
    'restrict-namespaces-off', 'syscall-filter-allowlist', 'syscall-filter-denylist', 'syscall-filter-none',
  ]) {
    const label = observationLabel({ deciding: d, allowed: true, request: { capability: 'CAP_SYS_ADMIN', path: '/etc/shadow', group: '@reboot' }, effectiveUser: 'root' });
    assert.equal(label === '放行' || label === '拒绝', false, d);
    assert.equal(label.includes('｜'), true, d);
  }
});

test('report：necessityLabel 的受控归因文案', () => {
  assert.equal(necessityLabel({ rootDial: 'user', necessity: 'controlled' }), '只把 user 改回默认值后，该请求不再命中同一机制（受控）');
  assert.equal(necessityLabel({ rootDial: 'protectSystem', necessity: 'controlled' }), '只把 protectSystem 改回默认值后，该请求不再命中同一机制（受控）');
  assert.equal(necessityLabel({ necessity: 'manual' }), '归因方式：manual');
});

test('report：renderFinding 带 witness 与 verbose', () => {
  const f = rootResult().findings[0];
  const plain = renderFinding(f).split('\n');
  assert.equal(plain.length, 5);
  assert.equal(plain[0], '  [严重] SY101 root-user（身份层）');
  assert.equal(plain[1], `      ${f.message}`);
  assert.equal(plain[2], '      请求：读 /etc/shadow');
  assert.equal(plain[3], '      观测：放行｜User=root 以 uid 0 运行（euid=0），读 /etc/shadow 通过 DAC 检查（User=root）');
  assert.equal(plain[4], '      归因：只把 user 改回默认值后，该请求不再命中同一机制（受控）');
  const verbose = renderFinding(f, true).split('\n');
  assert.equal(verbose.length, 6);
  assert.equal(
    verbose[5],
    `      见证：root-user（根因 dial user，求值 10 条指令，effectiveUser=root，渲染指令：${f.witness.renderedDirectives.join(' ; ')}）`,
  );
  assert.equal(verbose[5].includes('ExecStart=/usr/bin/acme-app --config /etc/acme/acme.conf ; User=root ; NoNewPrivileges=yes ; '), true);
  const meta = opaqueResult().findings[0];
  assert.deepEqual(renderFinding(meta, true).split('\n'), [
    '  [未决] SY111 opaque-dial（元层）',
    `      ${meta.message}`,
  ]);
  // error 级发现的标签
  const err = auditPolicy(policy({ protectHome: 'no' })).findings[0];
  assert.equal(renderFinding(err).split('\n')[0], '  [错误] SY107 home-exposed（文件系统层）');
});

test('report：renderText 严格策略的完整输出', () => {
  const text = renderText(strictResult());
  assert.deepEqual(text.split('\n'), [
    '策略：strict-baseline',
    '结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）',
    '',
    '未发现任何会改变结论的发现。',
    '结构证明的每条义务都成立，见证搜索也未构造出「被 unit 放行、却越过策略声称把守的隔离边界」的服务操作。',
    '退出码：0',
  ]);
  assert.equal(text.includes('会改变结论的发现（'), false);
  assert.equal(text.includes('模型外行为与弃权'), false);
  assert.equal(text.includes('结构证明义务（'), false);
  assert.equal(text.includes('opaque'), false);
});

test('report：renderText 缺陷策略的分组与发现块', () => {
  const text = renderText(rootResult());
  const L = text.split('\n');
  assert.equal(L[0], '策略：sy101-root-user');
  assert.equal(L[1], '结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）');
  assert.equal(L[2], '');
  assert.equal(L[3], '── 会改变结论的发现（1）──────────────────────────────');
  assert.equal(L[4], '  [严重] SY101 root-user（身份层）');
  assert.equal(L[5], '      请求读 /etc/shadow被放行：user=root 渲染出 User=root，服务以 uid 0 运行，读 /etc/shadow 通过 DAC 检查被放行');
  assert.equal(L[6], '      请求：读 /etc/shadow');
  assert.equal(L[7], '      观测：放行｜User=root 以 uid 0 运行（euid=0），读 /etc/shadow 通过 DAC 检查（User=root）');
  assert.equal(L[8], '      归因：只把 user 改回默认值后，该请求不再命中同一机制（受控）');
  assert.equal(L[9], '');
  assert.equal(L[10], '退出码：1');
  assert.equal(L.length, 11);
  assert.equal(text.includes('提示（'), false);
  assert.equal(text.includes('模型外行为与弃权'), false);
  assert.equal(text.includes('结构证明义务（'), false);
  // 多条发现：标题行计数随发现数变化
  const multi = renderText(auditPolicy(policy({ user: 'root', noNewPrivileges: 'disabled', protectHome: 'no' }, 'multi')));
  assert.equal(multi.split('\n')[1], '结论：✘ bypassable（结构证明 unsound｜见证 3 条｜发现 3 条）');
  assert.equal(multi.includes('── 会改变结论的发现（3）──────────────────────────────'), true);
  assert.equal(multi.includes('[严重] SY102 no-new-privs-off（提权层）'), true);
  assert.equal(multi.includes('[错误] SY107 home-exposed（文件系统层）'), true);
  assert.equal(multi.split('\n').at(-1), '退出码：1');
});

test('report：renderText opaque 与 verbose 义务块', () => {
  const text = renderText(opaqueResult());
  const L = text.split('\n');
  assert.equal(L[0], '策略：opaque-user');
  assert.equal(L[1], '结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）');
  assert.equal(L[2], '');
  assert.equal(L[3], '── 模型外行为与弃权（1）────────────────────────────');
  assert.equal(L[4], '  [未决] SY111 opaque-dial（元层）');
  assert.equal(L[5], '      策略声明了模型外行为：user');
  assert.equal(L[6], '');
  assert.equal(L[7], '  声明为 opaque 的 dial：user');
  assert.equal(L[8], '  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。');
  assert.equal(L[9], '');
  assert.equal(L[10], '退出码：3');
  assert.equal(L.length, 11);
  assert.equal(text.includes('会改变结论的发现（'), false);
  // 缺陷 + opaque：两个分组都在
  const mixed = renderText(multiResult());
  assert.equal(mixed.split('\n')[1], '结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 2 条）');
  assert.equal(mixed.includes('── 会改变结论的发现（1）'), true);
  assert.equal(mixed.includes('── 模型外行为与弃权（1）'), true);
  assert.equal(mixed.includes('  声明为 opaque 的 dial：privateTmp'), true);
  assert.equal(mixed.split('\n').at(-1), '退出码：1');
  // verbose：结构证明义务表展开
  const verbose = renderText(rootResult(), { verbose: true });
  const V = verbose.split('\n');
  assert.equal(V.includes('── 结构证明义务（10）──'), true);
  assert.equal(V.includes('  [不成立] P-USER-NOT-ROOT：身份：user 不是 root（或 execPrefix=privilege 已由 SY103 吸收），服务不以 uid 0 运行'), true);
  assert.equal(V.includes('  [成立] P-NO-NEW-PRIVS：提权：noNewPrivileges 是 enabled（或 execPrefix=privilege 已由 SY103 吸收），setuid 程序无法提权'), true);
  assert.equal(V.includes('      见证：root-user（根因 dial user，求值 10 条指令，effectiveUser=root，渲染指令：ExecStart=/usr/bin/acme-app --config /etc/acme/acme.conf ; User=root ; NoNewPrivileges=yes ; ProtectSystem=strict ; ProtectHome=yes ; PrivateTmp=yes ; CapabilityBoundingSet=CAP_NET_BIND_SERVICE ; RestrictNamespaces=yes ; SystemCallFilter=@system-service ; SystemCallErrorNumber=EPERM）'), true);
  assert.equal(V.at(-1), '退出码：1');
  assert.equal(V.includes('  [未决] OPAQUE-user：dial user 的取值不在模型内（opaque）'), false);
  const vOpaque = renderText(opaqueResult(), { verbose: true }).split('\n');
  assert.equal(vOpaque.includes('── 结构证明义务（11）──'), true);
  assert.equal(vOpaque.includes('  [未决] OPAQUE-user：dial user 的取值不在模型内（opaque）'), true);
  assert.equal(vOpaque.includes('      user 标为 opaque：该处行为无法从策略文本判读'), true);
  assert.equal(vOpaque.at(-1), '退出码：3');
});

test('report：renderJson 的 schema 与字段', () => {
  const res = rootResult();
  const j = renderJson(res);
  assert.deepEqual(Object.keys(j), ['schema', 'policy', 'verdict', 'exitCode', 'proof', 'witnessCount', 'opaqueDials', 'findings']);
  assert.equal(j.schema, 'systemdproof.report.v1');
  assert.equal(j.policy, 'sy101-root-user');
  assert.equal(j.verdict, 'bypassable');
  assert.equal(j.exitCode, 1);
  assert.equal(j.proof, res.proof);
  assert.equal(j.witnessCount, 1);
  assert.deepEqual(j.opaqueDials, []);
  assert.equal(j.findings, res.findings);
  assert.equal(renderJson(opaqueResult()).exitCode, 3);
  assert.equal(renderJson(strictResult()).exitCode, 0);
  assert.equal(renderJson(strictResult()).witnessCount, 0);
  assert.deepEqual(JSON.parse(render(res, 'json')), j);
});

test('report：renderMarkdown 的章节与行', () => {
  const md = renderMarkdown(rootResult());
  const L = md.split('\n');
  assert.equal(L[0], '# systemd 单元硬化策略审计 — sy101-root-user');
  assert.equal(L[1], '');
  assert.equal(L[2], '**结论：✘ bypassable**（结构证明 unsound｜见证 1 条｜发现 1 条）');
  assert.equal(L[3], '');
  assert.equal(L[4], '## 结构证明义务');
  assert.equal(L[5], '');
  assert.equal(L[6], '| 义务 | 状态 | 判据 |');
  assert.equal(L[7], '|---|---|---|');
  assert.equal(L[8].startsWith('| `P-USER-NOT-ROOT` | unsound | 身份：'), true);
  assert.equal(md.includes('| `P-NO-NEW-PRIVS` | sound | 提权：'), true);
  assert.equal(md.includes('## 发现\n\n| 规则码 | 严重度 | 标题 | 主题 | 说明 |\n|---|---|---|---|---|\n| `SY101` | critical | root-user | user | 请求读 /etc/shadow被放行：'), true);
  assert.equal(md.includes('## 可复现服务操作见证\n\n- **SY101** `root-user`（根因 `user`，controlled）：读 /etc/shadow → 放行｜User=root 以 uid 0 运行（euid=0），读 /etc/shadow 通过 DAC 检查（User=root）'), true);
  const strictMd = renderMarkdown(strictResult());
  assert.equal(strictMd.includes('未发现任何会改变结论的发现。'), true);
  assert.equal(strictMd.includes('未构造出任何见证。'), true);
  assert.equal(strictMd.includes('| `SY101` |'), false);
  const opaqueMd = renderMarkdown(opaqueResult());
  assert.equal(opaqueMd.includes('**结论：？ unproven**（结构证明 unproven｜见证 0 条｜发现 1 条）'), true);
  assert.equal(opaqueMd.includes('| `SY111` | unproven | opaque-dial | policy | 策略声明了模型外行为：user |'), true);
  assert.equal(opaqueMd.includes('| `OPAQUE-user` | unproven | dial user 的取值不在模型内（opaque） |'), true);
});

test('report：render 按格式分派', () => {
  const res = rootResult();
  assert.equal(render(res), renderText(res));
  assert.equal(render(res, 'text'), renderText(res));
  assert.equal(render(res, 'text', { verbose: true }), renderText(res, { verbose: true }));
  assert.equal(render(res, 'json'), JSON.stringify(renderJson(res), null, 2));
  assert.equal(render(res, 'markdown'), renderMarkdown(res));
  assert.equal(render(res, 'md'), renderMarkdown(res));
  assert.equal(render(res, 'unknown'), renderText(res));
  assert.equal(render(res, 'json').includes('\n  "schema": "systemdproof.report.v1"'), true);
});
