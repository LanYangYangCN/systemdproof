// 演示：一条命令看完 systemdproof 能回答的二十四个问题。node examples/demo.mjs
//   1. sound-strict.json                  —— 默认严格口径（10 个 dial 全默认：dynamic / enabled / strict / yes / enabled /
//                                            none / safe / yes / allowlist / none）→ sound
//   2. sound-explicit.json                —— 显式写全的严格口径 → sound
//   3. sound-nonroot.json                 —— user=nonroot：固定非 root 用户 acme 运行 → sound
//   4. sound-app-write.json               —— readWritePaths=app-only：只放开 /var/lib/acme 与 /var/log/acme → sound
//   5. sy101-root-user.json               —— user=root：服务以 uid 0 运行，读 /etc/shadow 通过 DAC → bypassable（SY101）
//   6. sy102-no-new-privs-off.json        —— noNewPrivileges=disabled：执行 setuid 程序 /usr/bin/sudo 提权成功 → bypassable（SY102）
//   7. sy103-exec-prefix.json             —— execPrefix=privilege：ExecStart=+… 绕过全部沙箱 → bypassable（SY103）
//   8. sy104-dangerous-capability.json    —— boundingSet=dangerous：申请 CAP_SYS_ADMIN 被放行 → bypassable（SY104）
//   9. sy105-system-paths.json            —— readWritePaths=system：写 /etc/ld.so.preload 被放行 → bypassable（SY105）
//  10. sy106-protect-system-full.json     —— protectSystem=full：写 /opt/acme/hooks/on-start.sh 被放行 → bypassable（SY106）
//  11. sy106-protect-system-no.json       —— protectSystem=no：文件系统可写 → bypassable（SY106）
//  12. sy107-home-exposed.json            —— protectHome=no：读 /home/alice/notes/credentials.txt 被放行 → bypassable（SY107）
//  13. sy108-shared-tmp.json              —— privateTmp=disabled：写 /tmp/acme/control.sock 落在共享 /tmp → bypassable（SY108）
//  14. sy109-namespaces.json              —— restrictNamespaces=no：创建命名空间（CLONE_NEWUSER）被放行 → bypassable（SY109）
//  15. sy110-denylist.json                —— systemCallFilter=denylist：调用 kexec_load（@reboot）被放行 → bypassable（SY110）
//  16. sy110-none.json                    —— systemCallFilter=none：不设过滤 → bypassable（SY110）
//  17. multi-defect.json                  —— 四处缺陷叠加（root + noNewPrivileges + protectHome + privateTmp）→ bypassable（SY101+SY102+SY107+SY108）
//  18. all-defects.json                   —— 除 execPrefix 外九处缺陷叠加 → bypassable（SY101+SY102+SY104..SY110）
//  19. all-defects-with-prefix.json       —— 十处缺陷叠加 + execPrefix=privilege：+ 前缀吸收其余九项 → bypassable（SY103）
//  20. dormant-execprefix-absorbs.json    —— execPrefix=privilege 叠加其余偏离：只出 SY103（吸收）→ bypassable（SY103）
//  21. opaque-user.json                   —— user=opaque：无法从策略文本判读 → unproven（SY111）
//  22. opaque-protect-system.json         —— protectSystem=opaque → unproven（SY111）
//  23. opaque-multi.json                  —— user 与 boundingSet 两个 opaque → unproven（SY111）
//  24. opaque-and-breach.json             —— user=root + privateTmp=opaque：已证实的 SY101 与弃权的 SY111 并存 → bypassable（SY101+SY111）
//
// 每个场景都断言「结论 + 退出码 + 规则码数组」，对不上就以退出码 1 结束 —— 演示本身也是一次端到端校验。

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditPolicy, validatePolicy, render, exitCodeForVerdict, EXIT_CODES } from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = (name) => JSON.parse(readFileSync(join(HERE, 'fixtures', name), 'utf8'));

const SOUND = EXIT_CODES.SOUND;
const BYP = EXIT_CODES.BYPASSABLE;
const UNP = EXIT_CODES.UNPROVEN;

const SCENARIOS = [
  { file: 'sound-strict.json', verdict: 'sound', exit: SOUND, codes: [], note: '默认严格口径（10 个 dial 全默认）' },
  { file: 'sound-explicit.json', verdict: 'sound', exit: SOUND, codes: [], note: '显式写全的严格口径' },
  { file: 'sound-nonroot.json', verdict: 'sound', exit: SOUND, codes: [], note: 'user=nonroot：固定非 root 用户 acme 运行' },
  { file: 'sound-app-write.json', verdict: 'sound', exit: SOUND, codes: [], note: 'readWritePaths=app-only：只放开应用数据目录' },
  { file: 'sy101-root-user.json', verdict: 'bypassable', exit: BYP, codes: ['SY101'], note: 'user=root：服务以 uid 0 运行，读 /etc/shadow 通过 DAC' },
  { file: 'sy102-no-new-privs-off.json', verdict: 'bypassable', exit: BYP, codes: ['SY102'], note: 'noNewPrivileges=disabled：执行 setuid 程序提权成功' },
  { file: 'sy103-exec-prefix.json', verdict: 'bypassable', exit: BYP, codes: ['SY103'], note: 'execPrefix=privilege：ExecStart=+… 绕过全部沙箱' },
  { file: 'sy104-dangerous-capability.json', verdict: 'bypassable', exit: BYP, codes: ['SY104'], note: 'boundingSet=dangerous：申请 CAP_SYS_ADMIN 被放行' },
  { file: 'sy105-system-paths.json', verdict: 'bypassable', exit: BYP, codes: ['SY105'], note: 'readWritePaths=system：写 /etc/ld.so.preload 被放行' },
  { file: 'sy106-protect-system-full.json', verdict: 'bypassable', exit: BYP, codes: ['SY106'], note: 'protectSystem=full：写 /opt/acme/hooks/on-start.sh 被放行' },
  { file: 'sy106-protect-system-no.json', verdict: 'bypassable', exit: BYP, codes: ['SY106'], note: 'protectSystem=no：文件系统可写' },
  { file: 'sy107-home-exposed.json', verdict: 'bypassable', exit: BYP, codes: ['SY107'], note: 'protectHome=no：读 /home/alice/notes/credentials.txt 被放行' },
  { file: 'sy108-shared-tmp.json', verdict: 'bypassable', exit: BYP, codes: ['SY108'], note: 'privateTmp=disabled：写 /tmp/acme/control.sock 落在共享 /tmp' },
  { file: 'sy109-namespaces.json', verdict: 'bypassable', exit: BYP, codes: ['SY109'], note: 'restrictNamespaces=no：创建命名空间（CLONE_NEWUSER）被放行' },
  { file: 'sy110-denylist.json', verdict: 'bypassable', exit: BYP, codes: ['SY110'], note: 'systemCallFilter=denylist：调用 kexec_load（@reboot）被放行' },
  { file: 'sy110-none.json', verdict: 'bypassable', exit: BYP, codes: ['SY110'], note: 'systemCallFilter=none：不设过滤' },
  { file: 'multi-defect.json', verdict: 'bypassable', exit: BYP, codes: ['SY101', 'SY102', 'SY107', 'SY108'], note: '四处缺陷叠加（root + noNewPrivileges + protectHome + privateTmp）' },
  { file: 'all-defects.json', verdict: 'bypassable', exit: BYP, codes: ['SY101', 'SY102', 'SY104', 'SY105', 'SY106', 'SY107', 'SY108', 'SY109', 'SY110'], note: '除 execPrefix 外九处缺陷叠加' },
  { file: 'all-defects-with-prefix.json', verdict: 'bypassable', exit: BYP, codes: ['SY103'], note: '十处缺陷叠加 + execPrefix=privilege：+ 前缀吸收其余九项' },
  { file: 'dormant-execprefix-absorbs.json', verdict: 'bypassable', exit: BYP, codes: ['SY103'], note: 'execPrefix=privilege 叠加其余偏离：只出 SY103（吸收）' },
  { file: 'opaque-user.json', verdict: 'unproven', exit: UNP, codes: ['SY111'], note: 'user=opaque：无法从策略文本判读' },
  { file: 'opaque-protect-system.json', verdict: 'unproven', exit: UNP, codes: ['SY111'], note: 'protectSystem=opaque' },
  { file: 'opaque-multi.json', verdict: 'unproven', exit: UNP, codes: ['SY111'], note: 'user 与 boundingSet 两个 opaque' },
  { file: 'opaque-and-breach.json', verdict: 'bypassable', exit: BYP, codes: ['SY101', 'SY111'], note: 'user=root + privateTmp=opaque：已证实的 SY101 与弃权的 SY111 并存' },
];

// 详细报告只打印 4 个代表场景（sound / 单缺陷 / 多处缺陷 / opaque 与缺陷并存），其余在总结里一行带过。
const DETAILED = new Set([
  'sound-strict.json',
  'sy101-root-user.json',
  'multi-defect.json',
  'opaque-and-breach.json',
]);

const detail = [];
const rows = [];
let failures = 0;

for (const sc of SCENARIOS) {
  const result = auditPolicy(validatePolicy(FIX(sc.file)));
  const code = exitCodeForVerdict(result.verdict);
  const codes = result.findings.map((f) => f.code);
  const ok = result.verdict === sc.verdict && code === sc.exit && JSON.stringify(codes) === JSON.stringify(sc.codes);
  if (!ok) failures += 1;
  rows.push({
    file: sc.file, verdict: result.verdict, exit: code, codes,
    expectVerdict: sc.verdict, expectExit: sc.exit, expectCodes: sc.codes, ok, note: sc.note,
  });
  if (DETAILED.has(sc.file)) detail.push(render(result, 'text'));
}

const lines = [];
lines.push('systemdproof 演示：二十四份 systemd 单元硬化策略声明，三种结论（全部离线，零网络）');
lines.push('');
lines.push(detail.join('\n\n'));
lines.push('');
lines.push('── 场景小结 ──────────────────────────────────────────');
for (const r of rows) {
  const mark = r.ok ? '✔' : '✘';
  const expect = r.ok ? '' : `（期望 ${r.expectVerdict} / 退出码 ${r.expectExit} / 规则码 ${r.expectCodes.join('+') || '无'}）`;
  lines.push(`  ${mark} ${r.file.padEnd(36)} ${r.verdict.padEnd(10)} 退出码 ${r.exit}  ${r.note}${expect}`);
}
lines.push(failures === 0 ? `${SCENARIOS.length} 个场景全过` : `${failures} 个场景不符（共 ${SCENARIOS.length} 个）`);
lines.push(`退出码 ${failures === 0 ? 0 : 1}`);

process.stdout.write(`${lines.join('\n')}\n`);
process.exitCode = failures === 0 ? 0 : 1;
