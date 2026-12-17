# systemdproof 架构说明

## 总览

systemdproof 审的是一份 **systemd 单元硬化策略声明**（`systemdproof.policy.v1`），不是 `/etc/systemd/system/` 下线上生效的 unit 文件本身。它把审计拆成两层互相独立、可交叉证伪的证据：

- **结构证明**（`src/proof.mjs`）：只读 10 个 dial，按结构性判据推导 10 条义务 + 每个 opaque dial 一条 `OPAQUE-*`；不构造服务操作、不 import 渲染器 / 求值器 / 见证搜索。
- **见证搜索**（`src/witness.mjs`）：为每条 breach 规则码构造一次**具体服务操作**（`{ kind, … }` 七类访问请求：`exec-start` / `setuid-exec` / `capability` / `file` / `tmp-write` / `namespace` / `syscall`），用参考渲染器把策略落地成规范的 systemd unit 清单，真跑确定性求值器；只在「操作被放行 && 求值观测命中该规则码声称的隔离边界缺口」且「只把根因 dial 改回默认值后该操作不再命中同一机制（受控归因）」时出见证。
- **交叉核对**（`src/audit.mjs`）：两层矛盾 → `SY112`；有 opaque → `SY111`；其余发现全部来自见证。

结论三值 `sound`(0) / `bypassable`(1) / `unproven`(3)，用法或策略不合法 2；`bypassable > unproven > sound`。

## 依赖分层

| 层 | 模块 | 允许 import |
|---|---|---|
| L0 | version, errors, verdict, rules, systemd | （无内部依赖） |
| L1 | policy, render, engine | L0–L1 |
| L2 | proof, witness | L0–L1 |
| L3 | audit | L0–L2 |
| L4 | report | L0–L3 |
| L5 | cli | L0–L4 |
| L6 | index | L0–L5 |

这张表由 `scripts/check-rules-sync.mjs` 第 6 项与 `src/` 的实际 import 方向逐条核对：依赖只能向下，且必须落在「允许 import」列内；表比代码旧或漏模块都会让门禁报红。

## 模块职责

| 模块 | 层 | 职责 |
|---|---|---|
| `version.mjs` | L0 | `VERSION` 常量 |
| `errors.mjs` | L0 | `UsageError` / `PolicyError` / `UnitError` / `RequestError` 与错误码 |
| `verdict.mjs` | L0 | 三值结论、退出码映射、严重度 → 结论、proof 状态合成 |
| `rules.mjs` | L0 | 12 条规则码登记表（层级 / 严重度 / 标题 / 摘要 / witness / breach / witnessKind）、`LAYER_LABELS`、`WITNESS_KINDS`、`BREACH_CODES`、`finding()` |
| `systemd.mjs` | L0 | systemd 单元硬化领域原语：请求类型 / 用户模式 / 保护模式 / 过滤模式 / 能力表 / 系统调用组 / 路径前缀表 / 服务名与系统调用名规则、`pathUnder` / 各类路径判定 / `execPrefixOf` / `describeRequest` |
| `policy.mjs` | L1 | `systemdproof.policy.v1` 校验与归一化、`DIAL_SPECS` / `DEFAULTS`、`opaqueDials` / `getDial` / `setDial` / `clonePolicy` |
| `render.mjs` | L1 | 参考渲染器 `renderUnit(policy)` / `unitDirectives(unit)` / `unitText(unit)` / `renderedDirectiveCount(unit)` / `execStartFor(execPrefix)`：把 10 个 dial 落地成确定的 unit 结构 |
| `engine.mjs` | L1 | 确定性求值器：`normalizeRequest`、`validateUnit`、`evaluateUnit`（阶段 0 前缀 → 各沙箱层）、`decisionLabel` / `requestText` / `directiveLines` |
| `proof.mjs` | L2 | 结构证明 `provePolicy(policy)`：10 条义务 + `OPAQUE-*`、休眠时判 sound |
| `witness.mjs` | L2 | 见证搜索 `collectWitnesses(policy)`：10 个专用探针、机制谓词、受控归因（`controlled`）、`KIND_OF_CODE` / `PROBE_REQUESTS` / `requestFor` / `isDeviant` / `resetDial` / `effectiveConfig` / `evaluateProbe` / `allowedFor` |
| `audit.mjs` | L3 | `auditPolicy` 编排、`crossCheck` 四条矛盾判据、`OBLIGATION_CODES` / `CODE_TO_OBLIGATION` |
| `report.mjs` | L4 | `renderText` / `renderJson` / `renderMarkdown` / `render` 与屏幕标签函数（`observationLabel` 等） |
| `cli.mjs` | L5 | `parseArgs` / `loadPolicy` / `run` / `renderRules` / `renderExplain` / `USAGE` |
| `index.mjs` | L6 | 公共 API 纯 re-export（144 个符号） |

## 被审对象

`systemdproof.policy.v1` 含 5 个 section（`process` / `filesystem` / `capabilities` / `kernel` / `execution`）、10 个 enum dial；任一 dial 可写 `"opaque"`：

| dial | 类型 | 默认值 | 可选值 |
|---|---|---|---|
| `process.user` | enum | `dynamic` | `dynamic` / `nonroot` / `root` |
| `process.noNewPrivileges` | enum | `enabled` | `enabled` / `disabled` |
| `filesystem.protectSystem` | enum | `strict` | `strict` / `full` / `no` |
| `filesystem.protectHome` | enum | `yes` | `yes` / `no` |
| `filesystem.privateTmp` | enum | `enabled` | `enabled` / `disabled` |
| `filesystem.readWritePaths` | enum | `none` | `none` / `app-only` / `system` |
| `capabilities.boundingSet` | enum | `safe` | `safe` / `dangerous` |
| `kernel.restrictNamespaces` | enum | `yes` | `yes` / `no` |
| `kernel.systemCallFilter` | enum | `allowlist` | `allowlist` / `denylist` / `none` |
| `execution.execPrefix` | enum | `none` | `none` / `privilege` |

顶层键只认 `schema` / `name` / 5 个 section；`schema` 必须严格等于 `systemdproof.policy.v1`；`name` 缺省 `unnamed`，给了就必须是非空字符串。缺省的 section 按默认值补齐；section 必须是 JSON 对象，只认登记过的 dial；未知字段、未知取值、类型不对一律 `PolicyError`（退出 2），不静默回落默认值。

默认值是一份严格策略：`DynamicUser=yes`、`NoNewPrivileges=yes`、`ProtectSystem=strict`、`ProtectHome=yes`、`PrivateTmp=yes`、`ReadWritePaths` 不渲染、`CapabilityBoundingSet=CAP_NET_BIND_SERVICE`、`RestrictNamespaces=yes`、`SystemCallFilter=@system-service`（`SystemCallErrorNumber=EPERM`）、`ExecStart` 不带 `+` 前缀。

## 数据流

```text
policy.json
  └─ validatePolicy()            结构校验 + 补默认值（不合法抛 PolicyError → 退出 2）
       ├─ provePolicy()          只看 dial → obligations[] + opaqueDials
       ├─ collectWitnesses()     具体服务操作 → renderUnit → evaluateUnit → 机制谓词 → resetDial 受控归因
       └─ crossCheck()           两层证据四条矛盾判据 → SY112 或 null
            └─ auditPolicy()     见证 → 发现（带 witness）、SY111、SY112 → 按 RULE_ORDER 排序 → verdict
                 └─ render()     text / json / markdown
                      └─ run()   stdout + 退出码
```

`auditPolicy` 返回 `{ policy, proof: { status, obligations }, witnesses, findings, opaqueDials, verdict }`（`provePolicy` 另带 `opaqueDials` 字段，审计结果在顶层给出）。

## systemd 领域模型

被审策略在一份**固定的参考语义**上被求值（语义是模型的一部分，不是用户输入）：

| 概念 | 取值 |
|---|---|
| 服务名 | `acme-app.service`（`/^[a-z][a-z0-9-]{0,31}\.service$/`）；`Description=Acme App`；`ExecStart` 基线 `/usr/bin/acme-app --config /etc/acme/acme.conf` |
| 身份 | `dynamic`（`DynamicUser=yes`，euid 非 0）· `nonroot`（`User=acme` + `Group=acme`）· `root`（`User=root`，uid 0） |
| 访问请求 | 7 类：`exec-start` · `setuid-exec {path}` · `capability {capability}` · `file {op,path}` · `tmp-write {path}` · `namespace {flag}` · `syscall {name,group}` |
| 文件操作 | `read` · `write` |
| 保护模式 | `protectSystem`：`strict`（整机只读，`/dev` `/proc` `/sys` 除外）· `full`（只读 `/usr` `/boot` `/efi` `/etc`）· `no`；`protectHome`：`yes`（隐藏 `/home` `/root` `/run/user`）· `no`；`privateTmp`：`enabled`（私有 tmpfs）· `disabled`（共享 `/tmp`） |
| 可写路径 | `none`：不渲染；`app-only`：`/var/lib/acme` `/var/log/acme`；`system`：`/etc` `/usr` + 上述应用目录 |
| 能力 | 安全基线 `CAP_NET_BIND_SERVICE`；危险能力 6 个：`CAP_SYS_ADMIN` `CAP_NET_ADMIN` `CAP_SYS_PTRACE` `CAP_DAC_READ_SEARCH` `CAP_SYS_MODULE` `CAP_SETUID` |
| 系统调用组 | `@system-service`（白名单）· `@mount` `@debug` `@raw-io`（黑名单三组）· `@reboot`（黑名单未覆盖） |
| 路径表 | 家目录前缀 `/home/` `/root/` `/run/user/`；特权读 `/etc/shadow` `/etc/gshadow`；系统写 `/etc` `/usr`；`ProtectSystem=full` 只读前缀 `/usr` `/boot` `/efi` `/etc`；tmp 前缀 `/tmp/` `/var/tmp/` |
| 请求校验 | 字段只认该 kind 的键；`path` 以 `/` 开头、≤ 255 字符、不含空白；`capability` 必须在登记表内；`syscall.name` 匹配 `/^[a-z][a-z0-9_]*$/`；`flag` ∈ `CLONE_NEWUSER` `CLONE_NEWNS` `CLONE_NEWNET` `CLONE_NEWPID`；不合法抛 `RequestError` |

## 参考渲染器

`renderUnit(policy)` 输出规范结构 `{ name, description, execPrefix, execStart, user, noNewPrivileges, protectSystem, protectHome, privateTmp, readWritePaths, capabilityBoundingSet, restrictNamespaces, systemCallFilter }`；`unitDirectives(unit)` 按固定指令序输出 `[key, value]` 列表：

| 顺序 | 指令 | 取值来源 |
|---|---|---|
| 1 | `ExecStart` | `execPrefix=privilege` → `+/usr/bin/acme-app --config /etc/acme/acme.conf`；`none` → 不带前缀 |
| 2 | `DynamicUser=yes` / `User=acme` + `Group=acme` / `User=root` | `user=dynamic` / `nonroot` / `root` |
| 3 | `NoNewPrivileges=yes\|no` | `noNewPrivileges` |
| 4 | `ProtectSystem=strict\|full\|no` | `protectSystem` |
| 5 | `ProtectHome=yes\|no` | `protectHome` |
| 6 | `PrivateTmp=yes\|no` | `privateTmp` |
| 7 | `ReadWritePaths=…`（`none` 不渲染） | `readWritePaths`：`app-only` → `/var/lib/acme /var/log/acme`；`system` → `/etc /usr /var/lib/acme /var/log/acme` |
| 8 | `CapabilityBoundingSet=…` | `safe` → `CAP_NET_BIND_SERVICE`；`dangerous` → 追加 6 个危险能力 |
| 9 | `RestrictNamespaces=yes\|no` | `restrictNamespaces` |
| 10 | `SystemCallFilter=@system-service` + `SystemCallErrorNumber=EPERM`；或 `SystemCallFilter=~@mount @debug @raw-io`；`none` 不渲染 | `systemCallFilter` |

opaque dial 按默认值渲染（`effective()` 用 `DEFAULTS[name]` 替换 `"opaque"`）。`renderedDirectiveCount(unit)` 数 `unitDirectives` 的条数；`unitText(unit)` 输出 `[Unit]` + `Description=` + 空行 + `[Service]` + 指令行（仅展示，求值器吃结构本身）。

## 求值器

`evaluateUnit(unit, rawRequest)` 先 `validateUnit(unit)`（`UnitError`）再 `normalizeRequest(rawRequest)`（`RequestError`），错误类型不串台：

- **unit 校验**（`validateUnit`）：键序固定 13 个字段 `name, description, execPrefix, execStart, user, noNewPrivileges, protectSystem, protectHome, privateTmp, readWritePaths, capabilityBoundingSet, restrictNamespaces, systemCallFilter`；缺字段 / 多字段 / 类型不对 / `execPrefix` 与 `execStart` 的 `+` 前缀不一致 / 数组项不合法或重复一律 `UnitError`。
- **阶段 0**：`unit.execPrefix === 'privilege'` → 一律放行：`allowed=true`、`deciding='exec-prefix'`、`decidingDirective='ExecStart=…'`、`bypassed=true`、`effectiveUser='root'`（沙箱指令对该命令行不生效）。
- **阶段 1**（按请求 kind）：
  - `exec-start` → 放行，`deciding='exec-start'`；
  - `setuid-exec` → `noNewPrivileges=true` 拒绝（`no-new-privs`，`NoNewPrivileges=yes`）；否则放行（`no-new-privs-off`，`NoNewPrivileges=no`，`effectiveUser='root'`）；
  - `capability` → 在 `capabilityBoundingSet` 内则放行：危险能力 `capability-dangerous`、安全基线 `capability-safe`；不在则拒绝 `capability-bounding-set`；
  - `file read` → 家目录路径：`protectHome=true` 拒绝 `protect-home`，否则放行 `protect-home-off`；特权读（`/etc/shadow` `/etc/gshadow`）：`user=root` 放行 `uid-root`，否则拒绝 `dac-eacces`；其余放行 `default-read`；
  - `file write` → 命中 `readWritePaths` 则放行：系统路径 `read-write-paths-system`、应用目录 `read-write-paths-app`；否则 `protectHome=true` 且家目录 → 拒绝 `protect-home`；`protectSystem=strict` → 拒绝 `protect-system-strict`；`full` → 只读前缀（`/usr` `/boot` `/efi` `/etc`）拒绝 `protect-system-full`，其余放行 `protect-system-full-other`；`no` → 放行 `protect-system-off`；
  - `tmp-write` → `privateTmp=true` 放行 `private-tmp`（`isolated=true`）；否则放行 `shared-tmp`（`isolated=false`）；
  - `namespace` → `restrictNamespaces=true` 拒绝 `restrict-namespaces`；否则放行 `restrict-namespaces-off`；
  - `syscall` → `allowlist`：`group === '@system-service'` 放行、否则拒绝（`syscall-filter-allowlist`）；`denylist`：`group` ∈ `@mount @debug @raw-io` 拒绝、否则放行（`syscall-filter-denylist`）；`none`：放行 `syscall-filter-none`。
- **结果**：`{ request, unit, allowed, deciding, decidingDirective, bypassed, isolated, effectiveUser, directivesTotal }`；`bypassed` 仅阶段 0 为 `true`，`isolated` 仅 `tmp-write` 为布尔值、其余 `null`。`decisionLabel(res)` 给出一行决策描述（求值器与报告共用同一套文案语义）。

## 结构证明义务

| 义务 | 对应规则码 | 依赖 dial | unsound 判据 | 休眠（sound）判据 |
|---|---|---|---|---|
| `P-USER-NOT-ROOT` | SY101 | `user` | `user=root` | `execPrefix=privilege`：缺口由 SY103 吸收 |
| `P-NO-NEW-PRIVS` | SY102 | `noNewPrivileges` | `noNewPrivileges=disabled` | `execPrefix=privilege`：缺口由 SY103 吸收 |
| `P-EXEC-NO-PREFIX` | SY103 | `execPrefix` | `execPrefix=privilege` | —（永不休眠） |
| `P-CAPABILITY-SAFE` | SY104 | `boundingSet` | `boundingSet=dangerous` | `execPrefix=privilege`：缺口由 SY103 吸收 |
| `P-RW-PATHS-BOUNDED` | SY105 | `readWritePaths` | `readWritePaths=system` | `execPrefix=privilege`：缺口由 SY103 吸收 |
| `P-PROTECT-SYSTEM` | SY106 | `protectSystem` | `protectSystem=full` 或 `no` | `execPrefix=privilege`：缺口由 SY103 吸收 |
| `P-PROTECT-HOME` | SY107 | `protectHome` | `protectHome=no` | `execPrefix=privilege`：缺口由 SY103 吸收 |
| `P-PRIVATE-TMP` | SY108 | `privateTmp` | `privateTmp=disabled` | `execPrefix=privilege`：缺口由 SY103 吸收 |
| `P-RESTRICT-NAMESPACES` | SY109 | `restrictNamespaces` | `restrictNamespaces=no` | `execPrefix=privilege`：缺口由 SY103 吸收 |
| `P-SYSCALL-ALLOWLIST` | SY110 | `systemCallFilter` | `systemCallFilter=denylist` 或 `none` | `execPrefix=privilege`：缺口由 SY103 吸收 |

休眠与吸收：`execPrefix=privilege` 时 `ExecStart` 的 `+` 前缀让进程以完整权限运行，`User=` / `NoNewPrivileges=` / `ProtectSystem=` / `ProtectHome=` / `PrivateTmp=` / `ReadWritePaths=` / `CapabilityBoundingSet=` / `RestrictNamespaces=` / `SystemCallFilter=` 对该命令行都不生效 —— 除 `P-EXEC-NO-PREFIX` 外其余 9 条义务全部休眠（`status: 'sound'`，detail 写明由 SY103 吸收），整体只由 SY103 判 unsound。

opaque 语义：`<dial>=opaque` 让对应的 `OPAQUE-<dial>` 为 `unproven`，并阻塞依赖它的那一条义务（每条义务只依赖自己的 dial）：`P-USER-NOT-ROOT`→`user`；`P-NO-NEW-PRIVS`→`noNewPrivileges`；`P-EXEC-NO-PREFIX`→`execPrefix`；`P-CAPABILITY-SAFE`→`boundingSet`；`P-RW-PATHS-BOUNDED`→`readWritePaths`；`P-PROTECT-SYSTEM`→`protectSystem`；`P-PROTECT-HOME`→`protectHome`；`P-PRIVATE-TMP`→`privateTmp`；`P-RESTRICT-NAMESPACES`→`restrictNamespaces`；`P-SYSCALL-ALLOWLIST`→`systemCallFilter`。`OPAQUE-*` 条目按 `DIAL_SPECS` 登记顺序排在最前，随后是 10 条义务按 `OBLIGATION_SPECS` 原顺序。opaque 与休眠的边界：相关 dial 为 opaque 时义务判 `unproven` 而不是休眠；其余 dial 仍按 `effective`（opaque 取默认值）照常求值。`provePolicy` 的 `status` 由 `combineProofStatuses` 合成：`unsound > unproven > sound`。

## 见证探针

每条带见证形态的规则码配一个专用探针；探针只在**自己的 dial 恰好等于要检测的偏离值**时触发（`probe.values.includes(getDial(policy, probe.own))` 不成立直接跳过）。`own` 是根因 dial；`mechanism` 只读求值器的观测（`allowed` / `deciding` / `decidingDirective` / `bypassed` / `isolated` / `request`）。

| 规则码 | 形态 | own dial（触发值） | 具体服务操作 | 机制谓词（观测） |
|---|---|---|---|---|
| SY101 | `root-user` | `user`（`root`） | `file read /etc/shadow` | 放行且 `deciding === 'uid-root'` |
| SY102 | `no-new-privs-off` | `noNewPrivileges`（`disabled`） | `setuid-exec /usr/bin/sudo` | 放行且 `deciding === 'no-new-privs-off'` |
| SY103 | `exec-prefix-privilege` | `execPrefix`（`privilege`） | `exec-start` | 放行且 `deciding === 'exec-prefix'` 且 `bypassed === true` |
| SY104 | `dangerous-capability` | `boundingSet`（`dangerous`） | `capability CAP_SYS_ADMIN` | 放行且 `deciding === 'capability-dangerous'` |
| SY105 | `system-paths-writable` | `readWritePaths`（`system`） | `file write /etc/ld.so.preload` | 放行且 `deciding === 'read-write-paths-system'` |
| SY106 | `protect-system-weak` | `protectSystem`（`full` / `no`） | `file write /opt/acme/hooks/on-start.sh` | 放行且 `deciding === 'protect-system-full-other'` 或 `'protect-system-off'` |
| SY107 | `home-exposed` | `protectHome`（`no`） | `file read /home/alice/notes/credentials.txt` | 放行且 `deciding === 'protect-home-off'` |
| SY108 | `shared-tmp` | `privateTmp`（`disabled`） | `tmp-write /tmp/acme/control.sock` | 放行且 `isolated === false` |
| SY109 | `namespaces-unrestricted` | `restrictNamespaces`（`no`） | `namespace CLONE_NEWUSER` | 放行且 `deciding === 'restrict-namespaces-off'` |
| SY110 | `syscall-filter-not-allowlist` | `systemCallFilter`（`denylist` / `none`） | `syscall kexec_load @reboot` | 放行且 `deciding === 'syscall-filter-denylist'` 或 `'syscall-filter-none'` |

受控归因：`collectWitnesses` 先要求 `probe.values.includes(getDial(policy, own))`；求值命中机制后，把 `own` 复位为默认值（`resetDial`）重跑同一操作——若该操作不再命中同一机制则记为 `necessity: 'controlled'`；若复位后仍命中则跳过（说明该偏离被别的缺口吸收，不该归因于本 dial）。`execPrefix=privilege` 时阶段 0 吸收全部沙箱层，其余探针的机制谓词看到的 `deciding` 是 `'exec-prefix'`（`isolated` 为 `null`），自然不出见证。见证对象字段顺序固定：`kind, rootDial, necessity, request, allowed, deciding, decidingDirective, bypassed, isolated, effectiveUser, directivesTotal, renderedDirectives, config`。

## 交叉核对四条判据

`crossCheck(proof, witnesses, findings)` 依次检查，任一成立返回说明字符串（审计据此发 `SY112`）：

1. 某条义务 `unsound`，但对应规则码一条见证也没有；
2. 有见证，但 `proof.status === 'sound'`；
3. 带 `witnessKind` 的发现，没有对应码见证，或发现缺少 `witness`，或见证形态不匹配；
4. 见证复现了某规则码，但对应义务状态不是 `unsound`（义务缺失则跳过）。

## 报告与 CLI

- 文本报告固定首行 `策略：<name>`、第二行 `结论：<符号> <verdict>（结构证明 …｜见证 N 条｜发现 M 条）`、末行 `退出码：N`；发现按「会改变结论 / 提示 / 模型外行为与弃权」分组；每条见证打印请求、观测（放行 / 拒绝 · 命中的指令与判定位）与受控归因；`--verbose` 追加见证类型、根因 dial、求值指令数 / `effectiveUser` / 渲染指令，以及全部结构证明义务。
- JSON 报告 schema `systemdproof.report.v1`，键序 `schema, policy, verdict, exitCode, proof, witnessCount, opaqueDials, findings`；无见证的发现（SY111 / SY112）不带 `witness` 键。
- Markdown 报告含 `# systemd 单元硬化策略审计 — <policy>`、`**结论：…**`、`## 结构证明义务`、`## 发现` 与 `## 可复现服务操作见证`。
- CLI 退出码：`run(argv)` 返回 `{ stdout, exitCode }`，`bin/systemdproof.mjs` 负责打印并把异常映射到 stderr `错误：…` + `退出码：2`。`--quiet` / `-q` 只输出 `结论：<verdict>` 与 `退出码：N` 两行。

## 门禁

`npm run gates` 依次执行七道门禁：`test`（108 个用例）→ `sync`（规则码四处一致 + 14 模块分层 + 夹具命中）→ `check:readme`（console 块逐字节 + 用例三向对齐 + 树 sha256 前后一致）→ `mutate`（源码变异 + 对账受控实验）→ `stress`（CLI 命令三轮逐字节 + 库级确定性 + 比对器受控实验）→ `crosscheck`（独立参考实现：语义向量 / 求值网格 / 见证重放 / 网格不变量 / 受控实验）→ `demo`（24 场景）。
