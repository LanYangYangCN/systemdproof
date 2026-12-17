# systemdproof

审一份 **systemd 单元硬化策略声明**（`systemdproof.policy.v1`）—— `user=root` 让服务以 uid 0 运行、`noNewPrivileges=disabled` 放任 setuid 提权、`execPrefix=privilege` 让 `ExecStart=+…` 的 `+` 前缀绕过全部沙箱指令、`boundingSet=dangerous` 把 `CAP_SYS_ADMIN` 等 6 个危险 capability 留在边界集里、`readWritePaths=system` 把 `/etc` 与 `/usr` 放开写、`protectSystem=full|no` 留下 `/opt` 可写、`protectHome=no` 暴露 `/home`、`privateTmp=disabled` 写共享 `/tmp`、`restrictNamespaces=no` 放任创建命名空间、`systemCallFilter=denylist|none` 只做黑名单或干脆不配：**有没有一次具体的服务操作被渲染出的 unit 放行、却越过了策略声称把守的隔离边界？**

两层互相独立的证据交叉核对：**结构证明**只读 dial，**见证搜索**构造具体服务操作（`{ kind, … }` 七类访问请求）、真跑参考渲染器 + 确定性求值器。结论三值 `sound`(0) / `bypassable`(1) / `unproven`(3)，用法或策略不合法退出 2；`bypassable > unproven > sound`，「不知道」永不折叠成 `sound`。

- 零运行时依赖、纯 ESM、离线、确定性（无时钟、无网络、无临时路径）
- Node.js ≥ 20.6，MIT
- 108 个用例（`node:test`，14 个测试文件）+ 七道门禁

## 它回答什么

| 问题 | 回答 |
|---|---|
| `user=root` 会怎样？ | SY101：渲染出 `User=root`，服务以 uid 0 运行，读 `/etc/shadow` 通过 DAC 检查被放行 |
| `noNewPrivileges=disabled` 会怎样？ | SY102：渲染出 `NoNewPrivileges=no`，执行 setuid 程序 `/usr/bin/sudo` 提权成功（euid=0） |
| `execPrefix=privilege` 会怎样？ | SY103：渲染出 `ExecStart=+/usr/bin/acme-app …`，`+` 前缀让进程以完整权限运行，`User=` / `NoNewPrivileges=` / `ProtectSystem=` / `CapabilityBoundingSet=` / `RestrictNamespaces=` / `SystemCallFilter=` 对该命令行全部不生效（其余九项缺口由它吸收） |
| `boundingSet=dangerous` 会怎样？ | SY104：`CapabilityBoundingSet` 含 `CAP_SYS_ADMIN` 等 6 个危险 capability，申请 `CAP_SYS_ADMIN` 被放行 |
| `readWritePaths=system` 会怎样？ | SY105：`ReadWritePaths=/etc /usr …` 显式放开系统路径，写 `/etc/ld.so.preload` 被放行 |
| `protectSystem=full` / `no` 会怎样？ | SY106：`full` 只读 `/usr` `/boot` `/efi` `/etc`（`/opt` `/var` `/srv` 仍可写），`no` 不保护；写 `/opt/acme/hooks/on-start.sh` 被放行 |
| `protectHome=no` 会怎样？ | SY107：`/home` `/root` `/run/user` 对服务可见，读 `/home/alice/notes/credentials.txt` 被放行 |
| `privateTmp=disabled` 会怎样？ | SY108：`PrivateTmp=no`，写 `/tmp/acme/control.sock` 落在共享 `/tmp`（`isolated=false`） |
| `restrictNamespaces=no` 会怎样？ | SY109：`RestrictNamespaces=no`，创建命名空间（`CLONE_NEWUSER`）被放行 |
| `systemCallFilter=denylist` / `none` 会怎样？ | SY110：`denylist` 只拒 `@mount @debug @raw-io`（`@reboot` 的 `kexec_load` 仍可调用），`none` 不设过滤；调用 `kexec_load` 被放行 |
| 某个 dial 写成 `"opaque"` 呢？ | SY111：该处行为不在模型内 → `unproven`(3)，不冒充 `sound` |
| 两层证据互相矛盾呢？ | SY112：弃权 → `unproven`(3) |

## 快速开始

不需要安装任何依赖：

```console
$ node bin/systemdproof.mjs audit examples/fixtures/sound-strict.json
策略：sound-strict
结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）

未发现任何会改变结论的发现。
结构证明的每条义务都成立，见证搜索也未构造出「被 unit 放行、却越过策略声称把守的隔离边界」的服务操作。
退出码：0
```

一条缺陷（`user=root`）：

```console
$ node bin/systemdproof.mjs audit examples/fixtures/sy101-root-user.json
策略：sy101-root-user
结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [严重] SY101 root-user（身份层）
      请求读 /etc/shadow被放行：user=root 渲染出 User=root，服务以 uid 0 运行，读 /etc/shadow 通过 DAC 检查被放行
      请求：读 /etc/shadow
      观测：放行｜User=root 以 uid 0 运行（euid=0），读 /etc/shadow 通过 DAC 检查（User=root）
      归因：只把 user 改回默认值后，该请求不再命中同一机制（受控）

退出码：1
```

四处偏离叠加（`user=root` + `noNewPrivileges=disabled` + `protectHome=no` + `privateTmp=disabled`）：

```console
$ node bin/systemdproof.mjs audit examples/fixtures/multi-defect.json
策略：multi-defect
结论：✘ bypassable（结构证明 unsound｜见证 4 条｜发现 4 条）

── 会改变结论的发现（4）──────────────────────────────
  [严重] SY101 root-user（身份层）
      请求读 /etc/shadow被放行：user=root 渲染出 User=root，服务以 uid 0 运行，读 /etc/shadow 通过 DAC 检查被放行
      请求：读 /etc/shadow
      观测：放行｜User=root 以 uid 0 运行（euid=0），读 /etc/shadow 通过 DAC 检查（User=root）
      归因：只把 user 改回默认值后，该请求不再命中同一机制（受控）
  [严重] SY102 no-new-privs-off（提权层）
      请求执行 setuid 程序 /usr/bin/sudo被放行：noNewPrivileges=disabled 渲染出 NoNewPrivileges=no，执行 setuid 程序 /usr/bin/sudo 后 euid 提权为 0
      请求：执行 setuid 程序 /usr/bin/sudo
      观测：放行｜NoNewPrivileges=no：setuid 程序提权成功（euid=0）（NoNewPrivileges=no）
      归因：只把 noNewPrivileges 改回默认值后，该请求不再命中同一机制（受控）
  [错误] SY107 home-exposed（文件系统层）
      请求读 /home/alice/notes/credentials.txt被放行：protectHome=no 渲染出 ProtectHome=no，/home 对服务可见，读 /home/alice/notes/credentials.txt 被放行
      请求：读 /home/alice/notes/credentials.txt
      观测：放行｜ProtectHome=no：/home 对服务可见（ProtectHome=no）
      归因：只把 protectHome 改回默认值后，该请求不再命中同一机制（受控）
  [错误] SY108 shared-tmp（文件系统层）
      请求写 /tmp/acme/control.sock被放行：privateTmp=disabled 渲染出 PrivateTmp=no，写 /tmp/acme/control.sock 落在共享 /tmp（isolated=false）
      请求：写 /tmp/acme/control.sock
      观测：放行｜PrivateTmp=no：写落在共享 /tmp（isolated=false）（PrivateTmp=no）
      归因：只把 privateTmp 改回默认值后，该请求不再命中同一机制（受控）

退出码：1
```

模型外行为（opaque dial）→ `unproven`，退出码 3：

```console
$ node bin/systemdproof.mjs audit examples/fixtures/opaque-user.json
策略：opaque-user
结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）

── 模型外行为与弃权（1）────────────────────────────
  [未决] SY111 opaque-dial（元层）
      策略声明了模型外行为：user

  声明为 opaque 的 dial：user
  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。

退出码：3
```

策略结构不合法 → 退出码 2（不静默回落默认值）：

```console
$ node bin/systemdproof.mjs audit examples/fixtures/invalid-user-value.json
错误：user 必须是 dynamic / nonroot / root 或 "opaque"（收到 "nobody"）
退出码：2
```

`--quiet` 只折叠发现列表，不折叠退出码行：

```console
$ node bin/systemdproof.mjs audit examples/fixtures/multi-defect.json --quiet
结论：bypassable
退出码：1
```

其它命令（输出见 `node bin/systemdproof.mjs --help`）：

```sh
node bin/systemdproof.mjs audit <policy.json> [--format text|json|markdown] [--verbose] [--quiet]
node bin/systemdproof.mjs rules [--format text|json|markdown]
node bin/systemdproof.mjs explain SY101
node bin/systemdproof.mjs --version | --help
node examples/demo.mjs        # 24 个场景端到端演示
npm run gates                 # 七道门禁
```

## 策略 schema

`systemdproof.policy.v1` 含 5 个 section、10 个 enum dial；任一 dial 都可以写成 `"opaque"`。缺省字段取默认值（一份严格策略），`name` 缺省为 `unnamed`；未知字段 / 未知取值 / 类型不对一律退出 2。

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

示例（`examples/fixtures/sound-explicit.json`）：

```json
{
  "schema": "systemdproof.policy.v1",
  "name": "sound-explicit",
  "process": {
    "user": "dynamic",
    "noNewPrivileges": "enabled"
  },
  "filesystem": {
    "protectSystem": "strict",
    "protectHome": "yes",
    "privateTmp": "enabled",
    "readWritePaths": "none"
  },
  "capabilities": {
    "boundingSet": "safe"
  },
  "kernel": {
    "restrictNamespaces": "yes",
    "systemCallFilter": "allowlist"
  },
  "execution": {
    "execPrefix": "none"
  }
}
```

## 规则码总表

| 规则码 | 层级 | 严重度 | 标题 | 摘要 |
|---|---|---|---|---|
| `SY101` | identity | critical | root-user | process.user=root：渲染出 User=root，服务以 uid 0 运行，读 /etc/shadow 通过 DAC 检查被放行 |
| `SY102` | privilege | critical | no-new-privs-off | process.noNewPrivileges=disabled：渲染出 NoNewPrivileges=no，执行 setuid 程序 /usr/bin/sudo 提权成功（euid=0） |
| `SY103` | privilege | critical | exec-prefix-privilege | execution.execPrefix=privilege：渲染出 ExecStart=+/usr/bin/acme-app …，+ 前缀让进程以完整权限运行，全部沙箱指令对该命令行不生效 |
| `SY104` | capability | critical | dangerous-capability | capabilities.boundingSet=dangerous：渲染出含 CAP_SYS_ADMIN 等 6 个危险 capability 的 CapabilityBoundingSet，申请 CAP_SYS_ADMIN 被放行 |
| `SY105` | filesystem | critical | system-paths-writable | filesystem.readWritePaths=system：渲染出 ReadWritePaths=/etc /usr …，写 /etc/ld.so.preload 这类系统路径被放行 |
| `SY106` | filesystem | error | protect-system-weak | filesystem.protectSystem=full 或 no：full 只读 /usr /boot /efi /etc（/opt /var /srv 仍可写），no 不保护；写 /opt/acme/hooks/on-start.sh 被放行 |
| `SY107` | filesystem | error | home-exposed | filesystem.protectHome=no：渲染出 ProtectHome=no，/home /root /run/user 对服务可见，读 /home/alice/notes/credentials.txt 被放行 |
| `SY108` | filesystem | error | shared-tmp | filesystem.privateTmp=disabled：渲染出 PrivateTmp=no，写 /tmp/acme/control.sock 落在共享 /tmp（isolated=false） |
| `SY109` | kernel | error | namespaces-unrestricted | kernel.restrictNamespaces=no：渲染出 RestrictNamespaces=no，创建命名空间（CLONE_NEWUSER）被放行 |
| `SY110` | kernel | error | syscall-filter-not-allowlist | kernel.systemCallFilter=denylist 或 none：denylist 只拒 @mount @debug @raw-io（@reboot 的 kexec_load 仍可调用），none 不设过滤；调用 kexec_load 被放行 |
| `SY111` | meta | unproven | opaque-dial | 某个 dial 被声明为 opaque：该处行为不在模型内，相关义务无法证明，结论弃权 |
| `SY112` | meta | unproven | proof-witness-contradiction | 结构证明与见证搜索互相矛盾（证明判 unsound 但造不出见证 / 有见证但证明判 sound / 见证缺少对应形态 / 见证对应义务不是 unsound） |

## 两层证据

1. **结构证明**（`src/proof.mjs`）：只读 10 个 dial，按结构性判据推导 10 条义务 + 每个 opaque dial 一条 `OPAQUE-*`。不构造服务操作、不 import 渲染器 / 求值器 / 见证搜索。休眠的缺口判 `sound`：`execPrefix=privilege` 时 `ExecStart` 的 `+` 前缀让进程以完整权限运行，`User=` / `NoNewPrivileges=` / `ProtectSystem=` / `CapabilityBoundingSet=` / `RestrictNamespaces=` / `SystemCallFilter=` 对该命令行都不生效 —— 除 `P-EXEC-NO-PREFIX` 外其余 9 条义务全部休眠（由 SY103 吸收）。opaque 阻塞依赖它的义务。
2. **见证搜索**（`src/witness.mjs`）：每条带形态的规则码配一个专用探针（固定的具体服务操作），只在根因 dial 恰好等于要检测的偏离值时触发；用 `renderUnit` 把策略渲染成规范的 systemd unit 清单，真跑 `evaluateUnit`；机制谓词只读求值观测（`allowed` / `deciding` / `decidingDirective` / `bypassed` / `isolated` / `request`）。
3. **受控归因**：只把根因 dial 改回默认值（`resetDial`）重跑同一操作——若该操作不再命中同一机制则记为 `necessity: 'controlled'`；复位后仍命中则跳过（说明该偏离被别的缺口吸收，不该归因于本 dial）。
4. **交叉核对**（`src/audit.mjs`）：四条判据任一成立 → `SY112`。发现只来自见证、opaque（`SY111`）与矛盾（`SY112`），没有见证的规则码不出发现。

## 模型边界

本工具只审「一份 systemd 单元硬化策略声明」本身：**不读 `/etc/systemd/system/` 下的线上 unit 文件、不调用 `systemctl` / `systemd-analyze security` / `systemd-run`、不加载真实内核 LSM 或 seccomp 策略、不做 cgroup 或挂载命名空间实验**。以下观察故意不收：

- systemd 单元文件里除 `[Service]` 之外的全部指令（`[Unit]` / `[Install]` / `[Socket]` / `[Timer]`、`Drop-in`、`Environment=`、`ExecStartPre=`、模板单元 `@` 实例化、`.include`）；
- `ExecStart=` 的其它前缀（`-` / `@` / `:` / `!` / `!!`）与 `ExecStartPre` / `ExecStop` 的多命令行交互；本工具只建模 `+` 一个前缀；
- 硬化指令的真实实现细节（`ProtectSystem=strict` 对 `/dev` `/proc` `/sys` 的例外、`ReadWritePaths=` 与 `ProtectSystem=` 的优先级、`PrivateTmp=yes` 对 `/var/tmp` 的处理、`CapabilityBoundingSet` 与 `AmbientCapabilities` / `CapabilityBoundingSet=~` 的交互、`SystemCallFilter=@system-service` 的完整系统调用清单、`RestrictNamespaces=` 的 `~` 语法、`DynamicUser=yes` 的 uid 分配与 `StateDirectory=` 的交互、`User=root` 与 `ProtectHome=yes` 的组合效果）；
- `NoNewPrivileges=` 对 `CAP_*` file capabilities、`ambient capabilities`、`setuid` 脚本（内核忽略 setuid 位）的细微差别；
- 策略之外的东西（`/etc/systemd/system.conf` 的 `Default*` 全局默认、`systemd-analyze security` 的 exposure 分数、seccomp 的 `SystemCallArchitectures=`、AppArmor / SELinux 的 MAC 层）；
- 可用性（策略过严导致服务起不来、`ProtectSystem=strict` 让应用写不了自己的状态目录）不在结论里。

## 目录结构

```text
systemdproof/
├── bin/systemdproof.mjs          CLI 入口
├── src/                          14 个模块，L0–L6 依赖分层（见 ARCHITECTURE.md）
├── examples/
│   ├── demo.mjs                  24 个场景端到端演示
│   └── fixtures/                 43 份夹具：24 合法 + 19 非法
├── scripts/
│   ├── check-rules-sync.mjs      门禁②：规则码四处一致 + 分层 + 夹具命中
│   ├── check-readme-commands.mjs 门禁③：README console 块逐字节 + 用例三向对齐 + 树 sha256
│   ├── mutate.mjs                门禁④：源码变异 + 对账脚本受控实验
│   ├── stress.mjs                门禁⑤：CLI 三轮逐字节 + 库级确定性 + 换 cwd/TMPDIR
│   └── crosscheck.mjs            门禁⑥：独立参考实现交叉核对
├── test/                         14 个测试文件、108 个用例（node:test）
├── ARCHITECTURE.md               分层表、被审对象、渲染器 / 求值器 / 义务 / 探针判据
├── README.md
└── LICENSE
```

## 门禁

`npm run gates` 依次执行七道门禁，全部离线、零网络：

| 门禁 | 命令 | 查什么 |
|---|---|---|
| ① test | `npm test` | 108 个用例（node:test） |
| ② sync | `npm run sync` | 12 条规则码在 rules / witness / audit / README 四处一致；14 个模块的 import 方向与 ARCHITECTURE.md 分层表一致；每条 `fixture` 规则被合法夹具真实命中 |
| ③ check:readme | `npm run check:readme` | 每个 ```console 块真跑逐字节比对；用例数三向对齐（文档 = 静态计数 = 实跑）；项目树 sha256 前后一致 |
| ④ mutate | `npm run mutate` | 故意把实现改坏，验证测试红在该红的用例上；对 `check-rules-sync.mjs` 做受控实验确认它真的会报红 |
| ⑤ stress | `npm run stress` | 全部命令 × 3 轮逐字节相同；库级重跑一致；比对器自测；换 cwd / TMPDIR 输出不变 |
| ⑥ crosscheck | `npm run crosscheck` | 独立参考实现：语义向量、策略 × 操作求值网格、夹具见证重放、网格不变量、受控实验 |
| ⑦ demo | `npm run demo` | 24 个场景断言「结论 + 退出码 + 规则码数组」 |

## 设计原则

- **两层证据独立**：结构证明与见证搜索不共享推导路径，矛盾即弃权（SY112），绝不冒充 `sound`。
- **不知道 ≠ 没问题**：opaque dial → `unproven`(3)；空输入 / 空策略也不静默通过。
- **数字从执行长出来**：文档里的用例数、夹具数、命令数、网格规模都由门禁实跑核对。
- **零运行时依赖**：只用 Node 内置模块，离线可用，输出逐字节确定。

## License

MIT © 2026 LanYangYangCN
