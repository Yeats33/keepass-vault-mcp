# grant_lab 脱敏报告（任务 111，最终归档）

本报告只含命令、判定、计数、状态名与检查名，不含任何秘密：没有主密码、口令、派生密钥、私钥、nonce、grant_id，也没有随机值。设计与用法见 `README.zh.md`。

## 1. 结论

| 项目 | 结果 |
|---|---|
| `./run.sh all`（2026-12-14 01:16–01:17，用时 59 秒） | 汇总 **PASS**，退出码 0；四个阶段的 stderr 均为空、退出码均为 0 |
| 阶段 1 内核能力探测 | PASS |
| 阶段 2 可行性 | PASS |
| 阶段 3 测试 | PASS，**480/480**（单元 149 + 多进程集成 331），失败列表为空 |
| 阶段 4 原回归 | PASS，**72 / 103 / 129**，三轮输出与原记录 JSON 逐字段相同 |
| 负对照 `./run.sh test inject-failure` | FAIL（149 通过 + 1 项注入失败），退出码 **1** |
| 负对照 `./run.sh all inject-failure` | 汇总 FAIL（只有阶段 3 为 FAIL，退出码 1），整体退出码 **1** |
| 用法错误（4 种） | 退出码 **2** |
| 只读引用（approval_lab 11 个文件 + `vault.py`） | 哈希全部未变；`approval_lab/run.sh` 权限仍为 0644 |

各轮次数字：

- 上一次归档（合并反馈四项之前）：383/383。
- 协调端在服务改动后独立复验：服务改动 31/31，状态机 148/148，旧集成套件 368/383（尚未适配）。
- 本次适配后：480/480。单元测试为 149 项，比 148 多出的 1 项是新增的"确认开租约绑定发起时的 grant_id"。

## 2. 执行的命令

以下命令都在 `grant_lab/` 下执行，每个 shell 都先做 `umask 077; ulimit -c 0`。

| 命令 | 结果 | 退出码 |
|---|---|---|
| `./run.sh probe` | PASS（上一段工作中执行） | 0 |
| `./run.sh feasibility` | PASS（上一段工作中执行） | 0 |
| `./run.sh test`（适配完成后首跑） | PASS 480/480，内部计时 38.3 秒 | 0 |
| `./run.sh all`（正式证据） | 汇总 PASS；阶段 3 内部计时 36.7 秒 | 0 |
| `./run.sh test inject-failure` | FAIL，`harness:injected_failure` | 1 |
| `./run.sh all inject-failure` | 汇总 FAIL（输出在 `evidence/negative-control/`） | 1 |
| `./run.sh bogus`、`./run.sh test extra`、`./run.sh probe inject-failure`、`./run.sh test inject-failure x` | 用法错误 | 2 |

按协调端要求，整套只在适配完成后跑了一次 `test` 和一次正式 `all`，再加两个负对照，没有反复重跑。

## 3. 阶段结果

### 阶段 1：内核禁换出能力探测（`evidence/stage1-probe.json`）

- `mlockall(CURRENT|FUTURE|ONFAULT)` 成功。锁前有 66 个驻留 VMA 未锁，锁后为 0；`vm_swap_kb` 为 0，`dumpable` 为 0，core 限制为 `[0, 0]`。
- memfd_secret：读写往返成功；映射带 VM_LOCKED 与 dontdump 标志；swap 为 0。经 `/proc/pid/mem` 读取被拒，`process_vm_readv` 被拒；同时对照组的普通内存可读，证明检测方法本身有效。擦除后确认为零。
- 打开模板 KDBX（AES-256，Argon2，64 MiB，KDF 约 0.85 秒）之后：swap 为 0，未锁驻留 VMA 为 0，仍不可转储。
- 网络接口只有 `lo`。宿主配置了 swap（`host_swap_configured=true`，SwapTotal 约 8 GiB），这一项只作信息记录。

### 阶段 2：可行性（`evidence/stage2-feasibility.json`）

- 钉住哈希复用 approval_lab 的 EIP-191：签名往返成功，篡改被拒。
- 派生密钥：可以用口令打开候选库；以派生密钥修改并保存时 KDF 盐不变、派生密钥稳定、长度 32 字节；错误密钥被拒；可在绑定组内新建条目。
- 实验时钟只读视图：读到的值跟随控制端，视图不可写，fd 为 O_RDONLY。真实时钟的返回形态正确。
- pty：子进程能读取输入，且不回显。fork 子进程可以共享 memfd_secret 中的秘密，擦除后为零。
- restrict 之后 exec 被拒，seccomp 模式为 2。结束时 swap 为 0、未锁驻留为 0、不可转储。

### 阶段 3：测试（`evidence/stage3-checks.json`）：480/480

| 类别 | 通过/总数 | 覆盖内容 |
|---|---|---|
| auth_required | 26/26 | 本人认证：错误口令；无效请求不弹提示；白名单越出绑定组被拒；固定 TTL；派生密钥从暂存区提升为有效；口令不回显；空闲终端不回显 |
| principal_whitelist | 40/40 | 单一主体：beta 只看到状态工具；越范围、篡改参数被拒；未列入白名单或别组的条目被拒；签给其他主体的审批被拒 |
| append_default | 41/41 | 新增追加默认可用；过期修订冲突；读角色只有 inspect 与审批使用；管理操作无租约时被拒 |
| mcp_protocol | 8/8 | 初始化、ping、解析错误、未知方法 |
| manage_lease | 40/40 | 显式管理 1..60 秒；ALLOW 只在主人终端输入；第 59 秒仍有效、正好 60 秒失效；end_manage；不影响默认追加 |
| lease_binding | 29/29 | 合并反馈第 1 项（单元与进程级） |
| eip191_single_use | 34/34 | 单次使用、重放、篡改、高 s、外来签名者、有效期、超出父授权、并发双花只成功一次；过期修订在预留时冲突且不消耗 nonce |
| credential_use_eip191_only | 38/38 | 合并反馈第 3 项 |
| boundary | 35/35 | 第 1 天与第 7 天、剩 72h/24h/1h、TTL 前 1 纳秒可用、正好 TTL 时失效、不滑动；租约与审批都受父授权截止约束 |
| status_reminders | 30/30 | 剩余时间状态；72h/24h/1h 提醒各一次；到期通知一次；主体视图的提醒级别 |
| clock_rollback | 16/16 | 墙钟回拨 0.5 秒容忍、2 秒判回拨；boot 回拨；墙钟冻结而 boot 前进；恢复时钟不复活授权；墙钟前跳计入到期 |
| cross_generation_replay | 20/20 | 重新认证时停住的票据或审批（使用前、提交前）一律拒绝，预留的 nonce 永不完成；新一代中重放被拒；租约不带入新一代；被杀实例签出的审批无效 |
| concurrent_revoke_commit | 19/19 | 撤销先于提交时不写库；提交先于撤销时串行化；锁定杀掉停住的工作进程；随机化 8 轮竞争 |
| inflight_cancel | 18/18 | 合并反馈第 2 项（进程级） |
| early_invalidation | 30/30 | 撤销、锁定、SIGKILL 后重启、正常关闭、SIGTERM、主人挂断、boot_id 变化、重启后启动；之后重新认证可用 |
| real_clock_smoke | 7/7 | 真实时钟：固定 TTL；inspect；旧直调被拒；配套真实时钟审批进程签出的审批可用；实验审批进程签出的审批被拒；关闭 |
| memory_protection | 26/26 | 服务、工作进程、审批进程、生成进程、控制端：全部锁定、swap 为 0、不可转储、seccomp=2；密钥在 memfd_secret 中且经 `/proc/pid/mem` 读取被拒；被杀工作进程有计数 |
| no_leak | 15/15 | 扫描器正对照；主人、MCP、pty、审批通道转录；`/scratch` 文件；子进程输出；命令行；环境；最终报告 |
| grant_issue | 2/2 | 单元测试：签发 |
| schema_integrity | 6/6 | 单元测试：表结构约束 |

### 阶段 4：原回归（`evidence/stage4-regress.json`、`evidence/regress-round*.{json,stderr,rc}`）

原 `approval_lab/run.sh` 三轮（权限仍为 0644，由 `/bin/bash` 执行）：

| 轮次 | 检查数 | 判定 | 与原记录 JSON 逐字段相同 | stderr | 退出码 |
|---|---|---|---|---|---|
| 1 | 72 | PASS | 是 | 空 | 0 |
| 2 | 103 | PASS | 是 | 空 | 0 |
| 3 | 129 | PASS | 是 | 空 | 0 |

## 4. 合并反馈四项：实现与证明

### 4.1 管理操作与借租约追加的票据绑定原 lease_id

**实现**

- 签发票据时，管理操作和读角色借租约的新增追加会记录当时的 `lease_id`。截止时间取三者最早者：签发后 30 秒、父授权到期、租约到期（墙钟与 boot 各一份）。
- 唯一的提交点在同一个写事务内要求：`lease_id` 与签发时相同，并且两种时钟都未过截止。
- 新开租约会把旧租约置为 replaced。确认开租约时绑定发起时的 `grant_id`。

**证明**

进程级测试中，vault 工作进程停在提交前门控点 R：

- 正对照：同一租约内放行后保存（`held_ticket_same_lease_saved`）。
- 提前 end_manage 后重开，旧票被拒且什么都不写（`end_then_reopen_rejects_held_ticket` / `_nothing_written`）。
- 租约到期后重开，旧票被拒（`expiry_then_reopen_rejects_held_ticket`）。
- 超过 30 秒上限时，即使租约仍剩 30 秒，旧票也被拒（`held_ticket_past_30s_cap_denied_while_lease_active`）。
- 默认追加不借租约，不受租约变化影响（`held_default_append_unaffected_by_lease_changes`）。
- 读角色借租约的追加，重开后被拒；在当前租约下则保存（`read_role_borrowed_append_rejected_after_reopen` / `read_role_append_under_current_lease_saved`）。
- 单元测试：`unit_open_lease_bound_to_confirming_grant`（发起确认时那一代的 grant_id 不能给新一代开租约）。

### 4.2 revoke 取消在途认证，end_manage 取消在途确认，迟到者不能复活

**实现**

- 取消的步骤：标记、SIGKILL、当场同步 `waitpid`；恢复主人终端的空闲不回显模式并丢弃缓冲（`TCIOFLUSH`）；丢弃结果；清零暂存密钥；回复 `cancelled`。
- `revoke` 取消认证与确认，`end_manage` 取消确认，`lock` 与 `shutdown` 取消全部在途工作进程。
- 认证进程只写暂存区。服务签发父授权并落盘之后，才提升为有效密钥。

**证明**（inflight_cancel，18 项，全部为多进程）

- 等待口令时撤销：认证被取消。迟到键入真实主密码后：
  - 不产生授权，暂存区与有效区都为空；
  - 工具只剩状态；
  - 不回显；
  - 不会被下一次提示读到：下一次输入错误口令仍被拒。
- 认证进程已把派生密钥写入暂存区（停在 K）时撤销：暂存密钥被清零，未提升、未签发（`late_key_write_not_promoted`）。
- 等待口令时锁定：认证被取消，迟到口令无效。
- 等待 ALLOW 时 end_manage：确认被取消，迟到的 ALLOW 不开租约，管理操作被拒。
- 确认进程已读到 ALLOW（停在 C）时 end_manage：确认结果被丢弃，终端回到不回显。
- 等待 ALLOW 时撤销：迟到的 ALLOW 不会带到重新认证后的新授权（新授权的租约为 0）。
- 正对照：正常输入 ALLOW 后改名保存。
- 门控服务的证据记录被杀工作进程 7 个，全部计入。

### 4.3 凭据实际使用只经一次 EIP-191

**实现**

- 操作集中已没有 `use`，`kv100_use` 不列出，任何调用都被拒绝。
- `kv100_approved_use` 的参数必须恰好是 `{approval, signature}`，签名必须是 `0x` 加 130 位十六进制，否则在接触状态库之前就拒绝。
- 修订在三处复核：预留、实际使用前、提交。

**证明**

- credential_use_eip191_only（38 项）：
  - 旧直调 4 种形状全部被拒：只给范围、带修订、带审批字段、由 beta 调用。
  - `approved_use` 缺签名、空签名、null、`"0x"`、格式正确的零签名、缺审批、空参数，全部被拒，且不消耗 nonce、不写库。
  - 同一审批配合法签名恰好成功一次，重放被拒。
  - inspect 与默认追加保留。
  - 审批工作进程停在使用前（U）或提交前（R）时修订被改：结果为 `conflict`，nonce 已消耗、永不完成，重放仍被拒。
  - 两处都停住、修订不变时，放行后成功（正对照）。
- eip191_single_use 中：过期修订在预留时 `conflict`，不消耗 nonce。
- 所有正向凭据使用都改为经签名审批，覆盖第 1 天、第 7 天、TTL 前 1 纳秒、回拨前后、重启后和真实时钟。

### 4.4 test/all 检查失败退出非零

**实现**

- `main.py` 中，test、test-inject、probe、feasibility 只在判定为 PASS 时以 0 退出。probe 与 feasibility 新增了判定函数。
- `run.sh` 的 `all`：每个阶段都要判定 PASS、stderr 为空、退出码为 0，汇总不通过就以 1 退出。
- 回归阶段与原记录逐字段比对。

**证明**

- 正式运行退出码为 0。
- 两个负对照退出码为 1。
- 四种用法错误退出码为 2。

## 5. 本次 checks.py 适配要点（没有降低任何安全要求）

**每种工作进程一套门控**

- 门控点：vault 在提交前（R）；approved 在使用前（U）和提交前（R）；auth 在写入暂存密钥后（K）；confirm 在读到回答后（C）。
- 被杀的工作进程只在本地计数中去掉，绝不多写放行信号 G，避免误放后续工作进程。

**测试用例的改动**

- 旧的 `kv100_use` 正向用例全部改为经独立审批进程签名的 `approved_use`。
- `stale_revision` 由"拒绝"改为两项更严格的断言："预留时冲突"加"不消耗 nonce"。
- "正好 TTL 时直调被拒"改为"到期前签出的审批在正好 TTL 时被拒"。
- boot 回拨、墙钟冻结、撤销、锁定、重启等用例，都在时钟或状态变化**之前**先签好审批。这样被拒的原因只可能是失效检测，而不是审批时间窗。
- 真实时钟冒烟改为配套的真实时钟审批进程（服务只信任它的公钥），并新增两项：旧直调被拒、实验审批进程签出的审批被拒。

**新增**

- 四组测试：`credential_only`、`lease_binding`、`inflight_cancel`、`revision_rechecks`。
- A 组新增"派生密钥从暂存区提升"和"空闲终端不回显"两项。

**负测与正对照**

旧的每一项负测都保留，或被等价、更严格的断言取代。每组负测都配有正对照：同租约保存、新租约保存、正常 ALLOW、修订不变时放行成功、当前一代审批可用。

## 6. 先前发现并修复的问题（前几段工作）

1. **SIGTERM 收尾**
   - 信号处理器改为抛出 `Stop(BaseException)`，不会被通用的 `except Exception` 吞掉。
   - 显式解除 SIGTERM 屏蔽；收尾期间忽略第二个 SIGTERM。
   - `stop()` 先等工作进程确实退出，再擦除秘密内存，避免 SIGKILL 送达之前的最后几条指令仍写共享秘密区。
   - 协调端已独立验证 SIGTERM 15 次、重启 14 次。
2. **原回归阶段报 126**：原因是 `approval_lab/run.sh` 权限为 0644 而不可执行。现改为由 `/bin/bash` 显式执行，不改它的权限。
3. **环境检查**：bubblewrap 的 `--chdir` 会设置 `PWD`。控制端环境的期望值改为 run.sh 的三项 `--setenv` 加上 `PWD=/scratch`；子进程仍只有三项。
4. **退出码**：`test` 与 `all` 在失败时原本以 0 退出，已按 4.4 修正。

## 7. 内存与无泄漏证据（阶段 3）

**内存**

- 主服务：锁定 55 952 kB，swap 为 0，未锁驻留为 0。46 个工作进程（approved 17、auth 11、confirm 4、vault 14）中，swap、未锁驻留、可转储的最大值都是 0，证据无缺失。
- 门控服务：83 个正常结束的工作进程，另有 7 个被取消或锁定杀掉（单独计数）。正常结束者的各项指标同上。
- 审批进程锁定 35 544 kB，生成进程 128 136 kB，控制端 40 632 kB，三者 swap 均为 0、不可转储。

**门控统计**

| 种类 | 扣住次数 | 自动放行次数 |
|---|---|---|
| vault | 37 | 5 |
| approved | 6 | 4 |
| auth | 1 | 26 |
| confirm | 1 | 9 |

随机化撤销竞争 8 轮，结果为：present 9、saved 8、conflict 5、denied 3。

**无泄漏扫描**

- 金丝雀：11 个秘密，34 种编码形态。
- 扫描范围：
  - 转录 34 份（主人 8、MCP 16、pty 8、审批 2），共 234 035 字节；
  - `/scratch` 文件 22 个，共 184 320 字节；
  - 命令行 21 条；
  - 环境读取 10 次，全部不可读。
- 主人终端上的主密码提示共 51 次。
- 结果：没有命中。

**进程与环境**

- 启动的进程：service 8 次、approver 2 次、make 1 次。
- 子进程环境只有 `HOME`、`LC_ALL`、`MALLOC_ARENA_MAX` 三项。

## 8. 限制（残余风险）

详见 `README.zh.md` 第 10 节，要点如下：

1. 主密码在短期 auth 工作进程中会成为 Python `str`，无法原地清零。缓解办法是 mlockall、不可转储、seccomp、做完即退出；但具备 CAP_SYS_PTRACE 的 root 在进程存活期间仍可读取其普通堆内存。
2. HMAC 证明在提交复核之前就已算出。冲突时结果不返回，但真实的外部副作用无法回滚。
3. 取消后迟到的键入，会在内核 tty 缓冲中停留到下一个 0.25 秒 tick 或下一次提示。
4. 服务退出后主人 pty 保持不回显。
5. 门控只用于实验，生产形态必须去掉。
6. 宿主配置了 swap。本实验只证明自己进程的页不进 swap；memfd_secret 加 mlock 挡不住内核、DMA 或冷启动攻击；休眠未测试。
7. 主人、审批签名设备、依赖方、通知都是合成替代。真实时钟冒烟没有覆盖真实 NTP 回拨，也没有覆盖真实主机重启。

## 9. 使用与复跑

见 `README.zh.md` 第 9 节。最短路径：在 `grant_lab/` 下执行 `./run.sh all`，看退出码与 `evidence/summary.json`。

## 10. 清理与现场核对

**本实验本身**

- 合成库、数据库、主密码、派生密钥、审批私钥都只存在于沙箱 tmpfs 与进程内存中，运行结束即销毁。
- 本次没有在 `/tmp`、`/dev/shm` 留下任何文件。

**最终核对**

- 我启动的进程已全部结束。
- 核对时看到其他沙箱运行：一个 `main.py test` 实例，以及一个内联 run.sh 副本加独立判定脚本的运行。它们不是我启动的，判断为协调端在复验，我未干预，它们已自行结束。
- `/dev/shm/kv111-route.*` 和 `/tmp/systemd-private-*-kv100.service-*` 不是本实验产生的，未触碰。
- 只读引用的哈希（前 16 位）全部未变：
  - approval_lab：checks.py 3ddf3e9c02f81a80、crypto.py 5d82b7067f7c912a、main.py e2009a591d9e28ff、protocol.py 3e235d54774d2929、reviewer.py 12819fcfc5565e67、server.py 20904d43f24345a8、synthetic.py de355073238b2f73、round1.json b12d5e315bade692、round2.json 63545e9a0dab9ede、round3.json a7e288f63f0012b9、run.sh 1f55bee3f4f283f7（权限 0644）；
  - vault.py：44a8959061e90a37。
- git 未跟踪列表与会话开始时一致（`grant_lab/` 原本就是未跟踪目录）。没有提交、推送或部署，没有安装或修改任何包与系统配置。

## 11. 偏差披露

**1. harness 插件生成的 `.omc` 状态目录**

harness 中的 OMC 插件钩子会在 shell 当前工作目录下写入 `.omc/state/...`，内容是会话节流、检查点与会话状态，不含实验数据或秘密。由于我的 shell 曾停留在以下目录，产生了四个这样的目录：

| 路径 | 生成时间 |
|---|---|
| `approval_lab/.omc/` | 2026-12-13 19:14 |
| `.venv/lib/python3.13/site-packages/pykeepass/.omc/` | 2026-12-13 19:23 |
| `grant_lab/.omc/` | 2026-12-13 19:27 |
| `grant_lab/evidence/.omc/` | 2026-12-14 01:17 |

- 影响：approval_lab 的原文件与哈希不受影响，也不影响 pykeepass 的导入。
- 处理：我尝试删除这四个目录，被权限审查拒绝，因此**原样保留**，没有用其他方式绕过。如需清理，请由用户确认后删除这四个确切路径。
- 之后我把 shell 固定在工作区根目录，避免再生成。工作区根目录的 `.omc/` 在本任务开始前就已存在，未触碰。

**2. 临时文件**

前几段工作中曾创建并随后删除 `/tmp/grantlab-vma-debug.py`（VMA 调试脚本），以及 `/dev/shm/.gl-out.json`、`/dev/shm/.gl-err`（阶段输出的临时副本）。三者现在均不存在。

**3. 记忆检索**

在"停止使用共享记忆"的指示之前，曾执行过一次记忆检索。其结果未被使用，也未被引用。

**4. `.claude`**

一次会列出 `.claude` 的命令已被用户拒绝，此后没有任何访问。

## 12. 证据文件

`grant_lab/evidence/` 下的文件：

| 文件 | 说明 |
|---|---|
| `stage0-approval-round{1,2,3}.{json,stderr}` | 首日基线，保留不动 |
| `stage1-probe.{json,stderr,rc}`、`stage2-feasibility.*`、`stage3-checks.*`、`stage4-regress.*` | 本次正式运行 |
| `regress-round{1,2,3}.{json,stderr,rc}` | 原回归三轮输出 |
| `summary.json` | 汇总 PASS |
| `negative-control/` | `test-inject.{json,stderr,rc}`（退出码 1）、`all-inject.{stdout,rc}`（退出码 1），以及该次运行各阶段的文件和 `summary.json`（FAIL） |
