# grant_lab：固定 14×24 小时授权的离线合成实验

本目录是一个**离线、只用合成数据**的实验。它验证这样一套授权模型和秘密处理方式：主人本人认证后，给单一受信 AI 主体授予一个固定 14×24 小时、不滑动的窗口，只能操作白名单条目。实验不连接真实库、真实密钥、网络或任何通知渠道。主密码、条目口令、KDBX、审批私钥都在沙箱内随机生成，随沙箱的 tmpfs 一起销毁。

最终结果见 `REPORT.zh.md`。本文件说明设计、用法、复跑方法和限制。

## 1. 文件

| 文件 | 作用 |
|---|---|
| `run.sh` | 断网运行脚本，基于 bubblewrap：`probe / feasibility / test / regress / all`，`test`、`all` 可加 `inject-failure` 作负对照 |
| `main.py` | 角色入口：`make / approver / service / test / test-inject / probe / feasibility` |
| `secure.py` | 进程加固（mlockall、不可转储、core 0、PDEATHSIG）、memfd_secret 秘密区、内存证据 |
| `clock.py` | `RealClock`；`LabClock`（只读视图）；`LabClockControl`（唯一可写方：设置、推进、模拟重启） |
| `grant.py` | 授权状态机与 SQLite 表：`grants / leases / spent / journal / vault / reminders` |
| `fixture.py` | 合成 KDBX 生成进程（`make` 角色） |
| `approver.py` | EIP-191 "AI Sign" 独立审批进程，以及服务端审批校验 |
| `service.py` | 服务主进程：主人通道、MCP 主体通道、短期工作进程、实验门控 |
| `reuse.py` | 按哈希钉住、只读复用 `../approval_lab`（crypto/protocol/reviewer、原 seccomp 规则）与 `../vault.py` 纯函数 |
| `unit.py` | 可控假时钟单元测试（149 项） |
| `checks.py` | 阶段 3 多进程集成测试控制端（331 项）与无泄漏判定 |
| `probe.py` / `feasibility.py` | 阶段 1 内核能力探测 / 阶段 2 可行性验证 |
| `evidence/` | 各阶段证据，只含布尔值、计数与状态 |

## 2. 进程与信任边界

| 进程 | 持有什么 | 限制 |
|---|---|---|
| 测试控制端（`test`） | 扮演主人（合成主密码只在内存）、主体 alpha/beta、时钟控制者、判定方 | seccomp `test` 角色 |
| `make` | 生成合成 KDBX 与随机口令，交出密封 memfd 包后退出 | mlockall、不可转储、seccomp |
| `approver` | 审批私钥（随机生成，只在本进程内），对外只给公钥与签名 | mlockall、不可转储、seccomp `reviewer`（禁 open/exec/socket） |
| `service` | 派生密钥（transformed key，32 字节，在 memfd_secret 中）、状态库 | mlockall、不可转储、seccomp `server`（禁 exec/socket/ptrace 等） |
| 工作进程（由服务 fork） | `auth`：口令；`confirm`：ALLOW 回答；`vault` / `approved`：一次操作用的密钥副本与已解密库 | 每次只做一件事，做完即退出；重新 mlockall；60 秒看门狗 |

沙箱：`--unshare-all`（网络只有 lo）、`--clearenv`、`--cap-drop ALL`、代码与依赖只读挂载、`/scratch` 为 tmpfs。外层 `timeout -k 5 900`。

## 3. 授权模型

- **本人认证**：主人通道 `authenticate`（principal、role、whitelist）。服务派生 `auth` 工作进程，在主人 pty 上提示输入主密码（不回显），用它打开加密库，核对白名单全部在绑定组内，然后把派生密钥写入**暂存区**。服务在同一事务内签发父授权并落盘，**之后**才把暂存密钥提升为有效密钥；认证被取消或失败时暂存区清零。
- **固定窗口**：`[issued, issued + 1 209 600 s)`，同时按墙钟和 CLOCK_BOOTTIME 计算，谁先到期就以谁为准。查询、使用、提醒都**不延长**窗口。到期后状态变为 `expired`、`reauth_required=true`，工具只剩 `kv100_grant_status`。
- **重新认证**：产生新的一代（`generation + 1`，新的 `grant_id`），旧代以 `superseded` 结束。旧代的票据、审批、租约一律不能在新代使用。
- **提前失效**：`revoked`（撤销）、`locked`（锁定）、`service_restart`（shutdown、SIGTERM、SIGKILL 后重启、主人通道挂断）、`host_restart`（boot_id 变化）、`clock_rollback`。检测到失效即清零有效密钥：主动操作当场清零；到期、回拨等由服务的 0.25 秒 tick 或下一次请求发现。
- **时钟回拨**：满足任一条件即判为回拨并终止授权：boot 小于已见最大值；墙钟小于已见最大值减 1 秒；墙钟自签发以来的进度比 boot 的进度落后超过 1 秒（墙钟冻结或被拨回）。把时钟拨回原值也不会复活授权。墙钟向前跳则会提前计入到期。
- **单一主体与白名单**：授权只给一个主体（如 `lab:agent:alpha`）。白名单最多 16 个、已排序去重、必须都在绑定组内。其他主体只能看到状态工具，调用也被拒绝。

## 4. 接口

### 4.1 主人通道（私有管道上的 JSON 行）

| op | 说明 |
|---|---|
| `authenticate` | 本人认证（见上）。回复 `granted`（附完整状态）、`denied` 或 `cancelled` |
| `manage` | `seconds` 为 1..60 的整数。在主人 pty 上确认，只有此提示打开回显，输入 `ALLOW` 才开显式管理租约；回复 `manage_granted` 及剩余秒数 |
| `end_manage` | 先取消在途确认，再结束租约 |
| `revoke` / `lock` | 撤销 / 锁定。前者取消在途认证与确认，后者取消全部在途工作进程 |
| `status` | 剩余时间状态：`state, reauth_required, remaining_seconds, issued_at, expires_at, ttl_seconds, manage_remaining_seconds, reminder_level, generation, grant_id, principal, role, whitelist, revision, key_resident, key_active, key_staged` |
| `reminders` | 到期提醒（拉取式）：剩 72h、24h、1h 各一次，到期或失效时一次 `expired` 通知；每条只交付一次。**不发送任何真实通知** |
| `evidence` | 内存与隔离证据（只含计数与布尔值） |
| `shutdown` | 取消全部工作进程，以 `service_restart` 结束授权，擦除秘密内存后退出 |

### 4.2 主体通道（MCP JSON-RPC 2.0，协议版本 2025-03-26）

| 工具 | 何时出现 |
|---|---|
| `kv100_grant_status` | 总是出现。脱敏视图（无 grant_id、白名单、修订、密钥状态）；只对受信主体返回 |
| `kv100_inspect` | 有效授权期间：只返回条目是否存在与当前修订，不含任何字段内容 |
| `kv100_approved_use` | 有效授权期间：**凭据实际使用的唯一路径**（见第 6 节） |
| `kv100_create / field / note / attachment / version` | `append` 角色默认可用（新增追加）；`read` 角色只在显式管理租约期间可借用 |
| `kv100_rotate / delete / rename / clear_notes / reset_username / disable_autotype …` | 只在显式管理租约期间（≤60 秒） |

旧的 `kv100_use` 已经不存在：不会被列出，任何参数形状的调用都被拒绝。

## 5. 短操作票据与租约绑定

每次库操作先在服务主进程的事务里签发票据。票据记录：代次、`grant_id`、借用的 `lease_id`（管理操作、以及读角色借租约的新增追加；不需要租约时为空），以及截止时间。截止时间取三者中最早者：签发后 30 秒、父授权到期、租约到期（墙钟与 boot 两种时钟各算一份）。

`vault` 工作进程用派生密钥副本打开加密库，完成一次操作后，在唯一的提交点用同一个写事务复核：父授权仍有效、代次与 `grant_id` 未变、`lease_id` 仍是签发时的那一个、两种时钟都未过截止、基准修订仍是当前修订。任一项不满足就拒绝或冲突，什么都不写。因此：提前 `end_manage` 后重开租约、租约过期后重开、超过 30 秒上限、撤销或重新认证之后，旧票据都会被拒绝。

## 6. EIP-191 "AI Sign" 凭据使用

**本实验对 "AI Sign" 的理解**：AI 主体每一次实际使用凭据，都必须持有一份由主人经独立审批进程签出的 EIP-191 `personal_sign` 审批。审批私钥只在审批进程内，服务只持有公钥。

- **审批内容**：沿用 approval_lab 的 USE 语句（审批公钥、vault、group、entry、修订、签发与到期时间、64 位随机 nonce），再加上 `grant_id`、`grant_generation`、`principal`。服务按**自身当前状态**重建语句，必须逐字节相等。签名要求 Keccak-256、低 s、v=27/28，有效期不超过 60 秒，并且不能超过父授权到期时间。
- **流程**：
  1. 服务主进程在事务内做**预留**：验签，核对范围、主体、代次、时间；修订必须是当前修订，否则返回 `conflict`，**不消耗** nonce；nonce 首次出现才写入 `spent`（complete=0）。
  2. 工作进程在**使用前**于同一事务内读出修订和加密库，再次核对修订与父授权。
  3. 工作进程在进程内用条目口令计算 `HMAC-SHA256(口令, "kv100-local-synthetic-proof")`，与合成依赖方的校验值比较。
  4. **提交前**第三次核对修订与父授权，置 complete=1。
- **结果**：只返回 `{"status":"verified"}`，绝不返回明文。签名、范围、主体、代次、时间不符或重放，返回 `denied`。使用前或提交前发现修订已变，返回 `conflict`：此时 nonce 已消耗、永不完成、不能再用；在修订仍不同时重放得到 `conflict`，恢复后重放得到 `denied`。
- **参数要求**：`kv100_approved_use` 的参数必须恰好是 `{approval, signature}`，签名必须是 `0x` 加 130 位小写十六进制。缺签名、空签名、格式错误或缺审批，在接触状态库之前就拒绝，不消耗 nonce。

## 7. 取消语义（在途认证与确认）

取消的步骤是：标记、SIGKILL、当场同步回收（`waitpid`）。对被杀的提示进程，服务还会恢复主人终端的空闲不回显模式，并丢弃输入与输出缓冲（`TCIOFLUSH`）。随后丢弃结果、清零暂存密钥、回复 `cancelled`。取消返回时工作进程已不存在，所以迟到的密钥写入或确认都无处落地。

- `revoke`：取消在途认证与确认。已写入暂存区、尚未签发的派生密钥被清零，既不提升也不签发。
- `end_manage`：取消在途确认。之后迟到的 `ALLOW` 不会开租约，也不会落到重新认证后的新一代。
- `lock` / `shutdown`：取消全部在途工作进程。被杀的 `vault` / `approved` 调用回复 `denied`，什么都不写。
- 主人终端空闲时不回显。服务每 0.25 秒（无在途提示时）丢弃残留输入，每次提示前也先丢弃，所以迟到键入不会被下一次提示读到。

## 8. 秘密与内存

- **主密码**：只在主人 pty 上不回显输入。只出现在短期 `auth` 工作进程内（已 mlockall、不可转储、seccomp），读到后行缓冲立即清零，进程随即退出。它不进命令行、环境、日志、MCP 或状态库。
- **派生密钥**：放在 `memfd_secret` 映射中，该映射为 MAP_SHARED，并做了 mlock 与 MADV_DONTDUMP，以便 fork 出的工作进程共享。分有效区与暂存区两半。经 `/proc/pid/mem` 读取会失败（有证据）。
- **不持续解锁整库**：长期运行的服务主进程只持有派生密钥。每个 `vault` / `approved` 工作进程只为一次操作打开加密库，结束即退出。
- **落盘内容**：状态库在沙箱 tmpfs 中，只含加密 KDBX、修订摘要与状态。无泄漏扫描用多种编码检查主密码、错误口令、全部条目口令（含历史）与派生密钥，扫描范围包括全部通道转录、`/scratch` 文件、子进程输出、命令行、环境和最终报告。
- **宿主有 swap**：全部进程 mlockall（CURRENT|FUTURE|ONFAULT）。证据要求驻留内存全部锁定、swap 为 0、不可转储、seccomp 模式为 2。

## 9. 运行与复跑

前提（本机已具备，脚本不安装、不修改任何东西）：

- `/usr/bin/python3.13`、`/usr/bin/bwrap`、`/usr/bin/timeout`；
- `../.venv/lib/python3.13/site-packages` 中的 pykeepass 4.2.0 及其依赖；
- 系统自带的 `cryptography`；
- 内核支持 memfd_secret（阶段 1 会验证）。

```bash
cd grant_lab
./run.sh probe                  # 阶段 1：内核禁换出能力探测
./run.sh feasibility            # 阶段 2：钉住复用、派生密钥、fork 共享秘密内存、pty 关回显
./run.sh test                   # 阶段 3：单元 149 项 + 集成 331 项，约 40 秒
./run.sh regress                # 阶段 4：原 approval_lab 三轮回归（72/103/129），与原记录 JSON 逐字段比对
./run.sh all                    # 依次执行四个阶段，证据写入 evidence/，汇总写入 evidence/summary.json，约 60 秒
./run.sh test inject-failure    # 负对照：注入一条必然失败的检查（不启动集成测试），应以 1 退出
./run.sh all inject-failure     # 负对照：输出写入 evidence/negative-control/，不覆盖正式证据，应以 1 退出
```

**退出码**：全部通过为 0；任一阶段判定非 PASS、stderr 非空或进程非零退出为 1；用法错误为 2。

**说明**：

- 脚本只对自身进程树执行 `ulimit -l 4194304`，使 mlockall 能锁住 Argon2 的 64 MiB 工作区，不改系统配置。
- 原 `approval_lab/run.sh` 的权限是 0644，按只读复用的要求不改权限，所以由 `/bin/bash` 显式执行。
- 每阶段证据：`evidence/<stage>.json`（判定 JSON）、`.stderr`（应为空）、`.rc`（退出码）。`evidence/stage0-approval-round*.json` 是首日基线，保留不动。

## 10. 限制（残余风险）

1. **Python 运行时**：主密码在 `auth` 工作进程中会成为 Python `str`，无法原地清零。可解密的库对象也在 Python 堆上。缓解办法是进程短命、mlockall、不可转储、seccomp，做完即退出。不可转储（`PR_SET_DUMPABLE=0`）使同 uid 的普通进程无法 ptrace 或读取 `/proc/pid/mem`；各角色自身的 ptrace、process_vm_readv 等系统调用也被 seccomp 拒绝。但在进程存活的那几百毫秒里，具备 CAP_SYS_PTRACE 的 root 仍可读取其普通堆内存；memfd_secret 区除外。
2. **证明先于提交复核**：`approved` 的 HMAC 证明在第三次修订复核之前就已算出。冲突时结果被扣下、不返回，但如果换成真实的外部副作用（例如真的登录了某个依赖方），就无法回滚。
3. **迟到输入的停留窗口**：取消后迟到的键入在被丢弃前，会在内核 tty 缓冲中停留，最长到下一个 0.25 秒 tick 或下一次提示。
4. **终端模式**：服务退出后主人 pty 保持不回显，不恢复启动前的模式。
5. **门控仅为实验**：`gates` 配置项只用于确定性地制造竞争，生产形态必须去掉。
6. **内核与硬件边界**：memfd_secret 加 mlock 防止换出和常规内存读取，但挡不住内核本身、DMA、冷启动攻击，也挡不住带内核调试能力的 root。本实验未测试休眠（secretmem 使用期间内核会拒绝休眠）。宿主确实配置了 swap，实验证明的是"本实验进程的页不进 swap"，不是"宿主没有 swap"。
7. **合成替代**：主人由测试控制端扮演，在 pty 上键入合成主密码；审批由随机私钥的审批进程签出；"凭据使用"是对合成依赖方的 HMAC 校验；提醒只是可拉取的接口。真实部署需要真人终端、主人自己的签名设备和真实依赖方，这些都不在本实验范围内。
8. **时钟**：可控实验时钟只用于测试。真实时钟冒烟只验证了形态（固定 TTL、使用、关闭），没有覆盖真实 NTP 回拨，也没有覆盖真实重启。

## 11. 清理

- 每次运行的数据库、合成库、密钥、审批私钥都在沙箱 tmpfs 与进程内存中，退出即销毁。磁盘上只留下 `evidence/` 中的布尔值、计数与状态。
- 需要清理证据时，可删除 `evidence/` 下本实验生成的文件，例如 `evidence/negative-control/`。`stage0-*` 是首日基线，建议保留。
- 本实验不写 `/tmp`、`/dev/shm`，不改 `approval_lab`、`vault.py`、`.venv` 或系统配置。运行期间 harness 插件在若干目录生成的 `.omc` 状态目录，详见 `REPORT.zh.md` 的偏差披露。
