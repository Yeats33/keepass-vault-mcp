# KeePass Vault MCP 安全审计与加固记录

日期：2026-12-20。范围仅为本工作区的合成库、合成快照、mock WebDAV、mock 签名器和已有隔离实验；未读取个人真实 KDBX、真实密钥、生产服务或实际 WebDAV。

## 参考材料

- 安全内参文章：[《Agent被劫持也拿不到私钥：一种零信任MCP执行架构》](https://www.secrss.com/articles/93159)
- arXiv:[2608.06130](https://arxiv.org/abs/2608.06130)，*Hardware Keystores for AI Agent Signing Workflows: A Zero-Trust MCP Enforcement Architecture*
- MCP 官方：[Security Best Practices](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices)，重点核对 confused deputy、token passthrough、本地服务器隔离、state handle hijacking 与 scope minimization。

这些材料的共同结论是：不应依赖模型自行判断是否安全；身份、用户承诺的范围、对象摘要、次数/预算和人工确认必须由服务端确定性执行，硬件设备只接收待签摘要，设备不可用时失败关闭。

## 当前实现审计

| 安全性质 | 结论 | 证据与边界 |
|---|---|---|
| 受保护字段默认不可见 | 已满足 | `vault.py` 的 `inspect` 只返回存在状态、条目 UUID 与加密码摘要；`bridge.py`、`private_hub.py` 只放行固定结果字段。项目没有 reveal/export 工具，也没有返回口令、备注、用户名或附件内容的路径。`grant_lab` 的 `inspect` 与审批使用同样只返回状态。 |
| 秘密只在服务端执行边界使用 | 部分满足 | 主服务只在本机 Unix 套接字后的 `vault.py` 进程解密；非授权 UID、共享 Magpie、自报名称和请求参数均不能代替内核身份。`grant_lab` 更进一步，把派生密钥放入 `memfd_secret`，每次操作 fork 短期工作进程并在结束后退出。主生产路径尚未迁移到每次操作工作进程，因此“进程内短暂存在”仍依赖语言内存生命周期。 |
| 最小权限、会话与任务范围 | 部分满足，本轮加强 | `session.py` 把阶段授权绑定到当前 systemd `InvocationID`、快照摘要、UID、库和组。原管理许可未绑定具体操作/条目，已改为必须包含 `operation` 与 `entry`；列表只增加该操作，执行与重查均要求精确匹配。普通 append 仍可向组内条目追加服务生成的受限字段，这属于预先授予的低风险任务能力。 |
| 显式 reveal 或写入确认 | 满足适用的写入，故意不提供 reveal | 项目没有 reveal，因此不存在被注入后直接“揭示口令”的工具。主服务高层管理操作必须由主人在隐藏交互中输入 `ALLOW`；现提示明确显示操作和条目 UUID，许可只覆盖该操作和目标。append 的默认新增不逐次确认，但只能产生随机饱和字段、固定标记附件或单向版本，不能读取或覆盖原凭据。 |
| 外部内容不能直接升级为敏感操作 | 已满足，但保留语义劫持风险 | UID、角色、库、组、白名单、操作、目标、修订摘要、授权时限和人工确认全部来自内核、root 控制策略或服务端状态，不来自 MCP 文本。提示注入可以诱导 Agent 使用其本来已有的低权限，但不能把请求中的“管理员”字样变成管理权限，也不能覆盖修订以绕过冲突检查。 |
| 审计日志不含秘密 | 现有闭环满足，但覆盖不足 | 主服务不输出请求正文、口令或异常细节；`grant_lab` 的 SQLite `journal` 只记录固定事件、操作名、条目 UUID、修订摘要、租约 ID 和计数，现有 480 项测试包含秘密多编码扫描。本轮新模块不写日志；能力账本只保存随机 token ID、nonce、次数和金额。主服务仍没有持久化、不可抵赖的常规调用审计。 |

## 本轮代码改进

1. `vault.py` 的 management grant 新增精确 `operation` 和 `entry`。缺少任一字段、操作不在 management 集合、UID/组/库/启动 ID 不符、过期或超过 900 秒均不提升权限。工具发现只增加被确认的单一操作；执行和一次性修订重查都校验目标条目。
2. `boundctl` 的 `grant` 现在形如 `boundctl grant OPERATION ENTRY_UUID`，隐藏提示展示同一操作和条目后再接收 `ALLOW`。`operator_cli.py` 接受同样的明确参数，不再存在“一次确认开放整组全管理操作”的路径。
3. `vault_storage.py` 提供默认本地、可选 WebDAV 的加密 KDBX 存储抽象。WebDAV 默认且强制只读、仅 HTTPS、拒绝 URL 内凭据与重定向、使用系统证书和主机校验、限制大小与超时、校验配置中的非秘密 SHA-256 固定值、原子替换 0600 私有缓存。凭据只由注入的 `CredentialSource` 在请求前提供。当前实现只有拉取和缓存，不实现上传。
4. `hardware_signing.py` 提供默认禁用的真实硬件适配边界和 mock 可测门控：HMAC capability 绑定主体、任务、会话、操作、资源、请求摘要、算法、密钥 ID、有效期、最多使用次数和预算；服务端重算摘要；SQLite 事务消费全局唯一 nonce、次数和累计预算；显式确认后才调用唯一签名器；错误、篡改、重复、超额或设备不可用一律拒绝。设备只收到 32 字节摘要、算法和密钥 ID，没有软件私钥回退。
5. `security_test.py` 增加 12 组只读合成测试，覆盖上述范围绑定、配置拒绝、mock WebDAV 下载/摘要/缓存权限以及 mock signer 的无回退和单次消费。
6. `approval_portal.py` 增加仅元数据的 owner 审批状态机：一次性 capability 请求、owner token 门、pending/approved/denied/revoked/expired/executing/executed/failed 状态、固定事件审计和默认拒绝的注入式 executor。`orca_approval.py` 只接受精确标签或封闭结构化状态，并在决策前展示摘要、目标指纹、操作、过期、预算与风险。`magpie_plugin/keepass-approval/` 是页面服务和受控本地代理，页面只管理非秘密 label/tags。

## 明确未做与剩余风险

- **生产接线**：`vault_storage.py` 和 `hardware_signing.py` 是可启用的独立边界，尚未接到 `kv100.service`、Magpie 工具或真实钱包适配器。默认行为仍是原本地路径和禁用签名；首次接入必须由主人审查部署副本、服务权限和命令适配器。
- **审计**：尚无覆盖全部 MCP 调用的持久化审计、完整性保护、轮转和告警。下一步应先定义封闭事件 schema，只允许 UID、固定操作名、条目 UUID、修订、结果码、能力 ID 和计数，不接受任意错误文本或请求正文，并使用 root 可读的私有存储。
- **进程内存**：主服务仍在单进程内完成一次解密；未达到 `grant_lab` 的 memfd_secret + 每操作短生命周期进程强度。物理内存清零、语言运行时复制和宿主 root 仍不在保证范围内。
- **WebDAV**：只做 GET，不做上传、WebDAV LOCK/ETag 条件更新或多方合并。固定摘要更新意味着远端变化会等待主人显式更新 pin，而不是自动接受。证书验证依赖主机信任库；未做证书 pinning。缓存目录必须由部署方预建为当前服务用户独占、无组/其他权限的目录。
- **硬件签名**：命令适配器与具体设备协议仍是部署责任；模块不能证明某个外部程序确实由硬件持有私钥。返回值尚未用独立可信公钥验证。人工确认界面必须展示受信解析后的结构化事实，不能把待签载荷当作模型指令执行。
- **提示注入**：确定性边界阻止权限升级，但无法阻止被劫持 Agent 在其原有 append/read 范围内做无意义或骚扰性调用，也无法判断语义上“用户是否真的想这样做”。高风险操作必须继续使用精确任务 capability + 人工确认。
- **审批门户**：portal 本身不执行真实 Vault 操作；默认 executor 全部拒绝。页面和 Orca 适配器只负责显示与决策，owner token 必须由服务端私有文件持有，页面同用户权限不是认证边界。当前尚未把 portal 接到生产 MCP 或真实 executor。

## 验证命令

```sh
.venv/bin/python -m unittest -v security_test.py
.venv/bin/python -m unittest -v approval_portal_test.py orca_approval_test.py
node --test magpie_plugin/keepass-approval/test/proxy.test.mjs
ulimit -l 4194304
bash grant_lab/run.sh test
bash grant_lab/run.sh regress
```

`security_test.py` 不连接网络或设备。`grant_lab/run.sh` 在 Bubblewrap 断网沙箱内只创建随机合成 KDBX 和随机密钥，并在退出时销毁临时状态。
