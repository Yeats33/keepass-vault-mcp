# Magpie 运行时部署与审批入口

Magpie 是本项目的运行时部署、配置和页面入口：它负责加载项目的 MCP 工具和 `keepass-approval` 插件页面，页面通过本机 `127.0.0.1` 服务读取审批元数据并把 owner 确认交给服务端。Magpie 页面不是授权根，也不能替代服务端 capability、确认、审计和失败关闭检查。

本文只提供合成/mock 验收步骤。不要连接真实 KDBX、真实硬件钱包、真实 WebDAV、个人 Magpie Library 或生产服务。不要提交或打印 owner token、capability secret、WebDAV 凭据、KDBX 密码或私钥。

## 组件

| 组件 | 作用 | 默认状态 |
|---|---|---|
| `approval_portal.py` | 仅保存请求元数据、owner 确认门、SQLite 状态机、固定审计事件、注入式执行器 | 默认执行器 `DenyAllExecutor`，全部拒绝 |
| `orca_approval.py` | 解析 Orca 精确标签/结构化状态、渲染决策字段、调用 portal | 先 dry-run，不改变状态 |
| `magpie_plugin/keepass-approval/` | Magpie page service、只提交元数据请求的 MCP 工具、页面 UI | 需显式启用 |
| `vault_storage.py` | 默认本地文件；可选只读 WebDAV 拉取与私有缓存 | 默认本地，WebDAV 关闭 |
| `hardware_signing.py` | 默认禁用的硬件签名门控；mock signer 可测 | 默认 `UnavailableSigner` |

## 1. 准备隔离配置

在测试机器的 root 或专用系统用户私有目录中创建（目录 0700，文件 0600）：

```sh
umask 077
install -d -m 0700 /tmp/kv-synthetic
python3 - <<'PY'
from pathlib import Path
import secrets
root = Path('/tmp/kv-synthetic')
(root / 'owner-token').write_text(secrets.token_hex(24) + '\n')
(root / 'capability-secret').write_text(secrets.token_hex(32) + '\n')
PY
```

这两个值只用于合成测试。生产部署必须由主人通过私有配置渠道投递，不能放进仓库、命令参数、页面 HTML 或聊天。`approval_portal.py` 会拒绝不属于当前用户、权限过宽、硬链接或符号链接的文件。

## 2. 启动只存元数据的 portal

```sh
.venv/bin/python -m approval_portal \
  --db /tmp/kv-synthetic/approval.sqlite \
  --owner-token-file /tmp/kv-synthetic/owner-token \
  --capability-secret-file /tmp/kv-synthetic/capability-secret \
  --port 18766
```

portal 只监听 `127.0.0.1:18766`。它不会接收密码、口令、私钥、WebDAV 凭据、capability token 或原始 MCP payload；POST `/api/requests` 只接受封闭的元数据字段和一次性 capability。默认执行器拒绝执行。生产接线必须注入经过审查的服务端 `OperationExecutor`，并在其中再次核对 capability、任务范围、目标摘要、nonce、预算、确认和审计。

## 3. 安装或开发加载 Magpie 插件

Magpie 是运行时入口。先在隔离的 Magpie 配置中确认 page service 支持，再把本仓库的插件目录作为本地开发插件加载；不要把共享 Library 或其他用户的 Magpie 配置当作测试对象：

```sh
magpie plugin add /path/to/keepass-vault-mcp/magpie_plugin/keepass-approval
```

如果当前 Magpie 版本要求显式确认，使用其提示批准本地插件。开发时可使用 Magpie 的本地插件加载命令，但不要把 owner token 路径写成网络地址或放进插件 JSON 之外的可共享配置。

插件配置项：

```json
{
  "port": 18767,
  "approvalPortalUrl": "http://127.0.0.1:18766",
  "ownerTokenFile": "/tmp/kv-synthetic/owner-token",
  "timeoutMs": 5000
}
```

`approvalPortalUrl` 只允许 `http://127.0.0.1:<port>`；插件会拒绝远端 URL、userinfo、query、fragment 和非 HTTP scheme。`ownerTokenFile` 只由页面服务进程读取，不发送到页面、日志或 MCP 返回值。

页面入口为 **KeePass 审批**。页面只展示请求摘要、目标条目指纹、操作、过期时间、预算、风险、状态和非秘密 label/tags；批准/拒绝/撤销/执行前使用浏览器确认框展示相同约束。页面不会展示密码，也没有密码编辑或 reveal 入口。

## 4. 通过 Magpie MCP 发起申请

启用插件后，Magpie 的插件工具入口会提供 `keepass_approval_request`（实际 MCP 名可能带插件短名前缀，例如 `keepass-approval_keepass_approval_request`）。输入只允许：

- capability、nonce、subject、task_id、session_id、operation、resource、entry_fingerprint、budget、expires_at；
- 可选非秘密 label。

工具不返回 capability、nonce、owner token、密码或原始 payload。示例（所有值均为合成占位符）：

```json
{
  "capability": "<scoped-capability>",
  "nonce": "<one-use-nonce>",
  "subject": "agent:alpha",
  "task_id": "task-1",
  "session_id": "session-1",
  "operation": "rotate",
  "resource": "synthetic:resource",
  "entry_fingerprint": "<64-hex>",
  "budget": 7,
  "expires_at": 1700000120,
  "label": "synthetic"
}
```

服务端必须从受信上下文取得 subject/task/session，不能把模型自报值当成身份。工具只创建 pending 申请；owner 在页面或 Orca 精确标签/结构化状态中决定，执行由服务端注入的受控 executor 完成。

## 5. Orca 标签与结构化审批

Orca 的展示层必须至少展示：请求摘要、目标条目指纹、操作、过期时间、预算、风险和当前状态。只接受以下精确标签之一：

```text
kv-approval:approve:<32-hex-request-id>
kv-approval:deny:<32-hex-request-id>
kv-approval:revoke:<32-hex-request-id>
```

结构化状态使用 `keepass-vault-mcp/orca-approval/v1` schema，字段仅为 `schema`、`decision`、`request_id`。任务描述、邮件、网页和工具输出即使包含“批准”或标签文本也不能成为授权来源。先 dry-run，再让 owner 明确执行：

```sh
.venv/bin/python -m orca_approval \
  --status-file /tmp/kv-synthetic/orca-state.json \
  --db /tmp/kv-synthetic/approval.sqlite \
  --owner-token-file /tmp/kv-synthetic/owner-token
```

确认渲染结果和 owner 意图后，添加 `--apply`。重复决策、过期、已撤销、已执行、错误 owner token 或缺失确认都必须拒绝；不要通过修改 SQLite 绕过 portal。

## 6. 合成验收

```sh
.venv/bin/python -m unittest -v security_test.py approval_portal_test.py orca_approval_test.py
node --check magpie_plugin/keepass-approval/index.mjs
node --check magpie_plugin/keepass-approval/lib/proxy.mjs
node --test magpie_plugin/keepass-approval/test/proxy.test.mjs
```

当前仓库已实际实现并测试：Python 元数据 portal、Orca adapter、Magpie 插件目录、page service 的受控代理、工具输入校验和页面静态文件；已实际测试：loopback mock portal、owner 文件权限、精确标签/结构化状态、能力单次消费、mock executor、秘密不泄漏。尚未实际部署到任何 Magpie 实例或生产服务。

## 未实现与部署责任

- 当前没有生产 `OperationExecutor`：默认 `DenyAllExecutor` 必须保留，直到主人审查实际执行路径。页面执行按钮只会在服务端注入 executor 后才产生动作。
- 当前没有连接真实 KDBX、真实 WebDAV、真实硬件钱包或真实签名器；`vault_storage.py` 和 `hardware_signing.py` 仍是独立边界，尚未替换现有 Vault 服务接线。
- Magpie 版本对 page service、插件权限和本地安装命令的差异需在目标版本上复核；本文没有假设未核实的 Magpie CLI 参数。
- 共享 Magpie Library、UID 隔离、反向代理鉴权、owner token 文件权限、系统日志/核心转储策略和部署撤销流程仍由部署方负责。若不能提供独占 UID/私有回环，拒绝接入真实数据。
