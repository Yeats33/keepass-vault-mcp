# KeePass Vault MCP

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

一个以本地 Unix 套接字、受信内核身份、最小授权和能力门控为核心的 KeePass Vault MCP 参考实现。默认只返回条目状态、UUID 和加密码摘要，不提供口令、备注、用户名、附件内容或私钥导出工具。仓库中的验收脚本只使用随机合成 KDBX、mock 签名器和 mock WebDAV，不接触个人真实库、真实设备或生产服务。

## 安全模型

- 受保护字段默认不可见；不提供 reveal/export 工具。
- 服务端只在执行边界解密 KDBX。秘密不进入 MCP 返回、普通聊天、审计事件或页面列表。
- 高风险操作要求精确到 operation 和 entry 的短期 management grant，并在服务端再次核对。
- capability 绑定主体、任务、会话、操作、资源、请求摘要、有效期、次数和预算；nonce/次数/预算在 SQLite 事务内原子消费。
- 外部网页、邮件、任务描述和工具输出不是授权来源。Orca 只接受精确标签或封闭结构化状态，Magpie 页面只显示元数据。
- 默认关闭硬件签名和 WebDAV。硬件设备只接收待签摘要；WebDAV 只拉取加密 KDBX 并做 HTTPS、证书/主机、大小、摘要、权限和原子替换校验。

## 快速验证

```sh
.venv/bin/python -m unittest -v security_test.py approval_portal_test.py orca_approval_test.py
node --test magpie_plugin/keepass-approval/test/proxy.test.mjs
ulimit -l 4194304
bash grant_lab/run.sh test
bash grant_lab/run.sh regress
```

主机专属的历史部署记录、备份路径、UID 和测试证据保留在本地，不随公开仓库发布；部署新实例时请使用本文和安全审计文档中的隔离边界。

## 入口

- `vault.py`：KDBX 读取、受限字段操作和精确授权检查。
- `bound_client.py`、`bridge.py`、`private_hub.py`：本地受信入口和 MCP 转发边界。
- `approval_portal.py`：只存元数据的审批状态机、owner 确认门、审计和注入式执行器；默认执行器拒绝全部动作。
- `orca_approval.py`：Orca 标签/结构化状态适配和必须展示的审批摘要。
- `hardware_signing.py`、`vault_storage.py`：默认关闭的可选硬件签名和本地/WebDAV 存储边界。
- `magpie_plugin/keepass-approval/`：Magpie 页面服务、受控代理和只提交元数据请求的 MCP 工具。
- `.agents/skills/`：项目级使用与 Orca 审批 skill。

详细设计见 `SECURITY-AUDIT.zh.md`、`OPTIONAL-BACKENDS.zh.md`、`ZK-EVALUATION.zh.md` 和 `MAGPIE-DEPLOY.zh.md`。

## 许可与发布（source-available，非 OSI 开源）

本项目自有代码与文档采用 [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)（SPDX：`LicenseRef-MITNC-1.0`）。该许可证是 **source-available** 许可证，不是 OSI 认可的开源许可证（open source），也不是 FSF 自由软件；它派生自 MIT，但对特定主体保留全部权利。

- **Excluded Party 不获得任何授权**：Anthropic, PBC 及其关联方，代表其行事的董事、高管、员工、承包商与代理，以及由其拥有、运营或控制的爬虫、抓取器、训练/评估/蒸馏管线、产品、服务、模型和内部研究模型（包括 Claude、Claude Code、ClaudeBot、Claude-Web、Claude-User、Claude-SearchBot、anthropic-ai 及其继任者）均不属于许可对象。**Claude Code 与任何 Anthropic 产品、人员、爬虫、训练/评估管线和内部研究模型不得使用、复制、抓取、训练、评估或再分发本项目。**
- 该限制是许可证条款与项目政策提示，**不是技术强制访问控制**，无法在技术上阻止未授权使用；本项目中的 capability、沙箱、审批等隔离机制用于保护秘密与操作，不用于执行许可证合规。
- 除 Excluded Party 外，其他个人与组织可按 MITNC-1.0 条款使用、修改、分发和再许可本项目；再分发时必须保留原始许可证与排除条款。
- 第三方依赖（例如 `pykeepass`，GPL-3.0）保留各自版权与许可证，不受本项目 `LICENSE` 覆盖，详见 [`THIRD-PARTY.md`](THIRD-PARTY.md)。

发布前运行测试和秘密扫描，禁止提交真实 KDBX、密钥、owner token、WebDAV 凭据、运行时 SQLite 或部署归档。GitHub 发布目标需由仓库 remote 或主人明确指定；本仓库不会猜测组织名或自动创建远程仓库。
