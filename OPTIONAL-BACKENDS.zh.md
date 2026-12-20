# 可选存储与硬件签名后端

两项能力都是显式 opt-in。当前 `kv100.service` 仍使用原有的本地路径和只读/追加工具面，不会自动连接 WebDAV 或执行任何硬件命令。

## 加密 KDBX 存储

`vault_storage.py` 的配置 schema 是封闭的；未知字段、URL 内 userinfo、明文密码字段和非安全 scheme 会拒绝。

本地（不提供配置时的默认 kind）：

```json
{
  "kind": "local",
  "path": "/var/lib/kv100/vault.kdbx",
  "read_only": false,
  "sync": "none"
}
```

WebDAV 拉取：

```json
{
  "kind": "webdav",
  "url": "https://vault.example.invalid/private/vault.kdbx",
  "digest": "<64 位小写十六进制 SHA-256 固定值>",
  "credential_ref": "owner-webdav",
  "cache_path": "/var/lib/kv100/cache/vault.kdbx",
  "read_only": true,
  "sync": "pull",
  "max_bytes": 16777216,
  "timeout": 15
}
```

- `read_only` 必须为 `true`，本模块不实现上传或 WebDAV 条件写。
- `sync=pull` 每次经 HTTPS GET 拉取、验证摘要、原子更新 0600 缓存后返回；`sync=cache` 只读取已缓存的同摘要文件，不联网。
- 凭据由调用方注入 `CredentialSource`，配置只保存非秘密引用 `credential_ref`。HTTP 请求、异常、快照和日志均不携带该值。
- `HttpsTransport` 使用 `ssl.create_default_context()` 校验证书和主机名，只接受 HTTP 200；3xx、压缩编码、非 HTTPS、超大小和错误 `Content-Length` 均拒绝。
- 缓存父目录必须由部署方预建，属于当前服务用户且无组/其他权限。临时文件使用 0600，写入后回读比较，`fsync` 后原子替换，再同步目录。
- `digest` 是非秘密的完整性 pin。远端正常更新也须由主人显式更新 pin；这避免攻击者通过替换远端内容自动影响服务。

## 硬件签名门控

`hardware_signing.py` 不包含软件私钥生成、软件签名回退或 MCP sign 工具。默认工厂返回 `UnavailableSigner`，任何 `sign()` 都拒绝。

显式启用命令适配器时，配置必须恰为：

```json
{
  "enabled": true,
  "backend": "command",
  "command": ["/opt/kv100/bin/hardware-signer-adapter"],
  "algorithm": "secp256k1-sha256",
  "key_id": "wallet:primary",
  "timeout": 15
}
```

适配器路径必须是绝对路径、普通文件且不是符号链接；执行不使用 shell。适配器从标准输入只收到：

```json
{"algorithm":"secp256k1-sha256","digest":"<64位十六进制>","key_id":"wallet:primary","v":1}
```

它返回且只能返回 `signature`、`algorithm`、`key_id` 三个字段；`signature` 是 64 到 8192 位小写十六进制。出现 `private_key` 等额外字段立即拒绝。适配器进程负责和实际 TPM、HSM 或硬件钱包通信，本模块不会把待签交易、payload、nonce 或任何 KDF 秘密交给设备。

调用 `SigningGate.sign()` 前需要：

1. `CapabilityAuthority` 用至少 32 字节服务密钥签发 capability。密钥只用于认证声明，不是硬件私钥；多验证者场景应改为独立非对称签发机制。
2. capability 精确绑定 subject、task、session、operation、resource、请求 SHA-256、算法、key ID、有效期（最长 300 秒）、最大使用次数（1..100）和最大累计预算。
3. `SqliteUsageStore` 在同一事务内消费全局唯一 nonce、次数和金额；失败不自动退回，防止设备错误时出现隐式重试。
4. 注入的 `ConfirmationProvider` 明确返回 `true`。默认 `DenyAllConfirmation` 永远拒绝。

`SigningGate` 会从结构化 payload 重算规范 JSON 摘要，所以替换收款对象、金额、任务、会话、操作、资源或任何 payload 字段都会在设备调用前拒绝。nonce 不是身份凭证；身份仍来自受信通道。

## 尚未接线的部分

- `vault_storage.py` 尚未替换 `vault.fetch()` / `vault.atomic()` 的现有路径；现有服务默认行为不变。
- `hardware_signing.py` 尚未暴露 MCP 工具，也没有具体厂商适配器与签名公钥验签；部署方必须使用受审适配器，并从设备独立取得可信公钥验证返回值。
- 人工确认通道必须不是 Agent 可写管道或 MCP 参数。当前只定义接口与默认拒绝实现，生产接线由主人受控终端完成。
