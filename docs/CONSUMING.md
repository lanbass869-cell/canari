# 怎么用 Canari（给外部消费者，不需要知道我们内部结构）

## 0. 一句话

给定一个组件的坐标（`registry:name@version`），你能拿到一份**签名过**的记录，
说明我们看到了什么、什么时候看到的、覆盖到什么程度；并且可以离线验签。

## 1. 零安装：直接读公开索引

索引由每日扫描重建，由 GitHub Pages 提供：

```
https://lanbass869-cell.github.io/canari/population/all.jsonl.gz
```

格式：一行一条组件（首行是 header），字段与 registry #1404 的 receipt 形状一致。

用我们的 CLI（需要 `pip install canari-mcp`）：

```
canari-receipt --registry pypi --name mcp-server-fetch \
  --population https://lanbass869-cell.github.io/canari/population/all.jsonl.gz \
  --evidence https://raw.githubusercontent.com/lanbass869-cell/canari/main/dataset/attestations
```

实测（2026-11-26）：索引查询 1.1 秒；带证据（拉取 bundle + 两道摘要校验）1.4 秒。

## 2. 不装我们的东西也行

索引是普通 JSONL（gzip），自己解析就行。每行关键字段：

| 字段 | 含义 |
| --- | --- |
| `scanned_artifact_ref` | `registry:name@version` |
| `verdict` | `clean` / `findings` / `unsafe` / `error` / `inconclusive` |
| `scan_scope` | `artifact_bytes` / `endpoint_only` / `metadata_only` |
| `scanned_artifact_digest` | 我们实际哈希的字节摘要；`null` 表示没哈希 |
| `freshness_expires_at` | 这条结论的有效期（默认 14 天） |
| `registry_immutability` | 该生态能否把版本重指向别的字节 |
| `attestation_envelope_digest` | 证据 bundle 的 sha256 |
| `evidence_bundle` | 证据文件名 |

**读的时候请守住一条**：`verdict=clean` 只有在 `scan_scope=artifact_bytes` 且
`scanned_artifact_digest` 非空时才可信。我们不会在没哈希字节的情况下输出 clean，
但别人可能会。

## 3. 取证据并验签

```
RAW=https://raw.githubusercontent.com/lanbass869-cell/canari/main/dataset
curl -O $RAW/public_key.json
curl -O $RAW/attestations/<evidence_bundle>
canari-verify <evidence_bundle> --key public_key.json
```

`canari-verify` 会打印每条 check 的结论、总判决、与 payload 摘要。
实测：`mcp-server-fetch@2026.11.18` → `ALLOW`，5/5 checks，摘要与索引一致。

## 4. 贴进 server.json（MCP Registry）

```json
{
  "name": "io.example/demo",
  "description": "...",
  "version": "1.0.0",
  "_meta": {
    "io.modelcontextprotocol.registry/security-scan": {
      "profile": "registry-1404/v1",
      "receipts": [ ... ]
    }
  }
}
```

这个形状已对官方 schema 校验通过：
`static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`
（`ServerDetail._meta` 允许未知反向域名 key）。

## 5. 现在的覆盖（口径）

| 生态 | 覆盖 | 说明 |
| --- | --- | --- |
| dsh.so | 16,256 / 16,256（全量） | 索引一次拉全，能力已验证；发布资产待定 |
| PyPI `mcp-server-*` | 637 / 637 | 628 活 + 9 墓碑（PyPI 已 404） |
| MCP Registry | 1,520 条记录 / 22,384 服务端 | 抽样；可分页增量，全量约 13–20 分钟 CI |
| npm `keywords:modelcontextprotocol` | 400 / 3,147 | 轮转中，每轮按排名推进 |

不知道的就说不知道：没覆盖的组件查不到记录，不是"安全"。
