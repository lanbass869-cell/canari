# #1404 的 `attestation` 字段无法验证（2026-11-25）

> 结论先行：`registry #1404` 把 `attestation` 定义成三值枚举，并在 schema 描述里明说
> "signatures are intentionally left out of this version"。后果是
> `third-party-attested` 这个值**可以被任何人无成本地写上去**，消费者无法区分真第三方背书
> 和自称。我们自己的实现也踩了这个坑（往该字段塞了整个 bundle，等于 schema 不合法），已修。

## 1. 证据（逐字取自 PR #1404 的 diff）

PR: <https://github.com/modelcontextprotocol/registry/pull/1404>（open，作者 eeee2345，
2026-06-29 创建，最后更新 2026-09-22，6 文件，22 条评论）

openapi.yaml 新增的 SecurityScanReceipt：

```
- attestation
  attestation:
    description: "Who asserts the receipt. 'publisher-asserted' is self-asserted by the
      publisher (for example, carried under the publisher-provided extension);
      'registry-attested' and 'third-party-attested' are asserted by the registry or an
      independent party. Signatures are intentionally left out of this version;
      attestation plus evidence_digest carry verifiability first."
      - "registry-attested"
      - "third-party-attested"
```

格式文档同段：

```
Signatures are intentionally left out of this version; `attestation` together with
`evidence_digest` provides a verifiability hook without pulling in key distribution.
```

## 2. 为什么这是真问题（不是挑刺）

`evidence_digest` 只能证明"这份 evidence 没被改过"，它证明不了**是谁写的**。一个 receipt
里 `attestation: "third-party-attested"` + 任意 `evidence_digest`，在 schema 上完全合法，
但它可能出自被审计对象本人。

这不是理论担忧：这套格式的整个价值就是让"别人的结论"可被第三方检查。如果背书等级是自填的，
那么 clean 的可信度上限等于发布者自觉。

## 3. 我们自己的实现也有这个 bug（已修）

`canari/receipt.py` 之前把整个 DSSE bundle 放进 `attestation` 字段。按 #1404 的 schema，
那是**类型错误**——枚举字段收到了 object。也就是说，我们声称"实现 #1404"，其实不合法。

修法（本 commit）：

- `attestation` 改为枚举值 `third-party-attested`（我们确实是第三方，且我们签了名）
- 签名本身放进 `attestation_envelope`（#1404 用了 `additionalProperties: true`，允许扩展）
- 附 `attestation_envelope_encoding: "dsse-envelope+in-toto-statement/v1"`

测试同步改成断言"枚举值三选一，且 envelope 逐字保留"，`tests/test_receipt_1404.py` 7 条全过。

## 4. 最小改动建议（不把密钥分发拖进来）

不要求 registry 管密钥，只要让"第三方背书"可被检查：

| 字段 | 类型 | 说明 |
|---|---|---|
| `attestation_envelope` | object，可选 | DSSE envelope；payload 为 in-toto Statement v1 |
| `attestation_keys_ref` | string(url)，可选 | 指向发布者的公钥文档，由发布者自己托管 |

再加一句规范性文字：

> 当 `attestation` 为 `third-party-attested` 时，`attestation_envelope` 必须存在，
> 且消费者必须能用 `attestation_keys_ref` 解出的公钥验证签名；缺失时消费者必须降级为
> `publisher-asserted`，不得把该 receipt 当作第三方背书。

## 5. 我们的数据（可核验，不是构想）

- 出厂快照 897 条当前有效记录，历史 6,958 条，覆盖 npm / PyPI / MCP Registry / dsh 四个生态
- 每条都是 DSSE + Ed25519，公钥公开：`dataset/public_key.json`
- 离线验证器：浏览器单文件版 https://lanbass869-cell.github.io/canari/verify/ （WebCrypto，零上传）
- 归档：Zenodo DOI 10.5281/zenodo.24494977
- 已有外部消费者：`alexar76/warden` 的 `integrations/canari/`（v0.39.0 起随版本发布，维护者自写的 37 条测试在他们 CI 里跑）
- 我们产出的 receipt 已经是 #1404 的形状（`canari-receipt`，7 条测试）

## 6. 待发评论（草稿，未提交）

> Bringing implementation data to the `attestation` field, from a party that produces
> these receipts for four registries.
>
> I implemented #1404 as written (`canari-receipt`: 897 current and 6,958 historical
> receipts across npm, PyPI, the MCP registry and dsh; DSSE + Ed25519; published key),
> and the schema caught me doing the wrong thing - I had put the envelope into
> `attestation` without noticing it is an enum. Fixed on my side, but the fix made the
> gap visible.

> `attestation: third-party-attested` is currently unfalsifiable. `evidence_digest`
> proves the evidence was not edited; it does not prove who wrote it. A receipt can
> claim third-party attestation with a self-generated digest and validate cleanly.
>
> Minimal delta that does not pull key distribution into the registry:
>
> - `attestation_envelope` (object, optional): DSSE envelope, in-toto Statement v1 payload
> - `attestation_keys_ref` (string, optional): URL to the producer published public keys
> - one normative sentence: when `attestation` is `third-party-attested`, consumers MUST
>   verify the signature or downgrade the receipt to `publisher-asserted`
>
> The registry stays out of the key business (a URL, not keys) and publisher-asserted
> receipts are unchanged. `additionalProperties: true` already permits the fields.
>
> If the answer is "v1 stays unsigned and this becomes v2", that is reasonable - I would
> just ask that the description say so explicitly, because "attestation plus
> evidence_digest carry verifiability" currently reads as if the level were checkable.
