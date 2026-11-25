# canari-population — dsh 全量（2026-11-25）

这个 Release 发布的是一份**可以逐条验证**的登记：dsh.so 市场上每一个插件，
按注册表 #1404 的 receipt 形状给出结论，并附上它背后的签名 bundle。

**没有发布任何东西，这份是待发布稿。**

## 资产

| 文件 | 大小 | 用途 |
| --- | --- | --- |
| `dsh-population.jsonl.gz` | 2.29 MB | 16,256 个组件，一行一条，读完即可回答 |
| `dsh-population.bundles.tar.gz` | 9.4 MB | 16,256 份签名 bundle + `public_key.json` |
| `dsh-population.RELEASE.json` | 2 KB | 两个文件的 sha256、条数、公开 key 是否存在 |

## 怎么用

```
canari-receipt --registry dsh-registry --name aegis   --population dsh-population.jsonl.gz --evidence <解压后的目录或 URL>
```

返回的 receipt 里带完整 DSSE envelope；不带 `--evidence` 时只给指针
（`attestation_envelope_digest` + `evidence_bundle`），自己按摘要去取。

## 结论分布（口径：2026-11-25 单次全量扫描，16,256 条，0 错误）

- `pass-with-findings` 9,088（55.9%）：存在性通过，且声明了 git commit
- `unsupported` 7,168（44.1%）：存在性之外的检查全部 unsupported
  —— 上游没有发布来源绑定，我们也不 hash 它的字节

**这不是「全部安全」。** 44.1% 的条目只能回答「它在市场上」，不能回答「这份代码安全」。
把 `unsupported` 说成通过，是我们反复修过的 verdict 通胀问题，不会在这个 Release 里复发。

## 自审（发布前必过）

打包脚本会对**每一条**记录做四项检查，全过才允许打包：文件 sha256 对得上、
DSSE 签名用随包公钥验得过、payload digest 对得上、subject 与行一致。

实测（2026-11-25）：**16,256 条全部通过，0 失败，0 过期，4.3 秒**。
`scripts/audit_population.py` 可以单独跑；`scripts/publish_population.py`
把它当闸门，任一条失败就拒绝打包。

索引本身可复现：同样一份 store 两次构建，sha256 完全相同
（`5389d3b3...` 两次一致）。所以公布的摘要标识的是内容，不是构建时刻
——这条原来是有 bug 的，测试只比了同一秒内的两次构建。

## 能验证什么、不能验证什么

- 能：每个 bundle 的 DSSE 签名用随包公钥可验；每行与 bundle 的 payload digest 必须一致
  （`--evidence` 会同时校验文件 sha256 和 payload digest，两者任一不符即拒绝）
- 不能：不能证明字节安全。dsh 没有可供我们下载并 hash 的 tarball，
  所以 `scan_scope` 是 `endpoint_only`，receipt 里明确写着
  `scope_excludes_handler_validation: true`

## 不可变性

dsh.so 没有公开的发布/删除规则。我们能证明的是：条目会从市场索引消失（这个路径 2026-11-25 才接上，
之前是死代码）。消失之后同名同版本能否重建、字节是否相同，`unknown`，不猜。
