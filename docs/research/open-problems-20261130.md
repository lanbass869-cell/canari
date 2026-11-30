# 全网还有哪些问题我们能解决并推进

2026-11-30 · 检索方式：GitHub Search API（issue/PR，按更新时间排序）+ 逐条读正文与评论；未使用任何推测。

## 0. 结论

三处值得动手，按「我们已经有东西可交付」排序：

1. **modelcontextprotocol/registry #1273**（安全扫描 receipt，open，10 条评论，2026-05 开）——讨论已经收敛到「scanner-neutral、digest-bound、scope 明确」，而我们有唯一一组实测数据（872/4,247、0% 可归因）和一个可运行实现（PR #1404）。他们讨论里要的 `rule_set_ref`，正是我们刚做的 `policy_digest`。
2. **modelcontextprotocol/registry #1783**（npm/PyPI/OCI 的内容完整性字段，open，11 条评论，2026-11-01 开）——我们测过 MCP Registry 2,116 条记录 **0%** 绑定字节，并且踩过「digest 必填导致无版本条目无法表达」的坑（已在 #1404 的评论里给出反例）。
3. **in-toto/attestation #67**（Support attestation revocation，open）——我们有可运行的 supersession + 签名集合头，能挡住四种删最新记录的回滚；但 spec 节奏慢，作为长期布局。

外加一个最小可交付：**GuardDog 2.10.0 在 Windows 上的 WinError 32**，我们手里有 6 个稳定复现件且没有现成 issue。

## 1. 证据表

| 位置 | 状态 | 他们在问什么 | 我们有什么 | 缺口 |
|---|---|---|---|---|
| registry **#1273** | open，10 评论 | 给条目加可选 `security_scan`：scanner 名/版本/规则集/扫描时间/verdict/freshness，且 `clean` 只能表示「在该 scanner 版本、ruleset、policy profile 与 artifact digest 下 clean」 | PR #1404 的 receipt 扩展（已在评审）+ `policy_digest`/`build_digest` 实现 + 22,056 条字节绑定记录的归因测量 | 没有把测量贴到该 issue |
| registry **#1783** | open，11 评论 | npm/PyPI 条目没有内容哈希；客户端无法确认收到的字节就是发布者发布的字节；提议可选 integrity 字段 | 2,116 条 MCP registry 记录 0% 有真实 digest；#1404 里已证明「digest 必填」会把无版本条目挡在门外 | 没有把「0%」这组数贴过去 |
| registry **#1706** | open，9 评论 | 同名服务器的 target 在版本间被换掉（1,075/41,351 换过 remote domain 或 owner，698 个标题描述都没变） | 我们有 drift/supersedes 历史，但 MCP 侧只有 468 个 server | 规模打不过（对方 41k），边际价值低 |
| in-toto **#67** | open | 支持撤销 | 已实现的 supersedes + 签名集合头 + 4 种回滚攻击的修复前后对比 | spec 层推进慢 |
| **#1863**（PR） | open | 把「MCP Transparency Log」加进社区项目列表——夜间记录每个 remote endpoint 实际返回的 tool surface，RFC 6962 Merkle + 签名树头 + mcp.lock | 我们做的是包字节 + verdict + 见证 cosign，与它不重叠 | 它是邻居不是对手；应在我们的定位里点名区分 |
| GuardDog | 无相关 open issue | — | 6 个包在 2.10.0 下扫描失败（WinError 32，串行也复现） | 需要提 issue + patch |

补充情报：#1706 的作者是 `bl014h`，即 atpp 的作者（同一批人）；#1863 的作者 `yassinht` 自建了 MCP 的透明日志。两条都说明这个圈子里「日志 + 漂移」已经有人在做——我们的差异必须落在 **包字节绑定 + 裁决可归因 + 独立见证** 上，而不是「我们也有日志」。

## 2. 为什么这三条叫「能解决」而不是「能评论」

- #1273 要的字段，我们**已经在跑**：receipt 有 verdict、有 scope、有 expires_at；新加的 `policy_digest`/`build_digest` 正好回答「scanner 版本」到底该记什么（记字符串没用——我们自己 872 条记录的标签一字未变）。
- #1783 要的证据，我们**已经测过**：0% 不是覆盖率不足，是 schema 里没有位置放。
- #67 要的撤销语义，我们**已经实现并攻击过**：删除最新记录在修复前四次全部 ALLOW，加集合头后全部 BLOCK。

三条都不需要新代码，只需要把已有的东西写成对方能用的形式。

## 3. 草稿（可直接发，发前需本人确认）

### 3.1 给 #1273

> Supporting the receipt shape (scanner-neutral, digest-bound, scoped), with one measurement that may help settle what `rule_set_ref` should be.
>
> We run a signed daily scanner over npm/PyPI/MCP-registry/dsh (34,632 records, 2026-11-08..11-28). Of 4,247 component-versions scanned more than once, 872 (20.5%) were not always scored the same. Every one of the 872 carries a **byte-identical** checker tuple (name + version string) across the change: our version string did not move when our rules did. Of the 22,056 byte-bound records, 100% are therefore unattributable from the record alone; replaying the two rule versions attributes 1,819 of 1,819 disagreeing records, and nothing is left unexplained.
>
> That is the argument for making `rule_set_ref` a **digest of the decision procedure** rather than a version label: `sha256` over a canonical rule table (which statuses veto, in what order, which checks exist). We also record a second digest over the emitting sources, because a change in what a check reports moves the verdict without touching the fold (we had exactly that case on 2026-11-23: one check moved from `skip` to `not_applicable` and flipped unsupported→pass on identical bytes).
>
> If useful I can share the 1,819-record fixture and a ~200-line verifier that recomputes the verdict from the stored checks and reports "different rule" instead of guessing. It runs offline.

### 3.2 给 #1783

> One number and one schema constraint from the MCP side.
>
> We scanned the official registry daily for three weeks: 2,116 records over 468 servers. **0%** carry a real artifact digest — not because we did not look, but because the entries expose endpoints, and the schema has no place for a package digest. So a client cannot check bytes today even in principle.
>
> The constraint worth designing around: our receipt proposal (#1404) failed schema validation on entries that have **no version** — a required digest field makes "I could not obtain bytes" unrepresentable, and the workaround (all-zero digest) is exactly the silent upgrade we should avoid. An optional digest plus an explicit `digest_absent_reason` (unsupported_package_type / no_version / fetch_failed) keeps the absent case honest and still lets the present case be checked.

### 3.3 给 in-toto #67

> A working shape for revocation, if useful: we treat revocation as **set** membership rather than a per-record flag. Every record carries `supersedes` (advisory) plus a signed Merkle head over the whole record set; the consumer resolves "newest" by timestamp over the set and refuses when the store does not match the head. Before the head, four rollback variants (delete newest, truncate, strip envelope, rename away) all returned ALLOW with every surviving signature valid; after it, all four BLOCK. Superseded records are kept, never deleted — the history is the evidence.

### 3.4 GuardDog（issue 草稿要点）

- 环境：Windows 11，GuardDog 2.10.0，`python -m guarddog <registry> scan <name> --version <v>`
- 现象：`ValueError: Error occurred while scanning target ...: [WinError 32] The process cannot access the file because it is being used by another process`
- 复现：6/130 个包，串行（--jobs 1）同样失败；同一包在 Linux CI 上通过
- 猜测根因：解包/删除临时目录时仍有句柄未释放（Windows 不允许删除被映射的文件）
- 可提供的 patch 方向：扫描结束后先 `gc.collect()`/显式关闭，再对 `shutil.rmtree` 加 `ignore_errors` + 重试；或用独立 tempdir + `delete=False`

## 4. 不建议做的

- **#1706**：对方已经用 41,351 个服务器做过全量对比，我们 468 个没有增量；除非换成「变更可归因」的角度（谁的规则变了），但那是另一个提案。
- **泛泛地宣布「我们也有扫描器/日志」**：这个圈子 2026 下半年已经挤满（#1863 的 tool-surface log、atpp 的每日扫描、Kraishan 的 21,643 服务器普查）。没有具体数字的自我介绍只会被当噪音。

## 5. 建议的动作顺序

1. 发 #1273 的评论（带 872/1,819 的测量 + `policy_digest` 提议）。
2. 发 #1783 的评论（0% + digest 必填的反例）。
3. 提 GuardDog 的 Windows issue（带 6 个复现包名与最小 patch 方向）。
4. #67 留到最后——spec 节奏慢，先把前三条的反馈拿到再决定投入。

## 6. 边界

- 检索只覆盖 GitHub issue/PR 与已知论文；没有做全站爬取，也没读私有邮件列表。
- 上述数字全部来自本仓 `docs/metrics/` 与 `scripts/verdict_churn.py`、`replay_attribution.py`，可复算。
- 发帖前需要本人确认：这是以你的账号在公开仓库发言。
