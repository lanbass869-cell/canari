# 全网还有哪些问题我们能解决并推进
## 更正（2026-12-03）

本文里引用我们自己发到上游的两个数字/口径有错，已在上游更正，此处同步。**下面的原文照抄保留，因为本文的作用是记录"当时发了什么"，不是记录"现在认为什么是对的"。**

| 位置 | 当时写的 | 实测真值 | 状态 |
|---|---|---|---|
| registry #1783 | 2,116 records over 468 servers | **2,315 条 bundle / 471 个 server**（截至 2026-11-30） | 已更正，issuecomment-7379486538 |
| registry #1783 | "scanned the official registry **daily** for three weeks" | 该窗口内只有 **10 个扫描日**（11-09/10/11/23/25/26/27/28/29/30），缺 11-12..11-22 共 **11 天**、缺 11-24 共 **1 天**；11-25 起才逐日连续 | 已更正，同上 |
| registry #1404 | "a signed **daily** scanner over four registries for three weeks" | 发评论当时（截至 11-30）的全库口径是 **13 个扫描日 / 23 天窗口**，含 9 天空洞（11-13→11-23）与 1 天空洞（11-23→11-25）；11-25 起才连续 | 已更正，issuecomment-7379699719 |

两条更正都是**自我发起**：#1783 是 NagaYu 主动问『写错了请说』，#1404 没人问、也没人回过我们前 3 条评论，但夸大覆盖率的声明挂在那里就该摘掉，跟有没有人读无关。

不受影响、复核后仍然成立的：`0% 带真实 artifact digest`（2,315 条里非零 sha256 恰好 0 条，逐条重推）、`4,247 / 872 / 872-of-872 / 22,056 / 1,819` 这组判定与归因数字。论文 Fig.1 从一开始就把空洞画成灰带并写明"十一次扫描 / 二十天窗口 / 从 11-25 起连续"，所以论文侧没有这个错。

★根因：引用账本数字时拿了几天前的快照当现值。账本每天在动，server/bundle 数必须**每次重新推导**。

---

2026-11-30 · 方法：GitHub Search API（issue/PR，按更新时间排序）+ 逐条读正文、评论、PR 文件列表；arXiv 近三个月关键词扫描。数字全部来自本仓 `docs/metrics/`，可复算。

## 0. 结论（第二轮修正后）

**最该动手的是 PR #1404 的一个字段，不是 #1273 的设计讨论。**

`modelcontextprotocol/registry#1404` 是 #1273 的落地实现（作者 eeee2345，open，24 条评论，最后更新 2026-11-26）。它的 receipt 里有一个 `rule_set_ref`，PR 说明写着：

> `scanner` and `rule_set_ref` are **open strings** so any community scanner can populate them

这正是我们实测过的失败模式：**标签是开字符串，规则变了标签可以不变**。我们有 872 条记录证明这一点——所以这条评论不是意见，是证据，而且指向一个还没人质疑的字段。

其余三条按价值排序：**#1783**（内容完整性，我们 0% 的测量）、**in-toto #67**（撤销，我们的集合头）、**GuardDog Windows**。

**GuardDog 这条今天升级了：不是一个「跑不起来」的抱怨，是两个一行修复，且都做了 A/B。**
- 中文 Windows 直接 import 失败（读自家 semgrep 规则 YAML 没指定 `encoding="utf-8"`）；
- 临时目录清理抛 WinError 32（`.git/objects/pack` 仍被占用），把已经拿到的扫描结果吞掉；改 `ignore_cleanup_errors=True` 后同一命令正常返回，恢复原版即复现。

## 1. 证据表

| 位置 | 状态 | 他们在问什么 | 我们有什么 | 判断 |
|---|---|---|---|---|
| registry **#1404** | PR open，24 评论，11-26 更新 | `rule_set_ref`/`scanner_version` 是开字符串；`scanned_artifact_digest` 必填 | 872/4,247 变更、**872/872 标签未变**、1,819/1,819 重放可归因 | **打这个字段** |
| registry **#1405** | closed（同日） | HarperZ9 的并行实现 | — | 已被 #1404 取代，不用管 |
| registry **#1273** | issue open，10 评论 | 设计讨论，已收敛 | 同上 | 设计已定，去 PR 更有用 |
| registry **#1783** | issue open，11 评论，11-01 | npm/PyPI 条目没有内容哈希 | ~~2,116 条~~ **实测 2,315 条 bundle / 471 server，0% 有真实 digest**（见第 0 节更正） | 补一组注册表侧的数 |
| registry **#1706** | issue open，9 评论 | listing swap（1,075/41,351 换过 target） | 468 个 MCP server | 规模打不过，不做 |
| registry **#1863** | PR open | 把第三方「MCP Transparency Log」加进社区列表（tool surface + Merkle + mcp.lock） | 我们做包字节与裁决 | 邻居，不是对手 |
| in-toto **#67** | issue open | 支持撤销 | supersedes + 签名集合头，四种回滚修复前后 | spec 慢，长期 |
| pypi/warehouse **#20927** | issue open，19 评论，11-05 | 「attestation 到底往哪走」，含单人维护者等替代威胁模型 | 「attestation 证明谁上传，不证明检查了什么」 | 只听不发，没有 PyPI 站位 |
| npm/cli **#10300** | issue open，11-13 | `npm audit signatures` 间歇性 EMISSINGSIGNATUREKEY | 我们自己的验证器经验 | 不在车道内 |

### 1.1 我们已经在 #1404 发过什么（避免重复）

- 2026-11-25：`attestation` 是枚举但 `third-party-attested` 不可证伪；给出 `attestation_envelope` + `attestation_keys_ref` + 一条 MUST 的最小增量。
- 2026-11-26：按 draft schema 自检，列出我们踩的六处；指出 `scanned_artifact_digest` 必填导致「注册表不发布摘要」的条目**根本无法出 receipt**（dsh 侧 44%）。

所以这次**只讲 `rule_set_ref`**，不重复上面两条。

## 2. 为什么 `rule_set_ref` 是开字符串不行（我们的证据）

- 4,247 个被扫过不止一次的组件版本里，872 个（20.5%）裁决变过。
- **872/872** 在变更前后携带完全相同的 `(kind, id, tools)` 字符串——我们的版本号在规则变的时候没有动。
- 22,056 条字节绑定记录里，**100%** 从记录本身无法归因。
- 把两版规则分别重放：19,408 两版同解、829 仅新版、**1,819 仅旧版**、0 条不可解释。

结论：如果 `rule_set_ref` 允许任意字符串，它就退化成我们已有的 `scanner_version`——而 `scanner_version` 已经证明不够。真正可比的是**判定过程的摘要**（哪些状态算否决、按什么顺序、阈值在哪），即 `policy_digest`；外加一个**发射器源码摘要**（我们的 11-23 案例：折叠没变、一个 check 的状态词从 `skip` 变 `not_applicable`，同一份字节上 unsupported→pass）。

## 3. 草稿

### 3.1 给 #1404（`rule_set_ref` 语义）

> One field in this receipt is doing more work than its type allows: `rule_set_ref`.
>
> The PR describes `rule_set_ref` and `scanner_version` as open strings so any scanner can populate them. We ran a signed daily scanner over four registries for three weeks and can report what that costs. Of 4,247 component-versions scanned more than once, 872 (20.5%) were not always scored the same. Every one of the 872 carries a **byte-identical** scanner tuple across the change: our version string stayed constant while our rules moved. Across 22,056 byte-bound records, none is attributable from the record alone. Replaying the two rule versions over the stored checks attributes 1,819 of 1,819 disagreeing records and leaves nothing unexplained — but only to someone holding the rule table.
>
> So a string identifier does not make a receipt comparable; it makes it look comparable. The minimum that works is a digest of the decision procedure: which statuses veto, in what order, which checks exist. We compute `sha256` over a canonical table of exactly that, and also a digest over the emitting sources, because a change in what a check reports moves the verdict without touching the fold (2026-11-23: one check moved from `skip` to `not_applicable` and flipped unsupported→pass on identical bytes).
>
> Concrete ask, no key distribution involved: allow `rule_set_ref` to be either an opaque string or `sha256:<hex>`, and say in the description that a digest is the form two receipts can be compared by. Scanners that cannot produce one keep working; scanners that can, become diffable.
>
> The fixture is already public if you want to check the claim yourself: 22,056 minimal records in a 380 KB gzipped JSONL plus a ~70-line offline verifier (no corpus, no store, no network). It prints 19,408 / 829 / 1,819 / 0 and exits non-zero if the numbers stop matching.

### 3.2 给 #1783（内容完整性）

> One registry-side number. We scanned the official registry daily for three weeks: 2,116 records over 468 servers, and **0%** carry a real artifact digest.
>
> **[更正 2026-12-03]** 上面这句是当时实际发出的原文。其中 "daily for three weeks" 与 "2,116 records over 468 servers" 均不实：真值 2,315 条 bundle / 471 个 server，窗口内只有 10 个扫描日（11 天空洞）。已在上游更正。0% digest 成立。 Not a coverage gap — the entries expose endpoints and the schema has no place for a package digest, so a client cannot check bytes even in principle.
>
> The design constraint we hit in #1404 is worth planning for here: a required digest field cannot express "no bytes obtained", and the workaround (all-zero digest) is the silent upgrade we are all trying to avoid. Optional digest + an explicit `digest_absent_reason` keeps the absent case honest and the present case checkable.

### 3.3 给 in-toto #67（撤销）

> A working shape, if useful: revocation as **set** membership rather than a per-record flag. Records carry `supersedes` (advisory) plus a signed Merkle head over the whole set; the consumer resolves "newest" by timestamp over the set and refuses when the store does not match the head. Before the head, four rollback variants (delete newest, truncate, strip envelope, rename away) all returned ALLOW with every surviving signature valid; after it, all four BLOCK. Superseded records are never deleted — the history is the evidence.

### 3.4 GuardDog 2.10.0 在 Windows 上有两个可修的一行 bug（已本地验证）

**Bug A：非 UTF-8 区域（中文 Windows）直接起不来。**
```
UnicodeDecodeError: 'gbk' codec can't decode byte 0xab in position 722
  guarddog/analyzer/sourcecode/__init__.py:79  yaml.load(fd)
```
第 78 行 `open(os.path.join(current_dir, file_name), "r")` 没有 `encoding="utf-8"`，于是用系统区域编码去读它自带的 UTF-8 semgrep 规则。`PYTHONUTF8=1` 或 `python -X utf8` 可绕过——我们自己的 harness 一直设着，所以三周没发现；普通中文 Windows 用户第一次运行就会撞上。

修法：`open(..., "r", encoding="utf-8")`。

A/B（同一台机、同一条命令、不设 `PYTHONUTF8` / 不加 `-X utf8`）：
- 原版 → `UnicodeDecodeError: 'gbk' codec can't decode byte 0xab in position 722`（import 阶段就死）
- 只加 `encoding="utf-8"` → `mcp-server-llmling@0.2.0` 正常返回 JSON
- 还原原版再跑一次 → 同一异常复现

**Bug B：临时目录清理在 Windows 上抛 WinError 32，把扫描结果吞掉。**
```
ERROR: Error occurred while scanning target X: '[WinError 32] ...'
  'C:\\Users\\...\\Temp\\tmpc_5cmbfv\\sources\\<name>\\.git\\objects\\pack\\pack-....pack'
```
`scanners/scanner.py:219` 用 `with tempfile.TemporaryDirectory()`，退出时删除目录；GuardDog 会把上游源码仓 clone 到 `sources/<name>/`，Windows 上 `.git/objects/pack` 仍被占用，`__exit__` 抛错，覆盖掉已经拿到的结果。

A/B（同一台机、同一包、同一命令）：
- 原版：`mcp-server-llmling@0.2.0` → `[WinError 32] ... .git\\objects\\pack\\pack-...`
- 把 `TemporaryDirectory()` 改成 `TemporaryDirectory(ignore_cleanup_errors=True)`（3.10+，其 `Requires-Python` 是 `>=3.10,<4`）→ 同一条命令正常返回 JSON
- 同时恢复原版再跑一次，WinError 32 复现 —— 不是偶发

修法：`ignore_cleanup_errors=True`（代价：极端情况下 %TEMP% 里留目录，比丢结果好）。我们在本地已打这两个补丁，baseline 才稳定。

两处 diff（对照 2.10.0 安装包，各一行）：

```diff
--- a/guarddog/analyzer/sourcecode/__init__.py
+++ b/guarddog/analyzer/sourcecode/__init__.py
@@ -76,5 +76,5 @@
 for file_name in semgrep_rule_file_names:
-    with open(os.path.join(current_dir, file_name), "r") as fd:
+    with open(os.path.join(current_dir, file_name), "r", encoding="utf-8") as fd:
         data = yaml.load(fd, Loader=SafeLoader)
```

```diff
--- a/guarddog/scanners/scanner.py
+++ b/guarddog/scanners/scanner.py
@@ -217,5 +217,5 @@
-        with tempfile.TemporaryDirectory() as tmpdirname:
+        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdirname:
             # Directory to download compressed and uncompressed package
             return self._scan_remote(
```

拟提 issue 标题：
1. `guarddog fails to import on Windows with a non-UTF-8 locale (rules YAML opened without encoding)`
2. `TemporaryDirectory cleanup raises WinError 32 on Windows, masking scan results (.git pack still locked)`

## 4. 不建议做

- **#1706**：对方用 41,351 个服务器做过全量，我们 468 个没有增量。
- **泛泛自我介绍**：这个圈子 2026 下半年已经挤满（#1863 的 tool-surface log、atpp 的每日扫描、Kraishan 的 21,643 服务器普查）。没有具体数字的「我们也有日志」只会被当噪音。
- **#20927 / npm#10300**：不在车道内，只作为背景观察。

## 5. 动作顺序

1. **GuardDog 两个 issue**——这是唯一「修法已验证」的一条，回报最确定。
2. #1404 的 `rule_set_ref` 评论（本仓已有全部数字与 fixture）。
3. #1783 的 0% 评论。
4. #67 最后。

## 6. 空白确认（arXiv，近三月）

三组查询（attestation+staleness、verdict+reproducibility、supply chain+attestation+expiry）没有任何一篇测「裁决的自我一致率/变更归因」。最近的是 2608.00997（描述漂移，§7.1 明确排除 finding 有效性）与 2608.00801/2610.08771（agent 运行时 attestation 新鲜度，对象不同）。**这个格子还空着。**

## 7. 已发布（2026-11-30）

| 去处 | 链接 | 形式 |
|---|---|---|
| DataDog/guarddog | https://github.com/DataDog/guarddog/issues/938 | 新 issue：非 UTF-8 区域 import 失败 + 一行修法 + A/B |
| DataDog/guarddog | https://github.com/DataDog/guarddog/issues/939 | 新 issue：临时目录清理吞结果 + 一行修法 + A/B |
| registry PR #1404 | https://github.com/modelcontextprotocol/registry/pull/1404#issuecomment-new | 评论：`rule_set_ref` 开字符串 → 872/1,819 的测量 + 建议允许 `sha256:<hex>` |
| registry #1783 | https://github.com/modelcontextprotocol/registry/issues/1783 | 评论：~~2,116 条~~（更正为 2,315 条 / 471 server）MCP 记录 0% 绑定字节 + 必填 digest 的不可表达性；12-03 已追加更正评论 |
| in-toto #67 | https://github.com/in-toto/attestation/issues/67 | 评论：撤销做成集合成员 + 四种回滚的修复前后 |

### 7.1 当天回报（2026-11-30）

- **#1783 的提案正文已采纳我们的测量**：NagaYu 把「2,116 条记录、468 个 server、0% 有真实 digest」写进 `Proposal` 的 *measured* 一节，并注明 *reported by @lanbass869-cell*；同时把「digest 必填会让『没拿到字节』不可表达」写成了设计约束（结论是保持 optional 而不是妥协）。
- **GuardDog 两个 issue 被以「不支持 Windows」关闭**，但 #938 明确写 *Feel free to submit a PR fixing this issue*。
- 据此**已提交 PR**：https://github.com/DataDog/guarddog/pull/940 （fork = lanbass869-cell/guarddog，分支 `windows-portability-fixes`，base `DataDog:v3`，2 文件 +2 −2）。并在 #938/#939 各留一条指向 PR 的评论。
- #1404、#67 暂无回应。

发送方式：Edge 真实登录态（issue 用 `?title=&body=` 预填后点 Create；评论用真实键盘输入后点 Comment，因为 React 受控 textarea 直接赋值不会更新状态）。每条发布后都用 GitHub API 复核过（issue 存在、评论数 +1、最后一条作者是本人）。

## 7. 边界

- 检索覆盖 GitHub issue/PR 与 arXiv，不含 ACM DL 全文与私有邮件列表。
- 发帖是以你的账号公开表态，需你点头。
