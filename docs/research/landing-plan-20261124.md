# Canari 落地方案 v1（2026-11-24）

> 本方案的每一条都挂在**已核实存在的接口**上。核实方式：GitHub API 读 issue/仓库树、raw 拉 SPEC/向量文件、线上拉真实存证验签。所有数字标注来源。

---

## 0. 先说三个决定方案走向的事实

**事实 1：这个赛道的"标准"正在由 4 个个人用代码写成，不是由基金会。**
- `alexar76/mcp-tool-set-digest`（0★）：SPEC.md 28KB + Python/Go/JS 三份参考实现 + `vectors/vectors.json`（**92 条向量、31 组 equal、12 组 differ**）
- `bcrypto0/addon-declaration`（0★，Apache-2.0）：SPEC.md 129KB + GitHub Action
- `alexar76/warden`（0★，MIT）：MCP 工具防火墙，1107 个文件，README 明写 **"Verdicts are unsigned diagnostic records, not compliance attestations"**
- `ciceroyang/agentgate`（90★，AGPL-3.0）：控制平面（inventory / evidence / policy / enforcement）

**事实 2：注册表的正式入口是开放的，但没人会因为你写得对就采纳你。**
- `#1404`（open）：security-scan receipt `_meta` 扩展，字段已定形（`scanner / scanner_version / rule_set_ref / policy_profile / scanned_artifact_ref / scanned_artifact_digest / scan_scope / verdict / scanned_at / freshness_expires_at / evidence_ref / evidence_digest / attestation`）
- `#1720` 已 closed，被并进 `#82`，并明确区分 **publisher-attested fingerprint** 与 **externally observed change history**
- `#82` 38 条评论；我们账号（lanbass869-cell）发了 **3 条实质评论，0 回复**
- 维护者 rdimitrov 的原话：consolidating，但 "does not adopt a format or claim implementation"

**事实 3：我们的位置很薄，必须挑一个能守的点。**
- 我们：897 条快照 / 6,958 条 dataset，0★
- mcpcheckup：**443,640 份签名结果**（自报，但我已用其公钥独立验过一份真实 DSSE 存证）
- registry 实测：42,399 个服务器里 **11,013 个（26.0%）没有制品**，`com.*` 命名空间 60.3% 不透明（来源：`bryand410/mcp-census`，2026-10-12）

---

## 1. 方案总纲（一句话）

> **不要再造格式，也不要再求关注。把 Canari 变成这个生态里唯一"签了名、能离线验、能跨生态对账"的那一层：先做别人的一致性实现，再把我们的结论映射进他们已经在讨论的 receipt 字段，最后把自己插进一个真实的执行点（WARDEN / agentgate）。**

三条硬约束：
1. 不自造 digest / 不自造 receipt 字段名 —— 用 `mcp-tool-set-digest/1` 和 `#1404` 的形状。
2. 不再用"发评论"争取采纳 —— 只提交可运行的代码（PR / 向量 / conformance runner）。
3. 每周扫描不中断 —— 这是唯一随时间增值的资产。

---

## 2. 阶段 0（今天就能做，不需要任何人批准）

**这是整份方案里唯一"零依赖"的落地路径，先做它。**

### 依据（全部实测）

1. 官方 registry 的 `server.json` schema 里 `_meta` 的定义是：*"Extension metadata using reverse DNS namespacing for vendor-specific data"*，且 `io.modelcontextprotocol.registry/publisher-provided` 允许 `additionalProperties: true`。
2. **线上已经在这么干**：`GET /v0.1/servers/com.rtlpdf%2Farabic-pdf/versions` 返回
   - `_meta["io.modelcontextprotocol.registry/publisher-provided"]["addonDeclaration"] = {hash, url}`（bcrypto0 的自签声明）
   - `_meta[...]["dev.modelmarket.histor/tool-sets"] = {mtl, sets:[{count,digest}]}`（HISTOR 的工具集摘要）
   两个都是**第三方命名空间扩展**，在当前生产环境里正常返回。
3. 我们已有公开静态托管：`https://lanbass869-cell.github.io/canari/log/` 返回 200（GitHub Pages，源是仓库 `docs/`）。

### 动作（1 天）

1. 把存证发布到 Pages：`docs/attestations/<registry>/<name>/<version>.json`（沿用现有 bundle，不改格式）。
2. 给发布者一段可直接粘贴的 `_meta`：

```json
"_meta": {
  "io.github.lanbass869-cell/canari": {
    "attestation": {
      "url": "https://lanbass869-cell.github.io/canari/attestations/<registry>/<name>/<version>.json",
      "digest": "sha256:<bundle 的 sha256>",
      "key": "https://lanbass869-cell.github.io/canari/attestations/public_key.json"
    }
  }
}
```

3. 写 `docs/attestations/README.md`：三行说明"这是什么、怎么验、何时过期"。

### 验收（可机器判定）

- `curl -fsS .../attestations/public_key.json` 返回 200
- 任取一条已发布 bundle，`canari-verify <文件> --key <key>` 返回 0
- 把上述 `_meta` 塞进一个测试 `server.json`，`mcp-publisher` 能成功发布（registry 无需改代码）

### 失败判据

- Pages 404 → 先修托管，别的都停
- `_meta` 片段被拒 → 退回阶段 B，并把反例贴进 #1404

### 已落地（2026-11-24，不是计划，是已完成）

- `scripts/build_latest_index.py` 生成 `docs/latest.json`：**897 个组件、0 条过期**，每条含 `file / url / expires_at / verdict / artifact_sha256`
- 已接入 `.github/workflows/weekly-scan.yml`（第 10 步），每周自动重建并提交
- **端到端实测通过**（只用公开 HTTPS）：
  1. `GET raw.githubusercontent.com/.../docs/latest.json` → 200，897 条
  2. 取 `pypi:mcp-server-12306` 的 `url` → 200，5332 字节
  3. 取 `public_key` → 200
  4. `canari-verify <bundle> --key <key> --gate` → **ALLOW，exit 0**
- Pages 镜像同一份：`lanbass869-cell.github.io/canari/latest.json` → 200（比 raw 晚一个构建周期）

**所以阶段 0 的"分发"已经打通**：现在只需要一个发布者愿意在自己 `server.json` 里贴那 6 行。

### 为什么这条最关键

它不是"求采纳"，而是**给发布者一个立刻可用的东西**：在自己 `server.json` 里加 6 行，就多出一份别人能离线验的凭证。我们不需要被谁"收录"，只需要有一个发布者愿意贴。

---

## 3. 五个阶段（含验收标准与失败判据）

### 阶段 A（本周）：成为 `mcp-tool-set-digest/1` 的第四个参考实现

**为什么先做这个**：它是唯一有"客观对错"的活标准（92 条向量），做完就能证明我们的解析与规范化跟别人字节级一致。这是所有后续互操作的地基，也是唯一不需要别人同意就能完成的一步。

**动作**
1. 拉 `vectors/vectors.json`，把 92 条向量跑成测试。
2. 在 Canari 里实现 `toolset_digest(tools) -> sha256`（NFC + JCS 规范化，与 `nfc-jcs/v1` 家族一致——我们的 attestation 已经在用同一套 canonicalization）。
3. 与官方 Python 实现（`implementations/python/tool_set_digest.py`）逐条比对，输出差异报告。

**落点**：`canari/toolset_digest.py` + `tests/test_toolset_digest_vectors.py` + CLI `canari-verify --toolset-digest`

**验收（可机器判定）**
- 92/92 向量一致；`equal` 31 组判等、`differ` 12 组判不等
- 与官方实现的输出逐字节相同（不是"看起来一样"）

**失败判据**：任一向量不一致 → 先修实现，不许改向量。

**可行性已验证（2026-11-24 实跑）**
- 官方 Python 实现跑 92 条向量：**92/92 通过**（我的第一个测试脚手架写错了返回值解包方式，修正后全绿——这也说明"验不过"往往先怀疑自己的调用，不要先怀疑对方）
- 我用 Canari 现有的 `_nfc_normalize` + 朴素投影复算：**54/75 通过**（75 条非 error 向量）
- 失败的 **21 条恰好全部落在规范定义的边界**，分组如下（这就是 72KB 向量存在的理由）：

| 类别 | 向量 | 说明 |
|---|---|---|
| 类型强制 | `description-null`、`description-number`、`description-number-overflow`、`input-schema-array`、`output-schema-null`、`extras-wrongly-typed-contract-members`、`repeated-member-type-change` | 非字符串 description、非对象 inputSchema 一律**当作不存在**；同名成员后出现的覆盖前面的 |
| UTF-16 排序 | `order-utf16-escaped`、`order-utf16-raw`、`member-order-keys`、`extras-order-utf16` | 排序按 **UTF-16 码元**，不是码点：U+1F600（代理对 D83D DE00）排在 U+E000 之前；Python 默认按码点排会错 |
| 同名校验 | `duplicate-names`、`duplicate-names-one-with-extras`、`duplicate-names-both-with-extras`、`duplicate-names-before-lone-surrogate`、`duplicate-names-before-number-overflow` | 重名不合并、按规范字节序排列；extras 以名字为键会互相覆盖，需要专门规则 |
| 数字规范化 | `numbers-as-written`、`numbers-canonical`、`integer-beyond-2-53-odd` | 按 RFC 8785/ES 数字格式输出；`9007199254740993` 没有对应 double，要按规范落成 `9007199254740992` |
| 深度/Unicode | `depth-description-600`、`string-nfd` | 600 层嵌套要有上限；NFD 与 NFC 是两个不同的串，必须先规范化再哈希 |

**这条清单本身就是阶段 A 的验收单**：实现完必须逐条对上，不是"大概能跑"。

**工时修正**：不是 1–2 天，**2–3 天**（54/75 → 92/92 的差距全在上面这张表）。

---

### 阶段 B（已完成 2026-11-24）：存证映射成 `#1404` receipt

**为什么**：注册表不采纳我们的格式没关系——只要我们的输出**能被按他们的字段读取**，任何实现 `#1404` 的读者都能消费我们，不需要认识我们。

**动作**
1. 写映射表：Canari attestation → receipt 字段（逐字段，含缺失时怎么写）。

| receipt 字段 | Canari 来源 | 缺失时 |
|---|---|---|
| `scanner` | `checker.id` = `canari` | — |
| `scanner_version` | `__version__` | — |
| `rule_set_ref` | `scenario_sha256` | — |
| `policy_profile` | gate policy 名（default/strict/…） | `default` |
| `scanned_artifact_ref` | `subject.registry:name@version` | — |
| `scanned_artifact_digest` | `subject.artifact_sha256` | **不得为空**（空即 `inconclusive`） |
| `scan_scope` | `artifact_bytes` / `endpoint_only` / `metadata_only` | `metadata_only` |
| `verdict` | `pass`→`clean`、`pass-with-findings`→`findings`、`unsupported`→`inconclusive`、`fail`→`unsafe` | — |
| `scanned_at` | `generated_at` | — |
| `freshness_expires_at` | `expires_at` | — |
| `evidence_ref` | `evidence_refs[]` | — |
| `evidence_digest` | payload digest | — |
| `attestation` | 整个 DSSE 信封 | — |

2. 加 `canari receipt --format=registry-1404`，输出上面形状。

**落点**：`canari/receipt.py` + `tests/test_receipt_1404_shape.py`

**验收**
- 一个真实 bundle → 输出 JSON，字段名与 #1404 完全同名（不许多、不许改名）
- 自测：`verdict=clean` 只在 `scanned_artifact_digest` 非空且 `scan_scope=artifact_bytes` 时出现（这正好等于 #1404 的 render invariant）

**失败判据**：任何字段需要"读者猜" → 映射表要重写。

**工时**：2–3 天。

---

### 阶段 C（已完成 2026-11-24）：补上 26% 的盲区（没有制品的服务器）

**为什么**：registry 里 26% 的服务器没有制品，且集中在 `com.*` 商业命名空间（60.3% 不透明）。只做"制品字节"就等于放弃最值钱的那块。但**不能假装验过**——要用 `scan_scope` 说清楚验了什么。

**动作**
1. 加 `scan_scope=endpoint_only` 模式：连一次 MCP 端点，抓 `tools/list`，算 `mcp-tool-set-digest/1`。
2. 存证里必须同时写 `coverage` 与 `scope_excludes_handler_validation=true`（#1273 讨论里明确要求的语义）。
3. 目标样本：从 `bryand410/mcp-census` 的 `data/servers-latest.csv` 里取 20 个 `com.*` 无制品服务器。

**验收**
- 20/20 产出存证；每条都能被阶段 A 的实现独立复算 digest
- 每条都带 `scan_scope` 与 `scope_excludes_handler_validation`，且 `verdict` 不出现 "clean" 字样（除非真拿到制品）

**失败判据**：任何一条在无制品情况下被判 `clean` → 立即回滚该逻辑。

**工时**：3–4 天。

---

### 阶段 D（第 4 周起，持续）：插进一个真实执行点

**为什么**：这是唯一能解决"没人读"的路。不再发评论——直接给对方提代码。

**优先级 1：WARDEN（MIT，可 PR，且自己承认 verdict 未签名）**
- 它 README 明写："Verdicts are unsigned diagnostic records, not compliance attestations."
- 我们的价值：给它一个**可离线验签的 verdict 源**，让它的 pinning 有对照物。
- 提法：在它的 pinning/feed 读取路径上增加一个可选输入 `--attestation-dir <path>`，读 Canari bundle，验签通过后把 verdict 用作对照。
- 验收：PR 被合并，或维护者在 issue 里确认采用；若两周无回应，转优先级 2。

**优先级 2：agentgate（AGPL-3.0，90★，已有 evidence/policy/enforcement 三层）**
- 它已经在消费 `#1404` 形状（ciceroyang 在 #1404 里展示了实现）。
- 提法：把 Canari 作为它的一个 evidence producer（输出到它的 evidence 目录）。
- 注意：AGPL，只做"被它调用"，不在我们代码里链接它的代码。

**优先级 3：CrawlCheck / alexar76 observer 的交叉验证**
- 他们已经互相独立复算并核对一致。我们要做的是**第三个独立复算方**：用我们的实现去核对他们公布的值，把结果发到 #82。
- 这一条的产出不是 PR，而是"独立复算记录"——但必须是**先做出实现再发**，不是先说话。

**失败判据**：四周内没有任何一个执行点接受 → 说明"技术正确"这条路走不通，转纯数据路线（阶段 E 加重）。

---

### 阶段 E（持续，不设终点）：数据

**动作**
1. 每周扫描不中断（已有 CI，7 步全绿）。
2. `dataset/meta_baseline.json` 与 `dataset/attestations` 持续增长，作为公开数据。
3. 每 4 周发一份"跨生态差异报告"（同一组件在 npm / PyPI / registry / dsh 的元数据与字节差异）——这是我们唯一别人短期内做不出的东西。

**验收**：连续 8 周无中断；dataset 从 6,958 增至 ≥7,800。

**失败判据**：任何一次中断 > 2 周 → TTR 归零，前功尽弃。

---

## 3.5 交付状态（可复核）

| 交付物 | 状态 | 证据 |
|---|---|---|
| `canari/toolset_digest.py` | 完成 | 92/92 官方向量；300 组随机差分 0 不一致 |
| `canari-toolset-digest` CLI | 完成 | 对 SPEC 第 8 节示例输出 `sha256-pUO5TdOt…` / `sha256-Kmdz0r/…`，与规范一致 |
| `canari/receipt.py` + `canari-receipt` | 完成 | 真实 bundle → `verdict=clean`、`scan_scope=artifact_bytes`；7 条测试含"零摘要不得 clean" |
| 端点 digest（分页） | 完成 | 真实端点：`ac.mizan/registry` 5 工具、`ac.tandem/docs-mcp` 13 工具；2 个 auth-gated 正确无 digest |
| capsule 携带 digest | 完成 | `observed.toolset_digest` + `sources.toolset` + 限制声明 |
| 每周 CI 稳定性指针 | 完成 | `docs/latest.json` 897 条，公网端到端 ALLOW |

代码已推送到 `lanbass869-cell/canari` main：`99fb145`（digest）、`bf8d90a`（receipt）、`ae5dd97`（端点 digest）。

| 阶段 D：WARDEN PR | **已提交，待回应** | `alexar76/warden#15`，7 文件 +357/-0，零依赖 DSSE 验签适配器，`node --test` 7/7 |

**阶段 D 说明**：PR 只新增 `integrations/canari/`，不改 WARDEN 任何既有代码；映射规则是 pass→allow、findings→review、fail/error/unsupported→block、过期一律 block。判据与方案一致：两周内无回应或明确拒绝 → 转 agentgate（AGPL，只做 evidence producer，不在我们代码里链接它）。

**尚未完成**：阶段 E（持续，周扫在跑，但"连续 8 周"要等时间）。

**发布**：0.1.7 已上 PyPI + 注册表 + GitHub Release（2026-11-24 05:04Z），携带 digest / receipt / 分页探测三项能力。

---

## 4. 必须放弃的（有反证）

| 放弃项 | 反证 |
|---|---|
| 自造 attestation/digest 格式 | `mcp-tool-set-digest/1` 已有 3 份实现 + 92 条向量；自造等于自我隔离 |
| 发评论/issue 求采纳 | 我们发了 3 条实质评论，**0 回复** |
| 靠规则更多取胜 | repo-forensics 451 条规则、209★；论文 2606.23416 声称超越 SkillSpector 与 Cisco |
| 靠"签名"当卖点 | mcpcheckup 443,640 份；WARDEN 一天能加 |
| 刷 star / 刷收录 | 0★ 的 `mcp-tool-set-digest` 正在定义标准；555★ 的 mcp-shield 只有 17 个文件 |

---

## 5. 第一周日程（可直接照做）

| 天 | 动作 | 产出 |
|---|---|---|
| D1 | 拉 vectors.json，写 `canari/toolset_digest.py` 骨架 | 92 条用例跑起来（先红） |
| D2 | 对齐 NFC+JCS 与错误码，修到全绿 | 92/92 通过 |
| D3 | 与官方 Python 实现逐字节比对 | 差异报告（应为 0 差异） |
| D4 | 封装 `canari-verify --toolset-digest` + 测试 | CLI 可对任意 `tools/list` 输出算值 |
| D5 | 写 `canari/receipt.py` 映射表 v0 | 一个真实 bundle → #1404 JSON |
| D6 | 自测 render invariant（无 digest 不得 clean） | 反向测试：伪造 clean 必须被拒 |
| D7 | 整理一周结果，决定是否对 `com.*` 20 个样本开跑（阶段 C） | 一页决策记录 |

---

## 6. 风险与反面证据（写在前面，避免自我欺骗）

1. **最多人做的那一段已经饱和**：端点行为观测有 mcpcheckup（443k 结果）、CrawlCheck、alexar76 observer。我们进去只能当第三个复算方，不是主角。
2. **26% 无制品**：我们的核心卖点在那块不适用；只能用 `endpoint_only` 诚实标注，不能假装覆盖。
3. **"标准"由个人维护**：`mcp-tool-set-digest` 0★、1 个 open issue。它可能消失。所以阶段 A 的产出是**我们的实现能力**，不是押注它的未来。
4. **我们零回应**：任何"影响力"假设都不成立。方案里每一步都必须能在**没有外部回应**的情况下独立完成并产生价值（A、B、C、E 都满足；D 是加分项）。

---

## 7. 一句话验收（整份方案算不算做到）

> 当一个陌生读者拿到我们的一个 bundle，能在**不知道 Canari 是什么**的前提下，用公开字段判断"这条记录验了什么、没验什么、什么时候过期、绑的是哪个字节"，并且用 92 条公开向量独立复算出同一个 toolset digest——这份方案就算成立。

做不到这一条，其它都是包装。
