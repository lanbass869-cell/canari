# Artifact 投稿方案（2026-11-24）

> 前提：**研究空位这条路已四次证否**（理论/算法/测量/闭窗，每次都是真论文打掉）。
> 本方案不假装是理论贡献，只回答一个问题：**我们手上这些东西，能变成什么可引用的产出。**

## 1. 我们实际有什么（全部可核验）

| 资产 | 规模/状态 | 证据 |
|---|---|---|
| 签名存证 | 897 条（出厂）/ 6,958 条（历史） | 0 过期、每条约 3.6KB、DSSE + Ed25519 |
| 数据集 | 6,958 条、4 个生态、CC-BY-4.0 | `dataset/MANIFEST.json` 6,990 个文件 |
| 标准实现 | `mcp-tool-set-digest/1` | **92/92** 官方向量 + 300 组差分 0 不一致 |
| 外部集成 | WARDEN 适配器 | **31/31**（对方 owner 写的测试） |
| 可复现构建 | wheel 两次构建 | 949 成员 0 差异 |
| 在线服务 | `docs/latest.json` + MCP server | 897 组件、公网可用、零参数 ALLOW |
| 发布 | PyPI / MCP registry / GitHub Release | 0.1.7 三处一致 |

## 2. 三个候选出口（按可行性排序）

### A. JOSS（Journal of Open Source Software）— 最现实，但有一道门槛

**官网核对结果（2026-11-24 实取 joss.readthedocs.io / joss.theoj.org）**：

必须满足的条件（原文要点）：
- 开源且用 **OSI 认证许可证**（我们 Apache-2.0 ✅）
- **有明确的科研用途**（"Have an obvious research application"）← **这是风险点**
- 功能完整，不是半成品、不是一次性脚本
- 有文档、有测试（我们 ✅）
- `paper.md` + BibTeX **与代码放在同一个 Git 仓库**
- 提交后用 Zenodo/figshare 归档并拿 DOI，更新到评审线程

**风险（必须先接受）**：Canari 严格说是给 agent 生态用的安全工具，不是传统意义的科研软件。唯一站得住的说法是：**它产出可引用的实证数据集**（6,958 条跨 4 生态的签名存证），使"agent 组件供应链"这类实证研究成为可能。这个说法成立与否，决定 JOSS 会不会以 "not research software" 拒稿。

**我们缺什么**：`paper.md`（0）、Zenodo 归档 + DOI（0）、以及上面那段"科研用途"论证。

### B. MSR 2027 Data & Tool / FSE Tool Demo

- 需要**一篇 4–10 页的论文 + artifact**，评审看"工具解决了什么真实问题 + 能否复现"。
- 我们缺：一个能说清"谁在什么场景下用它"的故事。WARDEN 集成是这个故事的支点。
- 风险：需要有外部使用者或至少一个真实集成案例（我们有一个，但还在 PR 阶段）。

### C. 数据集论文（SciData / 数据描述类）

- 卖点：跨 4 生态、带签名、可离线验、连续采集。
- 硬伤：**只有 6 个扫描日、断过 9 天**。数据集论文最看重时间跨度，现在不够。
- 需要：至少 3–6 个月连续数据。

## 3. 推荐路径

**先 A（JOSS），用 B 的故事，C 等数据攒够再说。**

理由：A 的门槛是工程完备性，我们最强；B 需要外部采用证据（PR 未合并）；C 需要时间（我们没有）。

## 4. 一周可完成的最小动作（JOSS 方向）

| 天 | 动作 | 产出 |
|---|---|---|
| 1 | 核对 JOSS 官网当前要求（不能凭记忆写） | 要求清单 |
| 2 | 写 `paper.md`：一句话定位 + statement of need + 与最近邻的区别 | 初稿 |
| 3 | 补"最小可运行示例"：全新环境 → pip 装 → 一条命令出结论 | README 段落 + 实测记录 |
| 4 | 补 API 文档入口（现有 15 个 CLI 的用法汇总） | `docs/cli.md` |
| 5 | 建 Zenodo 归档（tag + DOI） | DOI |
| 6 | 内部预审：按 JOSS review checklist 自查 | 缺陷清单 |
| 7 | 投稿 | 提交记录 |

## 5. 必须写清的边界（避免又一次"变装"）

- 这是**软件论文**，不是研究论文。它的贡献是"一个可复现、可验证、被外部集成的工具"，不是新定理。
- 不得在 `paper.md` 里暗示任何理论新颖性——四个方向都已被证否。
- 不得声称"首个"：2608.00997（89 天纵向测量）、2610.33633（ProbeID）、2611.27095（receipt+Merkle）都在前面。

## 6. 失败判据

- 若 JOSS 以"out of scope / 已有同类工具"拒稿 → 说明这个工具有替代品，本线停。
- 若 WARDEN PR 最终未合并 → MSR/FSE 那条也失去支点，只剩 JOSS。

---

## 5. 2026-11-24 实测更新：JOSS 已加硬门槛，我们当前不合格（结论前置）

**Zenodo 归档已完成**：DOI **10.5281/zenodo.24494977**（concept 10.5281/zenodo.24494976），
record 24494977，文件 `canari-0.1.7.zip`（24,983,717 B，md5 8ab925671e446df21f658cd300eee1b7），
公开可匿名读取（`credentials:"omit"` 实测 200），license Apache-2.0，resource type Software。

**但 JOSS 2026 版预审门槛（实取 joss.readthedocs.io/en/latest/submitting.html）已经变了**，
上面第 2 节写的"只要功能完整 + 有科研用途"是旧口径。现行四条 Must-meet 里我们至少踩两条：

| JOSS 门槛（原文） | 我们的实测值 | 判定 |
|---|---|---|
| 仓库公开**超过 6 个月**且期间持续开发 | GitHub 仓库 created **2026-11-08**（16 天） | ❌ 硬失败 |
| **已证实的科研影响**（至少作者自用，最好他人使用；"aspirational statements about future use are not sufficient"） | 0 star / 0 fork / 无引用 / 无公开研究使用记录 | ❌ 硬失败 |
| 良好开源实践（issue/PR/CI/文档/CONTRIBUTING） | CI ✅ 测试 ✅ 文档 ✅；无 CONTRIBUTING、无外部 issue | ⚠️ 部分 |
| 迭代式开发（非一次性爆发） | 317 commits / 16 天，集中在两周内 | ⚠️ 风险 |

**因此：现在提交 = 必定 desk rejection，且会在 openjournals/joss-reviews 留下公开拒稿记录。**
本会话据此**没有提交**。最早可提交时间：**2027-05-08**（满 6 个月）之后，
且届时必须先补上"demonstrated research impact"证据（论文引用 / 外部集成合并 / 研究组采用）。

**这 6 个月该攒什么（按 JOSS 门槛逐条对靶）**：
1. 让 WARDEN PR 合并，并争取第二个外部集成 → 直接对应门槛 2；
2. CONTRIBUTING.md + 定期 release + 持续 commit 分布 → 对应门槛 3/4；
3. 数据集攒到 3–6 个月连续覆盖 → 同时服务 C 路线（数据集论文）。

**JOSS 提交入口不是 GitHub issue**：`openjournals/joss-reviews` 的 issue 全部由期刊系统生成，
仓库里那张 `no-manual-issues-in-this-repo.md` 明确写"不要在这里开 issue"。
真正的入口是 https://joss.theoj.org/papers/new，且**必须用 ORCID 登录**（我们目前没有 ORCID iD）。

## 6. 2026-11-24 15:52 更新：WARDEN PR 已合并（research-impact 第一条真证据）

`alexar76/warden` **pull request #15 已被仓库维护者本人合并**（merged_at 2026-11-24T07:52:25Z，
merged_by `alexar76`，2 commits / 8 files / +545 -0）。落地路径：
`integrations/canari/`（verify-attestation.mjs 223 行、test 168 行、两个 fixture bundle + 公钥、
run-tests.sh，并把 canari 集成加进对方 ci.yml）。

**这条为什么重要**：JOSS 门槛 2 要的是"已证实的科研影响"，我们此前唯一能说的是"一个 PR 在审"。
现在是"外部维护者合并了我们的集成，并在他们自己的 CI 里跑测试"——这是可核验的外部采用，
不是自我声明。仍然不够单独过门槛（对方仓库 0 star、无论文引用），但性质变了：
从 aspirational 变成 documented adoption。

**下一步最省力的杠杆**（按性价比）：
1. 在 WARDEN 合并后的仓库里要一个 release/tag，让 `integrations/canari/` 进入可引用版本；
2. 找第二个消费者（agentgate / mcpcheckup 任一），把"被两个独立项目消费"变成事实；
3. 把这次合并写进数据集 README 与 GitHub Release notes，供 JOSS 2027-05 提交时引用。
