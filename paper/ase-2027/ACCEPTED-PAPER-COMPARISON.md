# 与"确认真被录用"的 ASE 2026 论文逐条对比（2026-11-29）

> 要求：对比对象必须是**真的中了**的论文，不能拿 arXiv 上的"看起来像"充数。
> 核实方式两层，缺一不可：
> ① **官方 program 页**（conf.researchr.org/program/ase-2026/program-ase-2026/）里每条都带
> "Research Papers" 标签与时间/场次标记；
> ② **DOI**：从 program 页取到 10.1145/3832783.* 后，逐条查 Crossref，返回
> `type=proceedings-article`、`container-title=Proceedings of the 41st IEEE/ACM International
> Conference on Automated Software Engineering`、`issued=2026`，且标题逐字一致。
> arXiv 只用来取摘要，**不用来证明录用**。

## 1. 四篇已录用论文（同题材）

| # | 论文 | 录用证据（官方 program） | 贡献类型 |
|---|---|---|---|
| A | **VeriSBOM: Secure and Verifiable SBOM Sharing via Zero-Knowledge Proofs**（Newcastle） | Research Papers，11:10 15m Talk；DOI **10.1145/3832783.3834432**（Crossref 确认，标题逐字一致） | 新构造：向量承诺 + folding 证明聚合 |
| B | **MalSkills: Detecting Malicious Skills in the Agentic Supply Chain via Neuro-symbolic Reasoning**（HUST） | Research Papers，11:25 15m Talk；DOI **10.1145/3832783.3834375**（Crossref 确认） | 新框架 + 基准 + 大规模应用 |
| C | **How Effective Are NPM Malicious Package Detectors? A Large-Scale Empirical Study**（NTU / 川大 / Imperial） | Research Papers，14:30 15m Talk；DOI **10.1145/3832783.3837427**（Crossref 确认） | 大规模实证 + 统一基准 |
| D | **Evaluating Inference-Time Defenses against Package Hallucination in LLM-Generated Code**（Luxembourg） | Research Papers，11:25 15m Talk（与 A 同一场次）；DOI **10.1145/3832783.3837555**（Crossref 确认） | 测量方法纠错 + 多配置实验 |

## 2. 它们在三个维度上的量级（摘要原文取数）

| 维度 | A VeriSBOM | B MalSkills | C NPM detectors | D Hallucination |
|---|---|---|---|---|
| 数据规模 | 真实 package registry | 200 个 skill 基准 + **150,108** 个 skill（7 个 registry） | **6,420 恶意 + 7,288 良性** 包 | 8 模型 × 4 语言 = **32 组配置** |
| 对比基线 | 声学/性能对比 | **5 个 SOTA 基线**，领先 5–87 pp | **11 个工具 / 16 个变体** | 7 种防御策略互比 |
| 地面真值 | 安全分析 | **人工复核：620 个告警中确认 400 个真恶意** | 11 类行为 + 8 类规避的人工标注 | 标准库误判率纠错（9.4 pp） |

## 3. 我们（Canari 稿）在同一张表上的位置

| 维度 | 我们 | 差距 |
|---|---|---|
| 数据规模 | 34,632 条记录 / 4,605 组件 / **11 个扫描日** / 1 个部署 | 条数不输 C，但**组件数少一个量级**，时间跨度只有一个零头 |
| 对比基线 | **0 个扫描器**；只有 TUF/Sigstore 的成本对比 + OSV 的 2/3370 抽查 | **这是最大的一处空缺** |
| 地面真值 | **无**。有 108/108 摘要重算、4 种回滚攻击、8.2% 规则漂移，但都不是"这个包到底干不干净"的标签 | 缺 C 那种人工标注，也缺 B 那种复核 |

## 4. 结论：四篇录用论文的共同形状

1. **要么有新技术**（A、B），**要么有大实证 + 统一基准**（C、D）；
2. **四篇全部有"对比对象"**——基线、工具集或策略集，最少 5 个；
3. **三篇有人工/标注的地面真值**（B、C、D），A 用安全分析替代。

我们的稿子在第 2、3 条上是空的。这不是写作问题，是实验设计问题。

## 5. 因此：3 月前最该补的不是数据量，是对照

按性价比重排（取代 GAP-ANALYSIS 里的旧排序）：

| 优先级 | 动作 | 补的维度 | 成本 |
|---|---|---|---|
| **1** | **人工标注 100 个组件**（这个包是否真的干净/有问题），报 precision/recall | 地面真值 | 1–2 天 |
| **2** | **接一个现成扫描器做同口径对比**（哪怕只有一个），报一致/不一致 + 逐条原因 | 基线 | 2–3 天（要先解决依赖体积） |
| 3 | 日更跑到 90 天 | 规模/跨度 | 0（自动） |
| 4 | 签名索引 | 设计含量 | 2–3 天 |

★注意：1 和 2 相互依赖——没有标注，"和别人的不一致"就说不清是谁错。

## 6. 诚实的风险提示

即使补上 1 和 2，我们仍然**没有新技术**。而 A 和 B 是有的。
所以最乐观的定位是"**D 那一路**"：测量方法 + 多配置实验 + 纠错 —— 这条路 ASE 2026 确实收了（D 就是），
但它要求**实验配置的数量级**（D 是 32 组），不是一篇系统描述加几条测量。

## 7. 更细一层：把最近的一篇拆到"节"一级

对象：C（How Effective Are NPM Malicious Package Detectors?），arXiv HTML 可直接读，结构如下（原文章节标题逐条抄录）：

```
3. Evaluation Framework
   3.1 Dataset Construction
   3.2 Dataset Preprocess
   3.3 Malicious Behavior Taxonomy
   3.4 Detection Tools Selection
   3.5 Experimental Setup
4. Empirical Results
   4.1 RQ1 Detection Effectiveness
   4.2 RQ2 Fine-grained Behavioral Analysis
   4.3 RQ3 Temporal Evolution Analysis
   4.4 RQ4 Tool Complementarity Analysis
5. Implications
6. Threats to Validity
```

它的评测部分有 **7 张表 + 8 张图**（含子图共 17 个 caption），其中 3 张是"框架表"：
Table 1 工具总览、Table 2 数据来源、Table 3 恶意行为分类法。

### 我们的结构对照

| 它有 | 我们有 | 判定 |
|---|---|---|
| 3.1/3.2 数据构建与预处理 | §III-A 语料与仪器 | 有，但**没有预处理与清洗的单独小节** |
| 3.3 恶意行为分类法（11 类 + 8 类规避） | **已补**：scope × immutability → 三个 claim tier（Table IV，37.0/26.7/36.3%） | 已补（2026-11-29） |
| 3.4 检测工具选择（11 工具 / 16 变体） | **已接一个**：GuardDog 2.10.0，同一批包名+版本，130 抽样 / 124 可评（Table V，RQ4） | 从 0 → 1 个基线（pilot） |
| 3.5 实验设置 | 有（成本三种口径） | 有 |
| RQ1 效果 | 有（成本 + 攻击） | 有，但比的是"我们自己的机制"不是"和别人的效果" |
| RQ2 细粒度行为分析 | 有（分生态绑定率、判定分布） | 有 |
| **RQ3 时间演化** | **无**（只有 11 天） | **90 天后可补上** |
| **RQ4 工具互补性** | **已有雏形**：我们判定越可疑，GuardDog 越常标记（8.2/14.0/21.7/50.0%） | 样本 124 条，fail 仅 2 条，仍需更多 fail 才能谈互补性 |
| Implications | 有（Lessons 一节） | 有 |

### 这张对照表最有用的一点

**RQ3（时间演化）是我们唯一"等一等就能自动补上"的 RQ。**
它已经在跑：到 2027-02-23 有 90 天连续数据，那时可以报"判定随时间的漂移""同版本字节是否变化"——
这正是 RQ3 的形状，而且我们的数据是**签名过的、别人补不回来的**，这一点比 C 的数据更硬（C 的数据可重新采集）。

**RQ4（互补性）则必须靠外部工具**：把我们的账本和任何一个现成扫描器放在同一批组件上跑，报"一致/不一致 + 原因"。
这是唯一一条"不补就永远缺"的腿。

## 8. 四篇的骨架并排放（实测计数）

从每篇的 arXiv HTML 直接数章节与图表（`ltx_table` / `ltx_figure`）：

| | 表 | 图 | 方法部分形状 | 评测部分形状 | 基线 | 显式 RQ |
|---|---|---|---|---|---|---|
| A VeriSBOM | 3 | **10** | Preliminaries + Description(5) + **Security Analysis** | Implementation + Case Studies + Results + Discussion + Threats | 方案对比 | 否 |
| B MalSkills | 6 | 6 | **Motivating Example** + Methodology(3 阶段) | Setup + **RQ1–RQ4** | **5 个** | 是 |
| C NPM detectors | **7** | 8 | Evaluation Framework(5 小节，含分类法与工具选择) | **RQ1–RQ4** + Implications + Threats | **11 工具/16 变体** | 是 |
| D Hallucination | 5 | 3 | **独立的 Research Questions 节** + Methodology(5) | 6 个结果小节 | **7 种策略** | 是 |
| **我们（改后）** | 6 | **2** | Background + Design + Threat model + Alternatives | Deployment + **RQ1–RQ3** + 若干小节 | **0** | 是（刚加） |

三条可比较的事实：

1. **四篇全部有基线**，我们 0 个——这是唯一"无论怎么改文字都补不上"的差异。
2. **四篇里有三篇用显式 RQ 组织评测**；我们刚改成 RQ1–RQ3（改动只涉及三个小节标题 + 一句导语，页数不变）。
3. **图的数量我们最少**：它们 3/6/8/10，我们 2。已有数据可以再出一张图（例如 supersedes 分叉分布或记录体积分布），成本半天。

改完后我们的评测形状是"Deployment + RQ1 成本 + RQ2 两层抗攻击 + RQ3 见证 + 规模 + 账本自洽 + 复现"，
与 D 的"RQ + 6 个结果小节"最接近——**这条路 ASE 2026 收过**，但它要求结果小节的密度，不是概念上的对应。
