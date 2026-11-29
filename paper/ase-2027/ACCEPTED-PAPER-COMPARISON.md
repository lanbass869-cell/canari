# 与"确认真被录用"的 ASE 2026 论文逐条对比（2026-11-29）

> 要求：对比对象必须是**真的中了**的论文，不能拿 arXiv 上的"看起来像"充数。
> 核实方式：全部取自 ASE 2026 **官方 program 页**（conf.researchr.org/program/ase-2026/program-ase-2026/），
> 每条都带 "Research Papers" 标签与 program 内的时间/场次标记；arXiv 只用来取摘要，不用来证明录用。

## 1. 四篇已录用论文（同题材）

| # | 论文 | 录用证据（官方 program） | 贡献类型 |
|---|---|---|---|
| A | **VeriSBOM: Secure and Verifiable SBOM Sharing via Zero-Knowledge Proofs**（Newcastle） | program 里标 "Research Papers"，时间标签 **11:10 15m Talk**，DOI 标记在侧 | 新构造：向量承诺 + folding 证明聚合 |
| B | **MalSkills: Detecting Malicious Skills in the Agentic Supply Chain via Neuro-symbolic Reasoning**（HUST） | "Research Papers"，**11:25 15m Talk**，带 "Media Attached" | 新框架 + 基准 + 大规模应用 |
| C | **How Effective Are NPM Malicious Package Detectors? A Large-Scale Empirical Study**（NTU / 川大 / Imperial） | "Research Papers"，**14:30 15m Talk**，标 "Pre-print" | 大规模实证 + 统一基准 |
| D | **Evaluating Inference-Time Defenses against Package Hallucination in LLM-Generated Code**（Luxembourg） | "Research Papers"，**11:25 15m Talk**（与 A 同一场次紧接） | 测量方法纠错 + 多配置实验 |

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
