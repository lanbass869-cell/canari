# 投哪儿：Canari 论文的目标会议与期刊（2026-11-29 全网核查）

> 口径：截止日期与页数均为 2026-11-29 从官方 CFP 页面实取；被 Cloudflare / SSL 拦住的站点改用
> ccf-deadlines 社区数据并在此标注。CCF 分区取 ccf-deadlines 仓库的 rank 字段。**没有核实的一律写"未核实"，
> 不用估计值冒充事实。**

## 0. 结论（先看这个）

1. **2026-11/12 这一批基本全关**：IEEE S&P'27 第二轮 2026-11-17、EuroS&P'27 2026-12-02、DSN'27
   2026-12-02——最近的三个都已经过期或只剩 3 天；ICSE'27（2026-06-30）、FSE'27（2026-10-02）、
   MSR'27 技术论文（2026-10-23）、NDSS'27 更早就关了。**现在真正能投的最近窗口是 2027-01-11（ISSTA）。**
2. **主投 ASE 2027（CCF-A）**：摘要 2027-03-04、全文 2027-03-10。选它的三条硬理由见 §5，
   核心是：ASE 的研究track 把"论文是否支持独立验证/复现"直接写进评审依据，而我们最强的正是这一点；
   且它 2027 起用 major revision 机制，一次投稿有两次机会。
3. **备选 ACSAC 2027（CCF-B，按 2024–2026 规律约在 2027-05 下旬）**，它的
   **Reproduction and Replication (R+R) Track** 与"我们质疑前人的 coverage 结论"这件事是对口的。
   但 ASE 6-10 出结果、ACSAC 5 月底截稿，**两者时间重叠，只能二选一**（双投违规）。
4. **不建议现在冲 CCS / S&P / USENIX**：这三家要的是"新的攻击或防御洞见"，我们目前**没有对抗性评估**。
   S&P'27 的 CFP 自己写了 Cycle 2 投稿激增、可能启用"aggressive desk-reject procedure"——
   拿一篇没有安全评估的账本论文去撞，是白扔一个周期。
5. **低成本并行项**：SCORED 2027（供应链专门 workshop，按 2026 口径约 7 月截稿）投 4–6 页的
   "分母是仪器"短稿；JOSS 在 2027-05-08 之后（仓库满 6 个月）投软件论文。两者都不占会议周期。
6. **无截止日期的兜底**：EMSE（CCF-B，Springer，2025 JIF 3.4、首次决定中位数 24 天）。

## 1. 我们手上到底有什么（这决定投哪儿，而不是反过来）

| 资产 | 当前值 | 证据 | 审稿人会怎么看 |
|---|---|---|---|
| 签名存证 | 33,203 条 / 4,603 组件（2026-11-28） | `dataset/`、HF `lanbass/canari-ledger` | 规模够，但"新"取决于纵向跨度 |
| 连续采集 | 2026-11-25 起改每日；90 天目标 2027-02-23（11-25 起算） | `.github/workflows/attestation-scan.yml` | **这是唯一别人补不回来的东西**，也是唯一能撑"纵向测量"的 |
| 跨生态 | npm / PyPI / MCP Registry / dsh 四个 | 存证分生态计数 | 四个生态比一个强，但 dsh 是小生态 |
| 记录格式 | DSSE + in-toto Statement v1 + Ed25519，可离线验 | `canari/signing.py`、`canari-verify` | 不是新格式，是"正确使用已有标准"，别吹成新格式 |
| 一致性套件 | `mcp-tool-set-digest/1`，92/92 官方向量 | 仓库 + 测试 | 这是最像"贡献"的工程件 |
| 不可变性矩阵 | npm / PyPI / MCP / dsh 四档，带官方原文 | `docs/research/immutability-matrix-20261125.md` | **最有论文相的一条实证结论** |
| 分母三偏差 | B1 死条目 9/637、B2 环境差 98.8% vs 86.3%、B3 抽样偏差 2.49× | `paper/observable-denominator/main.tex` | 现成 4 页，方法清楚，规模偏小 |
| 外部落地 | WARDEN 集成 1 个；官方 registry 采纳 1 次 | roadmap 基线 | 有，但不足以撑"被广泛采用" |
| 工程可信度 | 1,244 测试、覆盖率 87%、可复现构建、Zenodo DOI | 仓库 + CI | 对 artifact evaluation 是加分 |

**硬伤（必须先承认，写进 limitations）**：单作者、无机构、无对抗性评估、历史只有 3 周（投稿时约 100 天）、
dsh 生态无真值、没有和第二方扫描器做过同口径对照实验。

## 2. 三条可能的论文，别混着写

| 编号 | 主张 | 现状 | 最对口的 venue |
|---|---|---|---|
| F1 | 覆盖率的分母是仪器：死条目、接口上限、抽样偏差 | 4 页成稿 | IMC / ACSAC R+R / SCORED |
| F2 | 带签名的、可离线验证的裁决账本 + 一致性套件 | 18 页旧稿（11-09，数字全过期） | ASE / ISSTA / ACSAC |
| F3 | "钉版本"不等于"钉字节"：registry 不可变性分档 | 骨架 + 7 天基线 | ACSAC / RAID / EMSE |

**建议：合并成一篇，F2+F3 做主体、F1 做动机章节。** 论证链是：
> 覆盖率与"已审计"这类结论之所以不可复核，是因为分母不可观测（F1）且坐标不保证绑字节（F3）；
> 一个把 provenance 与不可变性一起签进记录的账本（F2）才让结论可复核。

这样写的好处：三个实证结果（33k 条、四生态、三偏差）都进同一篇，不需要拆成三篇各自单薄。

## 3. 全网核查：窗口表（2026-11-29 实取）

| venue | CCF | 下一轮截止 | 会期/地点 | 页数（实取） | 状态 |
|---|---|---|---|---|---|
| IEEE S&P 2027 | A | 2026-11-17（第二轮） | 2027-05-17~19 蒙特利尔 | 未取（CFP 被拦） | **已过** |
| EuroS&P 2027 | **C** | 注册 2026-11-25 / 投稿 2026-12-02 | 2027-07-05~09 马德里 | 未取 | **3 天内，不可用** |
| DSN 2027 | B | 摘要 2026-11-25 / 论文 2026-12-02 | 2027-06-22~25 柏林 | 未取 | **3 天内，不可用** |
| ICSE 2027 | A | 2026-06-30 | 2027-04-25~05-01 都柏林 | — | 已过 |
| FSE 2027 | A | 2026-10-02 | 2027-07-12~16 深圳 | — | 已过 |
| MSR 2027 | **C** | 技术论文 2026-10-23 | 2027-04-26~27 都柏林 | — | 已过 |
| NDSS 2027 | A | 2026 年夏 | 2027-03-22~26 首尔 | — | 已过 |
| **ISSTA 2027** | A | 摘要 2027-01-08 / 全文 2027-01-11 | 2027 年（PACMSE） | 18 页含附录、不含参考文献；强制 Data Availability | **开，6 周** |
| **USENIX Sec 2027** | A | 注册 2027-01-19 / 论文 2027-01-26 | 2027-08-11~13 丹佛 | 13 页正文、参考文献不限 | 开，8 周 |
| **CCS 2027** | A | 未公布（ccfddl 记为 TBD；历史为 1 月初 / 4 月底两轮） | 2027-10-11~15 亚特兰大 | 未核实 | 开，日期待公布 |
| **ASE 2027** | A | 摘要 2027-03-04 / 全文 2027-03-10 | 2027（含 major revision 流程） | 10 页正文 + 2 页参考文献/数据可用性 | **开，3.5 个月** |
| **IMC 2027** | B | 摘要 2027-03-31 / 论文 2027-04-07（第二轮） | 2027-10-25~29 亚特兰大 | 未核实 | 开 |
| **RAID 2027** | B | 未公布（2024–2026 为 4 月中） | 2027 芝加哥 | 未核实 | 开，日期待公布 |
| **ACSAC 2027** | B | 未公布（2024–2026 为 5 月下旬） | 2027 | 11 页 + 参考文献/附录最多 5 页（2026 口径） | 开，日期待公布 |
| SCORED 2027 | 无 | 未公布（2026 为 7-19 延期后截止） | 2026 在布拉格 | 未核实 | 开，日期待公布 |
| JOSS | 无 | 仓库满 6 个月 = 2027-05-08 | 滚动 | 短 | 未到 |
| EMSE（期刊） | B | 滚动 | — | 无硬上限 | 随时 |

来源：usenix.org/conference/usenixsecurity27/call-for-papers；sp2027.ieee-security.org/cfpapers.html；
eurosp2027.ieee-security.org/cfp.html；conf.researchr.org/home/{issta,ase,fse}-2027 及其 track 页；
2027.msrconf.org；ndss-symposium.org/ndss2027；www.acsac.org/2026/submissions/papers；
raid2027.org（仅占位页）；scored.dev；link.springer.com/journal/10664；
ccf-deadlines 仓库（CCS/DSN/IMC/RAID/ACSAC/S&P/EuroS&P/MSR 的 2027 条目）。

## 4. 逐个 venue 的适配与风险

**ISSTA 2027（A，1-11）**：页数最宽松（18 页），有 Research / **Experience** / **Replicability** 三种
paper type，强制 Data Availability，要求 artifact 链接或说明为什么没有——这几条全是我们能满分的项。
但 6 周内要从 4 页扩成 18 页、同时把 90 天数据缺的那段用"6 周基线"兜住，风险在写作不在实验。
**判定：不作为主投；如果 12 月中能出 12 页完整稿，再回来考虑。**

**USENIX Security 2027（A，1-26）**：13 页正文，要求 Open Science Appendix。审稿文化是"要么有攻击、
要么有大规模测量并改变认知"。我们的测量规模（33k 条、4 生态）勉强够，但没有安全评估。8 周也紧。
**判定：不投。**

**CCS 2027（A，约 4 月底第二轮）**：顶会，但 CCS 要的"novelty"我们答不出一句话。
除非 2 月前做出一个真正的安全结果（见 §6 第 2 条），否则不投。

**ASE 2027（A，3-10）**：10 页正文 + 2 页参考文献，IEEEtran，双盲，artifact 由一位审稿人检查，
且评审依据里明确写了"论文如何支持独立验证或复现其声称的贡献"。**这是与我们资产结构最匹配的 CCF-A。**
时间上 90 天数据 2-23 完成、3-10 截稿，留两周换数；若数据晚一周，还有 major revision 兜。
**判定：主投。**

**IMC 2027（B，4-07 第二轮）**：测量会议，F1 那篇短稿的天然归宿。但它偏网络测量，软件生态测量
在 IMC 是少数派；且 CCF 只算 B。**判定：F1 单独成稿时的备选，不作主投。**

**RAID 2027（B，约 4 月中）**：应用安全，接收"系统 + 测量"，但对入侵检测/攻击面更感兴趣。
**判定：备选。**

**ACSAC 2027（B，约 5 月下旬）**：11 页 + 5 页附录，双盲两轮 + early reject + minor revision，
有 **R+R track**（"confirm, question, or clarify the results of previous research"，且明确要求
"不能只是重跑原作者的 artifact"）。我们的 F1 正是"质疑前人的 coverage 结论"，F3 是"澄清钉版本的含义"。
**判定：最强备选，且是唯一一个"审稿人本来就期待你质疑别人"的 venue。**

**EMSE（B，滚动）**：JIF 3.4（2025）、五年 4.0、首次决定中位数 24 天（Springer 页面实取）。
接受"实证研究 + 工件"，没有页数硬限，适合把三份材料合成一篇长文。
**判定：如果决定不赌会议，这是首选期刊。**

**Computers & Security（B，滚动）**：Elsevier，安全向，接受工具/测量类。指标页今天被 403 挡住，
**未核实**，不给数字。**判定：第二备选期刊。**

## 5. 推荐方案（含决策闸门）

**方案 A（推荐）：ASE 2027 主投**
- 2026-12：把 F1/F2/F3 合成 10 页骨架；把旧稿 11-09 的数字全部换成当前库的数（旧稿数字已过期两个月）。
- 2027-01：补 §6 的实验（重点是第 2、4 条）；写 artifact appendix。
- 2027-02-23：90 天数据达成，换最终数字，冻结。
- 2027-03-04 摘要 / 03-10 全文。
- 2027-06-10 初判 → 若 major revision，07-08 交修订，07-27 终判。

**方案 B（备选，只在方案 A 的闸门没过时启用）：ACSAC 2027**
- 闸门：**2027-03-01 前若 ASE 稿未达 10 页完整度，放弃 ASE，转 ACSAC**（5 月下旬截稿，多 10 周）。
- 好处：R+R track 对口、页数多 5 页、审稿更看应用价值。
- 代价：CCF-B 而非 A。

**并行项（不占周期）**
- SCORED 2027（约 7 月）：把 F1 压成 4–6 页 workshop 稿，先拿一个可引用的记录和真实审稿意见。
- JOSS（2027-05-08 后）：软件论文，讲工具本身，不讲研究结论。

**不建议**：同一个稿子先投 ISSTA 再投 ASE。ISSTA 4-20 出结果、ASE 3-04 截稿——时间上不冲突，
但 6 周赶出来的稿子大概率两头都不讨好；且 ISSTA 一旦 early reject，损失的是唯一的写作窗口。

## 6. 距离"可投"还差什么（按重要性）

1. **90 天连续数据**（进行中，2027-02-23 达成）。判据不是"workflow 绿"，是 `dataset/attestations`
   里存在连续 90 个不同日期。
2. **对抗性评估（最缺的一条）**：伪造记录能否通过 `canari-verify`；supersession 重放能否让旧结论复活；
   过期证据能否让已腐化组件通过 gate。这三条不做，任何安全 venue 都会问，而我们答不上。
3. **同口径对照实验**：拿一个现成扫描器（如 snyk/agent-scan 或 cisco-ai-defense/mcp-scanner）
   在同一批组件上跑，比 verdict 差异。没有对照，"我们的结论更可信"只是自说自话。
4. **成本/延迟数字**：单条记录生成耗时、验签耗时、33k 条占多少存储、一次全量扫描多少请求。
   审稿人一定会问。
5. **ground truth 抽样**：从 56 条 fail、480 条 unsupported 里各抽 20 条人工复核，报 precision。
6. **英文**：单作者 + 非母语，ASE/ACSAC 的写作门槛不低；预留一次专业润色的预算与时间。
7. **双盲合规**：仓库是公开的、Zenodo 有 DOI、HF 有数据集——投稿前要准备匿名 artifact
   （anonymous.4open.science + 匿名 Zenodo），并在正文里避免"我们的仓库 xxx"这种自指。

## 7. 诚实边界（写进论文 limitations，也写在这里）

- **单作者、无机构**：不影响投稿资格，但影响审稿人对"这能不能被独立复现"的默认信任，只能用 artifact 补。
- **历史短**：投稿时约 100 天，不是"多年纵向研究"，不能这么写。
- **没有算法/理论**：这一点 2026-11-26 已经定案（`algorithm-moat-verdict-20261126.md`），
  任何"新理论"的包装都撑不过一个审稿人；本文的贡献是**方法与证据**，不是定理。
- **dsh 生态无真值**：复活后的插件是否同一份，我们判断不了，这条必须写明。
- **双投规则**：ASE 与 ACSAC 时间重叠，只能选一个；workshop 稿若与会议稿内容重叠，需按目标会议要求
  在投稿时声明（多数会议要求"实质性扩展"才可再投）。

## 8. 一页话总结

> 现在能投的窗口只有三个是真的：1 月 11 日（ISSTA）、3 月 10 日（ASE）、4 月底（CCS 第二轮）。
> 5 月之后是 ACSAC 和期刊。我们的强项是"可验证的工程 + 真实数据"，不是"新攻击"，所以正确的
> 落点是 **ASE 2027**（CCF-A，接受工具/实证，评审明确看 artifact 能否独立复现），备选 **ACSAC 2027**
> （CCF-B，R+R track 天生欢迎"质疑前人结论"）。冲 CCS/S&P/USENIX 之前，先把对抗性评估做出来，
> 否则那是拿周期赌运气。


## 4b. 期刊这一侧（没有截止日期，但周期长）

| 期刊 | CCF | 适配 | 现实判断 |
|---|---|---|---|
| IEEE TSE | A | 软件工程实证 + 工具 | 门槛最高，周期通常 6–12 个月起；单作者无机构投这里，靠 artifact 和写作质量硬碰 |
| ACM TOSEM | A | 同上，偏方法论 | 与 TSE 同档；有 journal-first 通道（接收后可在 ICSE/FSE 做 journal-first 报告） |
| IEEE TDSC | A | 安全 + 可信系统 | 要安全评估；我们目前缺对抗性实验，先补 §6 第 2 条再说 |
| ACM TOPS | B | 安全与隐私 | 比 TDSC 稍宽，仍要安全评估 |
| EMSE | B | 实证软件工程 | **最现实的期刊**：JIF 3.4、首次决定中位数 24 天（2026-11-29 实取），接受"实证 + 工件" |
| Computers & Security | B | 安全工具/测量 | 门槛低于 TDSC，指标页今天被 403 挡住，未核实；与 EMSE 二选一即可 |
| JSS | B | 系统与软件 | 偏工程方法，测量类也能投，非首选 |

**期刊 vs 会议的现实差别**：会议给的是"时间点 + 一次判决"，期刊给的是"多轮修改后的确定产物"。
以你现在的目标（要一个能写进简历/申请材料的确定成果），**会议优先、期刊兜底**是对的；
但如果 2027 年 3 月的 ASE 没赶上，EMSE 这条 24 天出初审的路，比再等半年下一个会议窗口更划算。

## 4c. "适配"不是我猜的：用 2026 年的录用清单验一遍

**ASE 2026 程序（Munich, 10-12~16）里就有同genre 的论文**，逐条来自官方 program 页：

| ASE 2026 已录用 | 和我们的关系 |
|---|---|
| *VeriSBOM: Secure and Verifiable SBOM Sharing via Zero-Knowledge Proofs* | 同为"供应链结论的可验证性"，它用 ZKP，我们用签名账本 |
| *Evaluating Inference-Time Defenses against Package Hallucination in LLM-Generated Code* | 同为包生态安全 + 防御评估 |
| *Post-quantum Cryptography in the Wild: Assessing the Readiness of Open-Source Ecosystems* | 同为"全生态就绪度审计"，形态几乎一样 |
| *When Do Inference-Cost Stress Tests Generalize? A Cross-Model and Cross-Configuration Measurement Study* | 同为测量研究，且标题就在回答"结论能不能推广" |
| *Execution Features and Their Relations to Faults: A Replication on Defects4J* | 复现类论文在 ASE 是正常录用对象 |

**ACSAC 2026 程序里 R+R track 是真实存在的、有稿子的**：

- *R+R: TTP-WorkBench: A Reproducibility Framework and Benchmark for TTP Extraction from Cyber Threat Reports*
- *Building SPHERE: A Public Research Infrastructure for Reproducible Cybersecurity Experimentation*

这两条把"R+R 只是征稿里写着、实际没人投"这个疑虑排除了。

**未能核实**：CCS 2026/2027 与 IMC 2026 的录用清单页面被 Cloudflare 挑战挡住（多次重试仍返回
"正在验证您的请求"），所以这两家的"适配"仍停留在征稿文字层面，不是录用证据。这一点必须在决策时记住。

## 4d. 合规项（不提前处理会直接卡住投稿）

| 项 | ASE 2027 的实际规定（官方 track 页实取） | 对我们的影响 |
|---|---|---|
| 评审 | **double-anonymous**（作者与审稿人互盲），正文不得出现姓名/单位/致谢 | 仓库公开、Zenodo 有 DOI、HF 有数据集 → 必须准备匿名 artifact（anonymous.4open.science + 匿名 Zenodo record） |
| 预印本 | 允许挂 arXiv，但**不得写明"投给 ASE 2027"** | 可以先挂 arXiv 占时间戳，但不能提投稿去向 |
| 数据可用性 | 必须有 Data Availability 声明，**不计入页数** | 我们的强项，写足 |
| 工件 | 录用后另设 **ASE 2027 artifact evaluation committee**，鼓励提交 | 与论文评审分离，是加分项不是门槛 |
| 生成式 AI | 遵循 **IEEE Policy on Authorship and the Use of Generative AI Tools** | 必须按 IEEE 规定声明 AI 使用范围；这条对我们这种重度使用 AI 的写作流程是硬约束，不能装看不见 |
| 页数 | 10 页正文（含图表附录）+ 最多 2 页参考文献与数据可用性 | 现稿 4 页，要扩到 10 页正文，不是排版活 |
