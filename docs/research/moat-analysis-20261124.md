# 竞品技术壁垒分析（2026-11-24）

> 口径：本报告的数字全部来自本机实测或对方线上页面/接口，采集脚本与原始 JSON 保留在 `E:\Temp\_moat_metrics.json`、`_moat_discovery.json`，克隆的源码在 `E:\Temp\_moat_repos`。

## 0. 结论先行（三句话）

1. **这个赛道真正的壁垒只有四类：分发位置、专有遥测/语料飞轮、标准与合规、响应关系。** 没有一类是"写代码"能获得的。
2. **最容易被误认为壁垒的三件事恰恰不是壁垒**：规则条数、检测精度、签名/离线验证。前两个已被公开数据集和公开论文打平甚至超越，第三个一天能写完（我自己给 0.1.6 加 `not_applicable` 就是同级别工作量）。
3. **最直接的对手 mcpcheckup 已经把我们主打的"签名存证"做到 443,640 份**，比我们多 494 倍。但它验的是**远端端点行为**，我们验的是**制品字节与包元数据**——这是目前唯一还没被它覆盖的缝。

---

## 0.5 壁垒硬度排名（每项 1–5 分，分数对应上文证据）

| 对手 | 分发点 | 数据资产 | 标准位 | 合规 | 规则深度 | 合计 | 一句话 |
|---|---|---|---|---|---|---|---|
| **Socket.dev** | 5（npm/GitHub 安装路径） | 5（全生态） | 3 | 5（SOC 2 Type 2） | 3 | **21** | 壁垒最硬：它在你的安装路径里 |
| **Snyk** | 5（企业+IDE 插件） | 4 | 3 | 5 | 3 | **20** | 企业采购通道就是壁垒 |
| **Cisco AI Defense** | 4 | 2 | 2 | 5 | 4（27 YARA+1965 行 registry） | **17** | 品牌+合规压过技术 |
| **agent-threat-rules** | 2 | 5（25MB 良性语料+FN 挖掘） | 5（想做 Sigma） | 1 | 4（845 规则） | **17** | 唯一在赌"标准"的 |
| **dsh.so** | 5（注册表本人） | 5（32,438 插件+沙箱实测） | 2 | 1 | 3 | **16** | 结构性壁垒，不可复制 |
| **NVIDIA SkillSpector** | 5（catalog+官方文档位） | 2（数据集已公开） | 3 | 3 | 3 | **16** | 27,440★ 买的是品牌不是技术 |
| **mcpcheckup** | 4（目录+徽章+MCP 端点） | 5（443,640 签名结果） | 3（公开规范） | 1 | 3 | **16** | 与我们同构，但已有 494 倍数据 |
| **Tencent AI-Infra-Guard** | 3 | 3 | 2 | 3 | 3 | **14** | 平台广度，非纵深 |
| **repo-forensics** | 1 | 1 | 1 | 1 | **5**（451 规则/1,138 正则） | **9** | 最深的规则，最差的壁垒 |
| **mcp-shield** | 1 | 1 | 1 | 1 | 1 | **5** | 555★ 但 17 个文件、0 测试 |

读法：**规则深度（第 5 列）只在没有前四列时才值钱**。repo-forensics 规则最密（5 分）却排倒数第二，因为它没有分发；NVIDIA 规则只有 3 分却排在并列第三，因为它有 catalog。

---

## 1. 怎么测的（方法，可复核）

| 步骤 | 做法 | 产出 |
|---|---|---|
| 发现 | GitHub Search 7 组关键词（mcp scanner / agent skill security / tool poisoning / mcp attestation …），按星排序取前 15 | 90 个候选仓库 |
| 硬指标 | GitHub API：stars / forks / contributors / 近 30 天发布数 / 仓库树规模 / 文件数 / YARA 数 / 规则 JSON 数 / 测试文件数 | `_moat_metrics.json` |
| 源码测量 | `git clone --depth 1` 后静态统计：Python 行数、`re.compile` 次数、YARA 规则条数、规则包条目数 | 见 §3 |
| 线上核实 | 直接抓官网/接口：mcpcheckup 的 `/keys`、`/.well-known/…keys.json`、定价页、单服务器检查页 | §2 |
| 学术侧 | arXiv API 检索相关论文并读摘要，确认数据集是否公开、是否声称超越谁 | §4 |

---

## 2. 格局分层（按"谁掌握分发"排，不按星数排）

### 第一层：掌握分发入口的

**mcpcheckup.com**（最直接、也最被低估的对手）
- 自报线上数字：**7,597 个 MCP 服务器**在目录里、**749,709 次运行**、**443,640 份签名结果**、**1,585 个服务器的工具集发生过变更**
- 节奏：未认领 12 小时一次，认领后 8 小时，付费档 15 分钟；uptime 每 2 小时
- 签名机制：Ed25519（SPKI/DER），`key_id` + fingerprint + **有效期窗口** + **撤销状态**；公钥发布在 `/keys` 与 `/.well-known/mcpcheckup-keys.json`
- 验证器：`github.com/mcpcheckup/checks` → `packages/verifier/verify-attestation.mjs`（26.7KB，配 43KB 测试）
- 架构与我们同构：`packages/attestation-schema` 里有 `dsse.ts`(7KB)、`attestation.ts`、`invariants.ts`、`credential-shapes.ts`，`schema.test.ts` 27.7KB
- 商业化：$5.99/月 或 $49.99/年（Indie），付费墙建在**检查频率与历史深度**上，不建在服务器数量上
- 还给 agent 提供 MCP 端点——**agent 可以直接问它**
- **它的对象是"端点行为"**：可达性、重定向策略、传输、认证元数据、`toolset_unchanged_vs_approved`。页面原文：*"The signature vouches only for reachability, redirect policy, transport and authentication metadata."*
- **★ 我独立验过一份真实存证（不是看它自报）**：拉取 `/attestations/f9f80ee6-…` 的 DSSE 信封，用 `/keys` 公布的 SPKI(Ed25519) 按 DSSE PAE 自己算签名 →
  - `DSSE signature VERIFIED independently`（未调用它的验证器）
  - `keyid == sha256(SPKI)[:16]` 成立（`70222b3a2c05e79a`）
  - `payloadType = application/vnd.mcpcheckup.attestation+json;version=0.4`
  - payload 内：`canonicalization = nfc-jcs/v1`、`suite = remote-baseline-v0.1 0.21.0`、15 条 assertion（4 VERIFIED / 11 UNVERIFIED）、`coverage = auth_gated`
  - 含义：它和我们用的是**同一套安全模型**（DSSE + NFC-JCS 规范化 + keyid 派生 + key 有效期/撤销），差别只在"验什么对象" 
- 壁垒：目录 + 徽章 + 8 小时循环积累的时序 + 已付费的维护者

**NVIDIA SkillSpector**
- 27,440★ / 100 贡献者 / 338 个测试文件 / 598 文件 / 近 30 天 4 次发布
- 真实资产不是规则（只有 4 个 YARA 文件、20 条规则），而是：**NVIDIA Verified Skills 流水线 + skills catalog + docs.nvidia.com 的官方文档位 + LLM 语义分析层**
- 研究背书：论文 2601.10338（42,447 个 skill，31,132 个被分析；26.1% 有漏洞、5.2% 疑似恶意）
- **关键**：论文明确承诺"an open dataset and detection toolkit"——**数据集是公开的，所以不是壁垒**
- 壁垒：品牌 + catalog 分发 + 官方文档位

**Snyk（agent-scan）**
- 3,275★ / 25 贡献者 / 352 测试文件 / 近 30 天 5 次发布
- README 自己写着：企业客户看到的不是 CLI 输出，而是 **Evo 平台**里的结果——CLI 只是采集端
- 免费档用 `SNYK_TOKEN` 有每日限额 → 用免费额度换使用数据
- 壁垒：**企业采购通道 + IDE 插件（Cursor/Claude 的 Snyk 插件）+ 平台侧聚合**

**Cisco AI Defense（skill-scanner / mcp-scanner）**
- skill-scanner 2,760★ / 52 贡献者 / 256 测试 / **27 条 YARA**（16 个文件）/ 1,965 行 rule registry
- mcp-scanner 1,124★
- 壁垒：Cisco 品牌与企业安全预算 + 规则工程；技术本身是规则堆

**Socket.dev**（商业，闭源）
- 首页/定价页实测：**SOC 2 Type 2**、**已融资 $125M**、$50/dev seat/月、GitHub App、**Socket Firewall**、安装前拦截、"Socket Certified Patches"
- 壁垒最硬的一块：**插在 npm/GitHub 安装路径上**。它不需要说服你换工具，它就在你 `npm install` 的路径里

**dsh.so**
- 实测首页：**32,438 个插件**、静态扫描 + 模型驱动的动态安全审计 + **沙箱安装实测**、日更
- 壁垒：**它就是注册表本身**，同时拥有目录、扫描管道、安装实测数据

### 第二层：只有工程深度的单点工具

**repo-forensics**（209★ / 13 贡献者 / 170 测试）
- 实测：**165,147 行 Python、1,138 处 `re.compile`、451 条规则**（7 个规则包：sast 150、skill_threats 126、runtime_dynamism 70、mcp_security 46、secrets 46、dead_anchors 8、shared 5）、8 个 YARA 文件 22 条规则
- 这是全赛道最密的规则集，但**409 条规则是公开 JSON，读一遍就能抄走**
- 壁垒：几乎没有分发；只有"维护者的持续投入"

**agent-threat-rules**（443★ / 32 贡献者 / 1,406 测试 / 近 30 天 5 次发布）
- 实测仓库：**25,446 个文件、293MB**，其中 `rules/` 845 个、`proposals/` 17,645 个、`conformance/` 459 个
- 真正的资产是**语料**：`data/benign-corpus-extended/skills-sh.jsonl` 25.7MB、`data/clawhub-scan/scan-full.json` 23.8MB、`data/fn-mine-benign/*`、`data/fn-mine-oos/*`（专门挖漏报的语料）
- 定位是"AI agent 的 Sigma"——**这是标准打法，不是产品打法**
- 壁垒：如果它成为事实标准，规则作者生态就是壁垒；现在还没有

### 第三层：薄壳（星数骗人的典型）

| 项目 | ★ | 体积 | 文件 | 测试 |
|---|---|---|---|---|
| riseandignite/mcp-shield | 555 | **140KB** | **17** | **0** |
| solongate/agent-security | 689 | 9MB | 345 | **0** |
| Fangcun-AI/SkillWard | 145 | 41MB | 180 | **0** |

`mcp-shield` 是最好例证：**555 星，17 个文件，140KB，零测试**。星数在这里几乎不代表任何可防守的东西。

---

## 3. 壁垒分类学：七类，逐类给"复制成本"

| 壁垒类型 | 谁有 | 复制成本（TTR） | 为什么 |
|---|---|---|---|
| **安装路径拦截** | Socket、dsh.so、Snyk(Evo) | **年** | 要用户改工作流/装代理/接受企业采购 |
| **注册表运营权** | dsh.so、官方 MCP Registry | **年**，且不可复制 | 生态位置唯一 |
| **专有遥测/语料飞轮** | Socket、dsh.so、agent-threat-rules、mcpcheckup | **月→年，随时间线性增长** | 只能靠持续采集，不能靠加班补 |
| **标准/规范所有权** | OpenSSF Scorecard、Sigstore/SLSA、agent-threat-rules（尝试中） | **年 + 组织背书** | 需要多方采纳 |
| **合规资质** | Socket（SOC 2 Type 2） | **6–18 个月** | 审计周期，钱买时间 |
| **响应/处置关系** | USENIX 那支团队（举报 157 个 skill，100% 被下架） | **不可用钱买** | 需要与 registry 建立信任 |
| **品牌与采购通道** | NVIDIA、Cisco、Tencent、Snyk | **不可复制** | 组织资产 |

对照的"伪壁垒"：

| 伪壁垒 | 反证 |
|---|---|
| 规则条数多 | 451 条规则是公开 JSON；论文 2606.23416 明确声称能检出 **SkillSpector 与 Cisco 都漏掉**的样本 |
| 检测精度高 | 42,447 skill 数据集论文承诺公开；2602.06547 也公开数据集与流水线。精度是公开可比指标，不是护城河 |
| 有签名/离线验证 | mcpcheckup 已完整实现（DSSE + schema + 验证器 + key 撤销 + 有效期）；我给 Canari 加同类能力只用了一天 |
| 星数高 | mcp-shield 555★ / 17 文件 / 0 测试 |

---

## 4. 学术侧的关键事实（决定了"精度"不是壁垒）

| 论文 | 结论 | 对壁垒的含义 |
|---|---|---|
| 2601.10338《Agent Skills in the Wild》 | 42,447 skill，31,132 分析；26.1% 有漏洞、5.2% 疑似恶意；**公开数据集 + 工具包** | NVIDIA 的数据优势被自己公开了 |
| 2602.06547（USENIX Security'26） | 检测 pipeline 与数据集公开；举报 157 个恶意 skill，**100% 被 registry 移除** | 真正的能力是"下架"，不是"检出" |
| 2606.23416 | 注意力机制检测器，**声称 SkillSpector 和 Cisco Skill Scanner 都检不出它造的样本**，并放出标注数据集 | 规则/静态检测是被持续超越的跑步机 |

**推论**：在这个领域，"我检得更准"是一个每周都会被推翻的主张。可持续的只有"我有别人没有的历史"和"我在别人的必经路径上"。

---

## 4.5 上位标准层的壁垒（为什么"标准"这一层谁都抢不走）

实测两个公共基础设施的规模（2026-11-24）：

| 设施 | 实测值 | 含义 |
|---|---|---|
| Sigstore Rekor 透明日志 | `GET https://rekor.sigstore.dev/api/v1/log` → **treeSize = 3,944,153,215** | 近 39 亿条已签名条目。任何人想另起一个"被信任的透明日志"，起点是 0 |
| OpenSSF Scorecard | 5,863★、`checks/` 下 68 个 `.go` 实现（含分语言/分平台重复，去重后 20+ 项检查） | 已被 deps.dev 等聚合器消费，成为"仓库健康度"的事实口径 |

这两条说明：**标准层的壁垒不是代码，是"已经有多少东西按这个格式产生了数据"**。Canari 的 attestation 想被引用，最现实的路不是让更多人用我们的 CLI，而是让我们的格式能挂在 Rekor / in-toto / SLSA 这条既有链上——否则永远是自己造一个零起点的日志。

---

## 5. 结构性约束（这条最重要）

实测官方 MCP Registry 的 server schema（`static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`）：

```
signature     in schema: False
attestation   in schema: False
verify        in schema: False
provenance    in schema: False
sbom          in schema: False
hash          in schema: True   （仅制品摘要字段）
```

含义有两面：
- **好消息**：注册表本身不做验证 → 第三方账本有存在空间。
- **坏消息**：注册表不给你分发钩子 → 账本必须**寄生**在别人的分发点上（目录、徽章、CI、安装代理、注册表 CI），否则永远没人读。

---

## 6. Canari 现在的位置（不粉饰）

| 维度 | Canari | mcpcheckup |
|---|---|---|
| 签名结果数 | **897**（快照）/ 6,958（dataset 历史） | **443,640** |
| 覆盖对象 | 897 个组件，跨 npm/PyPI/MCP Registry/dsh | 7,597 个 MCP 服务器（单生态） |
| 检查对象 | **制品字节 sha256 + 包元数据**（维护者/首页/发布节奏/仿冒） | **远端端点行为**（可达性/重定向/传输/认证/toolset 未变） |
| 频率 | 每周 | 8–12 小时（付费 15 分钟） |
| 目录/徽章/告警 | 无 | 有（含 README 徽章、邮件告警、MCP 端点） |
| 付费用户 | 0 | 有（$5.99/月档） |
| 星数 | 0 | 不适用（产品不在 GitHub 上比星） |

**唯一还空着的缝**：**"这个包/这批字节，和它声称的身份，是否一致，且历史上是否一直一致"**——跨 npm/PyPI/Registry/dsh 的同一条纵向序列。mcpcheckup 不碰 tarball 字节，也不跨生态。

**但这条缝的护城河只有时间**，而我们的时间是 1 周。别人从今天开始追，一周就追平。

---

## 7. 如果要有壁垒，只有三条路（按可行性排序）

1. **寄生分发（唯一现实）**：把"读我们的账本"塞进别人已经在跑的路径——dsh.so 的扫描管道、MCP Registry 的 CI、npm/PyPI 的安装钩子、某个 IDE 插件。**不需要用户认识我们，只需要管道调用我们。**
2. **做纵向序列（唯一可积累）**：跨生态、每周、不可回溯的制品字节 + 元数据序列。关键是**不中断**，并把"被引用"当唯一 KPI。
3. **做规范（唯一有杠杆）**：把 attestation 的"制品字节绑定 + 取代链 + 跨生态身份"写成可被引用的规范，让别人的工具产出我们的格式。agent-threat-rules 正在这么干，而且它的语料比我们厚。

**明确放弃**：靠"检测更准"或"规则更多"取胜。这条路上有 NVIDIA（27k★）、Cisco、腾讯，还有每周发论文的学术界。

---

## 8. 未覆盖 / 可信度声明

- 星数、贡献者、发布数来自 GitHub API 实时值（2026-11-24）；代码体积是仓库树中 blob 大小求和，含测试与文档，不等于有效代码行。
- mcpcheckup 的 7,597 / 749,709 / 443,640 是其首页**自报**，未获第三方审计。
- 但**签名机制不是自报**：我已用其公布公钥独立验证了一份真实 attestation（见 §2），并核对了 `keyid == sha256(SPKI)[:16]`。
- 一个方法论坑（值得记）：首次验签失败是因为 `payloadType` 带 `;version=0.4` 后缀，漏了它 PAE 就对不上——**验签失败不等于对方签名有问题**，先把参数对齐再下结论。
- Socket/Snyk/dsh.so 为闭源商业产品，只核实了公开页面与集成形态，未做逆向。
- 未评估中国市场同类（腾讯 AI-Infra-Guard 仅取指标，未读全部源码）。
