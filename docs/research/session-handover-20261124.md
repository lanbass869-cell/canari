# Canari 会话交接（2026-11-24 收尾）

**仓库**：`E:\Temp\tbdig\canari` · main @ `284e423`（与 origin 同步，工作区干净）
**解释器**：`E:\Temp\tbdig\_venv_pr_a\Scripts\python.exe`

---

## 一、这次会话做了什么（按时间）

### 1. 修 0.1.5 的致命判定 bug 并发布 0.1.6

0.1.5 的 893 条存证全是 `unsupported` → gate 永远 BLOCK。两个独立根因：

- `L2.5_METADATA_ANOMALY` 首扫记 `skip`，而聚合规则把 skip 当"检查不了"否决整条 → 首次扫描的组件永远无法 pass。新增 check 级 verdict `not_applicable`（三处 schema 副本同步扩容），不否决；`skip` 仍然否决。
- `deep_scan_with_metadata()` 在 `run_multi()` 之前加载 StateStore，`run_multi` 写盘后外层用旧内存副本覆盖保存 → 每轮 baseline 被抹掉（实测 893 条里 0 条留下 maintainers/homepage）。改为返回后重新加载。

发布前测试又抓出 4 个真问题（全部已修）：CLI 默认 `--store out` 导致全新安装报"无存证"；`ingest-sarif` 先建密钥后建目录会崩；同工具不导公钥导致自己造的存证验不了；`verify` 同时打印 `gate: ALLOW` 与 `policy gate: REVIEW`。

**0.1.6 已发布**：PyPI + MCP 注册表 + GitHub Release v0.1.6，三处独立复核通过。

### 2. 落地方案 阶段 0 / A / B / C / D

| 阶段 | 交付 | 证据 |
|---|---|---|
| 0 稳定指针 | `docs/latest.json`（897 组件 / 0 过期），周扫自动重建 | 公网 raw + Pages 双通道端到端 ALLOW |
| A digest | `canari/toolset_digest.py` + `canari-toolset-digest` | 官方 92/92 向量；与官方实现 300 组差分 0 不一致 |
| B receipt | `canari/receipt.py` + `canari-receipt`（registry #1404 字段） | 真实 bundle → clean；零摘要/元数据范围不可能得 clean |
| C 端点 | `mcp_probe` 跟随 nextCursor 读完所有页 | 真实端点 2 个算出 digest，2 个 auth-gated 正确无 digest |
| D PR | `alexar76/warden#15`（integrations/canari/，7 文件 +357/−0） | open、mergeable、0 评论 |

### 3. 竞品与技术壁垒调研

- 90 个候选仓库 → 15 家硬指标 → 4 家源码静态测量 → 独立验过 mcpcheckup 一份真实 DSSE 存证
- 结论：技术壁垒只有四类（分发位置 / 专有遥测 / 标准合规 / 响应关系），规则、精度、签名都不是
- 用同一把尺子给 Canari 打分：**9/25**（分发 1 / 数据 2 / 标准 2 / 合规 1 / 工程 3）

### 4. 理论线：查实后关停

- 三轮检索 + 读完 2609.34245 全文（62,964 字，`online/streaming/arrival` 各 0 次）
- 致命点：我们的下界被"估计"的下界直接蕴含 → 是推论不是定理
- 11 月六篇新论文把旧位置占满（签名≠安全、身份误绑定、receipt+Merkle+回音、89 天纵向测量、ProbeID、撤销完整性）
- 判定与重开条件写死在 `docs/research/online-admission-gap-20261124.md`

### 5. 修 dsh 静默归零

dataset 里 1,590 条 dsh 全部过期、出厂快照 dsh=0，且**永远回不来**（CI 只播种 meta_baseline，里面没有 dsh）。已加 `seed_component_names_from_bundles()`，从已发布 bundle 读回 521 个组件名。

---

## 二、当前可复核状态

| 项 | 值 |
|---|---|
| 版本 | **`0.1.7` 已发布**（PyPI + MCP 注册表 + GitHub Release v0.1.7） |
| 出厂快照 | 897 条（npm 202 / pypi 631 / mcp-registry 64），0 过期；**dsh 需等下周一扫描回来** |
| dataset | 6,958 条，4 个生态（dsh 1,590 / mcp 593 / npm 1,464 / pypi 3,311） |
| `docs/latest.json` | 897 组件，公网可访问 |
| 全量测试 | 绿（含 92 向量、7 receipt、6 probe、3 dsh-seed 新增用例） |
| 最近 CI | 3 个 run 全 success |
| WARDEN PR #15 | open / mergeable / 0 评论 |
| 仓库 | 0 star / 0 fork / 0 watcher |

---

## 三、未完成 / 下一步（按优先级）

1. ~~决定是否发 0.1.7~~ —— **已发（2026-11-24 05:04Z）**：PyPI 文件与本地 sha256 一致、注册表 `active (latest)`、GitHub Release 已建、陌生人环境 15/15 CLI + 零参数 ALLOW 通过。
2. **下周一验证 dsh 是否回来**：看快照里 `dsh-registry` 是否 >0；若仍为 0，说明 seed 步骤没生效，要查 CI 日志。
3. **WARDEN PR 判据**：两周内无回应或明确拒绝 → 转 agentgate（AGPL，只做 evidence producer，不链接其代码）。
4. **跨生态身份解析**：未开工。当前 897 条里跨生态同名组件只有 2 个，先做匹配再谈价值。
5. **理论线**：已关停，重开条件写在文档里（出现"决策 vs 估计分离"论文，或拿到独家数据源）。

---

## 四、已知限制（写清，避免后人误判）

- 只有 Windows + Python 3.10/3.13 实测；3.11/3.12 未测（CI 在 ubuntu-latest 跑过周扫）。
- 快照内仍有 2 条 npm 记录是修复前签发的 `skip`，在 TTL 内，未篡改签名历史。
- 66 条 unsupported 中 64 条是 mcp-registry「只有名字、无制品」，属正确拦截。
- 本地 `dist/` 同时存在 0.1.6 旧包（在 `dist/_old`），别误传。

---

## 五、关键路径

| 用途 | 路径 |
|---|---|
| 落地方案 | `docs/research/landing-plan-20261124.md` |
| 理论线判定 | `docs/research/online-admission-gap-20261124.md` |
| 竞品壁垒 | `docs/research/moat-analysis-20261124.md` |
| 发布前测试报告 | `E:\RUANJIAN\workdocs\canari\发布前测试报告-0.1.6-20261124.md` |
| 周扫工作流 | `.github/workflows/weekly-scan.yml`（13 步） |
| 稳定指针生成 | `scripts/build_latest_index.py` |
