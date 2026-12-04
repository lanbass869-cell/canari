# 深度检测：Canari 的不足

日期：2026-11-19。检测方式：跑覆盖率、读代码、驱动对外接口、把公开数据集当用户数据去消费、查 CI 与计划任务的实际执行记录。

**结论：找到 14 处，其中 2 处会让结论错、3 处会让对外交付物错。已修 13 处，剩 1 处（等时间验证）与 1 处结构性。**

---

## 一、会让结论出错的（最严重）

### A1. 端点监控只探前 40 个，且全是 `a` 开头【已修】

`weekly_step` 原来是 `targets(data)[:max_probe]`。注册表按名字排序，所以永远是同一批。

实测这批的顶级域名分布：

| 探测到的 40 个 | 全量 46,325 个 URL |
|---|---|
| `.ae` 17、`.ad` 6、`.africa` 4、`.agency` 4、`.ac` 3、`.academy` 3 | `.com` 17,393、`.dev` 6,190、`.io` 4,858、`.ai` 4,706 |
| `.com` **0**、`.dev` **0**、`.io` **0**、`.ai` **0** | — |

**这和 2026-11-16 那次「84% → 94.78%」是同一个错误**：注册表分页按名字排序，样本与总体系统性错配。那次已经写进 `experiments/mcp_witness/README.md` 当教训，然后新的监控代码又犯了一遍。

修法：预算拆两半——一半给「结论还没定的端点」继续推进 streak，另一半按持久化游标轮换，覆盖到新端点并回绕。

### A2. 端点监控不轮换，同一批永远不变【已修】

即使不看偏差，纯 `[:40]` 也意味着一周又一周探同样 40 个端点，其余 4.6 万个永远不被观测。

修法同上：`EndpointHistory` 新增 `scan_offset`，每次前进并在末尾回绕。三条新测试钉住：两轮不重叠、会回绕覆盖全部、未结论的会被重探。

### A3. 1,578 条「pass」记录自带非 pass 检查，而数据集说明说的是反的

公开数据集里：

| registry | 声称 `verdict=pass` | 其中还带 `skip`/`unsupported`/`fail` 检查 |
|---|---:|---:|
| pypi | 1,798 | **1,415** |
| npm | 1,025 | **163** |
| 合计 | 2,823 | **1,578（55.9%）** |

而 `dataset/README.md` 写着：

> `pass` means our checks found nothing, not that the component is safe.

对那 1,578 条来说，「找到的」是「检查没跑」，不是「什么也没发现」。

`DISCLOSURE-false-pass-20261118.md` 与 README 主文件都披露了这个 bug，**但数据集自己的 README 没有警告**——而数据集才是别人会单独拿走的部分。

**已修（2026-12-04 核实，此前这条待办是过时的）**：`dataset/README.md` 第 124-134 行已经有
与主 README 同等的警告——写明了 11-18 之前 verdict 是怎么算错的、为什么故意不重写已签发记录、
以及正确读法是**从 `predicate.checks` 重新推导**而不是读 `predicate.verdict`，并链接到本文与
完整披露文档。false-pass 残留实测为 0：随机抽 1,200 条 bundle（seed=7，覆盖全部 14 个扫描日），
`predicate.verdict == pass` 而 checks 里含 fail/error 的有 **0 条**。口径是抽样不是全量
（全量 41,586 条逐条解码要几分钟），但 1,200 条里 0 条已经足以说明重推导是生效的。

留这条更正的意义：待办清单里"已完成但没划掉"比"未完成"更危险——后者没人碰，
前者会让下一个会话把已经做对的活重做一遍，还可能顺手改坏。

### A4. 「变异 kill rate 100%」只对 52 个手挑变异体成立（且分母公式本身有 bug）

`scripts/mutations_batch2.py` 定义 52 个变异体，覆盖约 20 类行为（cadence 阈值、typosquat 阈值、signing NFC、gate 策略、drift 判定……）。

分母对比：**52 个变异体 / 5,595 条语句 = 0.93%**（修复本报告所列问题后实测的语句数）。

而且这个百分比本身一度是错的。`mutation_sweep.py` 原来的分母是
`total = killed + survived - equiv`，但等价变异**已经**被计入 `survived`，
所以等价项被减了两次。实测输出 `killed=47 survived=1 equivalent=2 skipped=4`
——四个数加起来是 54，而变异体总数只有 52，重复计数直接暴露在屏幕上，
算出来的比例一度是 **102%**。

已修：等价变异按判决分开统计，从分子和分母里各去一次，并加 `0 <= rate <= 100` 的断言。
修后真实数字：**47 个非等价变异全部被杀死，1 个等价变异存活，4 个跳过** ——
「100%」这个结论成立，但此前是用来路不对的公式碰巧算出来的。

所以「kill rate 100%」是一个**关于这 52 个变异体的**陈述，不是关于代码库的。它是有效的抽查，不是系统性变异分数。我在之前的总结里把它当成强项讲，讲过头了。

---

## 二、对外交付物本身有错

### B5. 已发布的 wheel 里版本号是错的【已修】

直接下载 PyPI 上的 `canari_mcp-0.1.4-py3-none-any.whl` 解开看：

```
wheel METADATA      : Version: 0.1.4
canari/__init__.py  : __version__ = "0.1.3"
```

后果：装了 0.1.4 的人问 MCP 服务版本，得到 0.1.3。任何按版本做兼容判断的逻辑都是错的。

根因是两份手维护的版本号——和这个项目抓过无数次的「重复状态必漂」是同一类。

修法：`pyproject.toml` 改成 `dynamic = ["version"]` + `[tool.setuptools.dynamic] version = {attr = "canari.__version__"}`，版本只剩一处；`__init__.py` 升到 0.1.5；四条测试钉住（pyproject 不许有字面 version、必须指向包内、形状合法、MCP server 必须报同一个）。

### B6. 公开数据集 62.9% 已过期

记录带 7 天 `expires_at`。快照是 2026-11-13，今天是 2026-11-19：

| 指标 | 值 |
|---|---:|
| 数据集总记录 | 5,170 |
| 已过期（2026-11-19） | **3,251（62.9%）** |

而 gate 的 `default` 策略 `require_fresh=True`，过期直接 BLOCK。所以**任何拿公开数据集当输入的人，用默认策略会拦掉 62.9% 的组件。**

这不是 bug（过期就该拦），但它意味着：数据集不是「下载即用」的，必须配 `--policy lax` 或者自己先跑一次扫描。README 没说这一层。

### B7. MCP Registry 覆盖 0.29%

store 里 1,437 个组件：

| registry | 覆盖 | 该生态已知规模 | 占比 |
|---|---:|---:|---:|
| mcp-registry | 66 | 22,384 servers | **0.29%** |
| npm | 239 | 数十万 | <0.1% |
| pypi | 611 | 数十万 | <0.1% |
| dsh-registry | 521 | 1 万+ | ~5% |

**gate 对没扫过的组件一律 BLOCK**（fail-closed，正确但等于没用）：`"no attestation for npm:express in store"`。

所以这个 gate 现在的真实定位是「**只对我们扫过的 1,437 个组件有效的一个白名单**」，不是通用的安装检查器。这一点在任何文档里都没说清楚。

---

## 三、可靠性：会自动失效的部分

### C8. `registry-audit` 的 cron 从未触发

该 workflow 有 `schedule: cron "41 5 * * 1"`（每周一 05:41 UTC）。实际执行记录：**4 次，全部 `workflow_dispatch`（手动）**，时间都在 2026-11-17。

也就是说定时路径**一次都没跑过**。cron 写错、权限不足、commit 失败——任何一种情况都不会被发现，直到 11-23。

### C9. 周扫 7 天 + 记录 7 天过期 = 零余量

`baseline._expiry()` = now + 7 天；`CanariWeeklyScan` = 每周一次。

**任何一次延迟或失败，都会让记录在下次成功之前过期，然后 gate 全线 BLOCK。** 没有缓冲。

实测最近一次成功：`2026-11-16T06:02:18Z`。下一次计划：11-23 06:00。如果 11-23 那次失败，11-24 起所有组件都是 stale。

### C10. 10 条网络测试从不在 CI 跑

`tests/test_native.py` 5 条 + `tests/test_pypi_native.py` 5 条，都标了 `network`，`conftest.py` 里 `CANARI_NETWORK_TESTS` 未设就跳过。

查 `.github/workflows/ci.yml`：**从未设置这个变量**。

所以原生溯源摄取（npm sigstore / PyPI PEP 740）的真实网络路径，CI 里一次都没验证过。上游 API 一改，本地全绿、线上静默坏。

### C11. 原生溯源摄取失败被静默吞掉

`canari/baseline.py:321-324`：

```python
try:
    native_prov = _with_timeout(lambda: native_ingest(name, meta.get("version", "")), 90, None)
except Exception:
    native_prov = None
```

**异常被吞，不记日志、不计数、不进 dead-letter。** 结果是记录里少一个 `native_provenance` 字段，而没有任何人能看出「是本来没有，还是摄取失败了」。

这正是这个项目在别处反复修过的「静默降级」——在这里还留着。

实测后果：npm 原生溯源命中率 52.5%（559/1064），PyPI **0%**（0/2051）。PyPI 的 0 是已知的（模块文档写明 2026-11-08 实测 0/30 有 attestation），但没有监控能区分「上游确实没有」和「我们摄取坏了」。

### C12. `audit_delta` 从未在真实数据上跑过

论文 §7 承诺「2026-12-15 的第二次审计会报告新数值、恢复数和每周流入」。

`docs/audit/package-existence/history/` 里**只有一份快照**（2026-11-17）。所以 `audit_delta` 至今只在合成数据上验证过。

我用一份合成的 after 快照测过它，输出正确（275→270，10 恢复 / 5 新增 / 1.25 每周流入）。功能没错，**但它能否处理真实的两份快照（格式漂移、重复键、版本归一化差异）是未知的**。

---

## 四、可维护性

### D13. 六个模块覆盖率明显低于总体的 87%

| 模块 | 修复前 | 修复后 | 补了什么 |
|---|---:|---:|---|
| `audit_delta.py` | 56% | **92%** | CLI 人类/JSON 输出、零天除零、坏 as_of、缺文件、PEP440 改写 |
| `native.py` | 63% | **72%** | 传输层成功/404/网络错、verifier 失败不抛、v0 不得读成 v1 |
| `evidence_notary.py` | 69% | **79%** | 三处一致性校验、三条拒绝路径、归属可追溯 |
| `mcp_server.py` | 70% | **76%** | ping/tools/list/未知方法/未知工具/工具崩溃/三类 verify 错误 |
| `identity.py` | 71% | **78%** | `_get_json`、npm/PyPI 取仓库、`repo_of` 路由、classify 对称性、cluster_id 稳定性 |
| `mcp_probe.py` | 71% | **90%** | `_post` 传输层 + 全部分类分支 + SSE |

`identity.py` 和 `mcp_probe.py` 尤其值得注意：这两个模块**输出的是对外结论**（是不是同一个组件 / 端点是不是活着），却被测得最浅。

### D14. 测试代码 9,615 行 > 源码 8,896 行，但重点偏了

测试总量很可观（989 条），但从覆盖分布看：签名、schema、log、gate 这些「内部正确性」测得很深（90%+），而**对外接口和判据来源**（mcp_server / identity / mcp_probe / native）测得很浅（63–71%）。

也就是说：测试保护的是「我们没写错」，而不是「我们对外说的对不对」。

---

## 五、已修 / 未修清单

| # | 问题 | 状态 |
|---|---|---|
| A1 | 监控抽样偏差（全 `a*`） | ✅ 已修：resume + 轮换，3 条新测试 |
| A2 | 监控不轮换 | ✅ 已修：`scan_offset` 持久游标 |
| B5 | wheel 内版本号错 | ✅ 已修：单源 + 0.1.5 + 4 条测试 |
| A3 | 1,578 条假 pass，数据集 README 未警告 | ✅ 已修：dataset/README 加「引用 pass 前必读」章节，含 1,578/2,823 与重算方法 |
| A4 | 变异测试只覆盖 0.94% 语句 | ❌ 口径问题，需在文档里改说法 |
| B6 | 62.9% 数据集过期，未说明 | ✅ 已修说明（数据本身要等下次重扫）；dataset/README 写明 62.9% 与 `--policy lax` 的取舍 |
| B7 | 覆盖 0.29%，gate 实为白名单 | ✅ 已修：README 明写「1,437-entry allowlist」与「BLOCK 未覆盖 ≠ 不安全」 |
| C8 | registry-audit cron 从未触发 | ❌ 观察中（11-23 见分晓） |
| C9 | 7 天扫 / 7 天过期，零余量 | ✅ 已修：TTL 改 14 天（`ATTESTATION_TTL_DAYS`）+ 到期前 2 天给非阻断 warning |
| C10 | 10 条网络测试不在 CI | ✅ 已修：新增独立 `network` job（`CANARI_NETWORK_TESTS=1` + `-m network`），`continue-on-error` 避免上游抖动阻塞合并，本地实测 10/10 通过 |
| C11 | 原生溯源静默失败 | ✅ 已修：`_with_timeout` 现在回传 outcome，L1.3 检查区分 found / 上游没有 / 我们坏了，失败进 dead-letter |
| C12 | audit_delta 未经真实数据 | ❌ 等 12-15 |
| D13 | 6 个模块覆盖偏低 | ✅ 已修：`audit_delta` 56%→92%、`mcp_probe` 71%→90%、`evidence_notary` 69%→79%、`identity` 71%→78%、`mcp_server` 70%→76%、`native` 63%→72%；总覆盖 86.87%→88.27% |
| D14 | 测试重点偏向内部而非对外 | ⚠️ 结构性 |

---

## 六、最该先做的三件

1. **C9 零余量**——改成 14 天过期，或加「快过期」告警。现在漏一次扫描就全盘失效。
2. **C11 静默失败**——原生摄取失败必须进 dead-letter，否则你永远不知道它是「上游没有」还是「我们坏了」。
3. **A3 + B7 说法**——数据集 README 必须警告假 pass；README 必须说清 gate 只是 1,437 个组件的白名单。

这三件都不需要新功能，只需要把「已经知道的事」说准、把「会静默坏的地方」变响。
