# 覆盖率的分母是从哪来的（2026-11-25 实测）

## 起因

`run_weekly.py` 里写着「默认覆盖全部 mcp-server-*」。核对这句话时发现两个问题。

## 一、覆盖率是 95.8%，不是 100%

用 `out/cache/pypi-simple.html` 里的名字对账：

| 口径 | 数 |
| --- | --- |
| 索引里 `mcp-server-*` 项目 | 637 |
| 我们账本里有记录的 | 610（95.8%） |
| 差距 | 27 |

27 个里既有真实项目（`mcp-server-snowflake`、`mcp-server-browser-use`），
也有测试/demo 包，还有**已经不存在**的 `mcp-server-zoom`（`https://pypi.org/pypi/mcp-server-zoom/json` 返回 404）。

## 二、分母本身已经 370 小时没更新

`fetch_simple_index` 的策略是：缓存 24 小时内直接用；过期则尝试刷新一次（120 秒预算），
失败就回退到旧缓存——为了可用性，这个取舍是对的。但实测：

```
[pypi] cached index is 370.4h old; refreshing with a 120s budget
[pypi] simple index refresh failed: simple index read exceeded 120s budget
[pypi] falling back to the STALE cached index (48338560 bytes) - freshness is degraded
```

也就是说，上面那张表的分母来自 **11 月 10 日**的名字列表（15.4 天前），
而刷新一直在失败且没有任何东西把这个状态带出去。
`mcp-server-zoom` 就是活证据：PyPI 已经 404，我们的分母还在数它。

## 改了什么

1. `canari/npm_enum.py` 增加 `LAST_INDEX_STATE`，三条返回路径各自记录
   `source`（`cache-fresh` / `network` / `cache-stale` / `unavailable`）、缓存年龄、字节数。
2. 扫描时写 `out/pypi_index_state.json`；
   `scripts/ledger_metrics.py` 把它并进每次扫描的指标行（`pypi_index` 字段）。
   以后一条指标行就能回答「这次的覆盖率是基于哪天的名字列表」。
3. `run_weekly.py` 的注释改成实测口径：95.8%，并说明差距里既有真实缺口也有陈旧分母。

## 顺带记下的坑（避免重犯）

想补扫这 27 个包时，我把 `pypi_enumerate` 替换成只返回 `{"name": n, "version": ""}` 的假函数，
结果 27 条全部落成 `fail`：`version` 为空导致 artifact hash 与 JSON 关联失败。
**枚举结果里的 version/sha 是扫描链路的输入，不能省。** 27 个包的深扫在本机耗时 500 秒，
最终还是受网络限制；补扫应该在 CI（有健康网络与签名密钥）里做，不是本机。

## 现在能说的和不能说的

- 能说：dsh 是**全量**（16,256 / 16,256，索引只拉一次，不依赖任何缓存名字列表）
- 能说：PyPI 的 mcp-server-* 命名空间覆盖 **610 / 637 = 95.8%**，分母是 2026-11-10 的名单
- 不能说：PyPI 已覆盖全部 mcp-server-*；也不能说这个比例代表「今天」的生态


## 三、补扫结果（2026-11-25 晚，CI run 45631309560）

用 CI（网络正常 + 有签名密钥）对那 27 个名字做定向扫描，结果：

| 项 | 数 |
| --- | --- |
| 定向扫描 | 27 |
| 成功写入账本 | 18（含 `mcp-server-snowflake`、`mcp-server-browser-use`） |
| PyPI 返回 404 | 9（`mcp-server-zoom`、`mcp-server-domainwatch`、`mcp-server-pak` 等） |
| 现在覆盖 | **637 / 637 = 100%（有记录）** |
| 其中活着的 | 628（版本、sha256、checks 齐全） |
| 其中墓碑 | 9（PyPI 逐条实测 404） |

也就是说：清单里还活着的 mcp-server-* 项目 **628 个全部有实质记录**；
剩下 9 个不是缺口，是 15 天前的名字列表留下的墓碑，现在它们各自有一条
`unsupported` 记录写明「检查时刻项目已不存在」（CI run 45634421276）。

## 四、墓碑现在会被记下来

这 9 个 404 在旧逻辑里只进 dead-letter，账本里什么也没有——
消费者无法区分「没扫过」和「项目已经没了」。现在 pypi 分支对 **404** 写一条
`unsupported` 记录（`L1.1` = 项目在该时刻已不存在），而超时/5xx 一律不写：
网络抖动不能被当成「项目被删除」的证据。
