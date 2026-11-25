# MCP Registry：能不能做全量，代价是什么（2026-11-25 实测）

## 一、API 的硬约束（实测）

| 项 | 结果 |
| --- | --- |
| 每页上限 | **100**（`?limit=200` → HTTP 422） |
| 分页 | `metadata.nextCursor`，传 `?cursor=` |
| 增量 | `updated_since=<ISO8601>` 生效（同一查询加与不加，首条记录不同） |
| 单页耗时 | CI 网络约 1.2 s；本机约 2.5 s |
| 单页记录 | 一条记录 = 一个**服务端版本**，不是服务端 |

所以「22,384 个服务端」不是一个数：按 1,200 条记录里 482 个唯一名字的比例，
全量大约 6–9 万条记录、600–900 页——CI 上约 13–20 分钟，本机约 30–40 分钟。

本机实测在第 12 页遇到读超时。**没有可续传的 cursor，全量走不完**，
这也是为什么先做 `mcp_registry_sync()`（返回 cursor、可分段、可增量）而不是直接加个 limit。

## 二、我们一直在丢的字段

1,200 条记录的状态分布：

| status | 条数 |
| --- | --- |
| active | 989 |
| **deprecated** | **211（17.6%）** |
| 带 `packages[]` | 233（19.4%） |
| 带 `remotes` | 1,049 |

`deprecated` 是注册表自己给的状态，我们之前的 MCP 记录只有
「存在 + 工件未验证」，deprecated 和 active 产出的 bundle 一模一样。

## 三、改了什么

1. `mcp_registry_enumerate` 现在带出 `status` / `status_changed_at` /
   `published_at` / `packages[]`。
2. MCP 分支新增 `L1.2_REGISTRY_STATUS`：
   - `active` → pass，证据写 `registry status: active`
   - `deprecated` → pass + `finding: registry status deprecated since ...`
     （上游的维护信号，不是我们的安全裁决；一旦绑上字节，记录会变成 pass-with-findings）
   - `deleted` → **fail**（注册表说它没了，这是唯一能压过 "unsupported" 的情况）
3. `packages[]` 的坐标写进 `L2.0` 证据（例：`npm:@scope/pkg@1.0.0`）——
   注册表不提供文件摘要，但提供坐标，可以和我们对 npm 的扫描结果做 join。
4. `mcp_registry_sync(since=, cursor=, max_pages=)`：可续传、可增量的走查，
   网络失败时保留已读到的那部分并回传 cursor（有测试覆盖）。

## 四、还没做

全量回填。粗算 6–9 万条记录、每条 bundle 约 3 KB ≈ 200 MB 量级，
比 dsh 的 78 MB 更重。在「发布资产还是进仓库」这件事拍板前不动它——
能力和测量都放在这里了，`canari.population` 那条路对 MCP 一样适用。


## 五、端到端验证（2026-11-25 晚）

两次 CI 实跑之后，账本里 mcp-registry 共 **1,454 条**记录：

| 分类 | 条数 |
| --- | --- |
| 旧记录（本次改动前写入，无 L1.2 行） | 922 |
| `registry status: active` | 525 |
| **`finding: registry status deprecated since …`** | **7** |

7 条真实的 deprecated 记录（`ai.agentgates/mcp`、`ai.agentlookups/greenlight`、
`ai.aimentiontracker/mcp` 等）证明这条路径不只是单测通过，而是在真实数据上跑通了。

顺带一个教训：默认窗口 100 条版本记录（约 66–75 个服务端）里**一条 deprecated 都没有**，
而 1,000 条窗口里有 7/466。窗口太窄会让「新增的状态字段」看起来毫无作用——
这就是 `CANARI_MCP_LIMIT` 存在的理由。
