# 推广效果核查（2026-12-01）

范围：2026-11-08（建仓）～2026-12-01。方法：GitHub REST API、pypistats API、Hugging Face API、Bing/DuckDuckGo 抓取、GitHub Traffic 页面。**每一项都标注「测到 / 没测到」**，不把推断写成测量。

## 1. 结论

23 天推广，**可测的对外信号是零**；唯一的真实影响发生在维护者层（提案正文引用、别人的仓库合并我们的集成），而不是用户层。

## 2. 测到的数字

| 指标 | 值 | 口径 | 状态 |
|---|---|---|---|
| Star | **0** | repo API | 测到 |
| Fork | **0** | repo API | 测到 |
| Watcher | **0** | repo API | 测到 |
| 外部 issue/PR | **0**（历史累计） | issues?state=all | 测到 |
| 贡献者 | 仅 lanbass869-cell + 2 个机器人账号 | contributors API | 测到 |
| GitHub 搜「canari-mcp」 | **0 个仓库** | search/repositories | 测到 |
| GitHub 搜「canari mcp attestation」 | 1（我们） | 同上 | 测到 |
| Release 资产下载 | **18 次 / 4 个 release** | releases API | 测到 |
| PyPI `canari-mcp` 30 天 | **1,059 次（去镜像）** | pypistats | 测到，但见 §3 |
| HF 数据集 | **843 下载 / 1 like**（12-01 复测；此前记录 154 / 0） | HF API | 测到 |
| GitHub Traffic（views/clones/referrers） | **未取得** | /graphs/traffic 打不开（ERR_FILE_NOT_FOUND） | **没测到** |
| 全网提及 | **未验证** | Bing 返回无关结果、DDG 返回空壳 | **没测到** |

## 3. PyPI 那 1,059 次不是用户

去镜像日曲线：

```
11-10  120   ← 首发
11-11   16
11-12  115
11-13  227   ← 发版
11-14   24
11-15   25
11-16    3
11-17   93
11-18    6
11-19    6
11-20    9
11-21   15
11-22    4
11-23   96
11-24  234   ← 发版（v0.1.6 / v0.1.7）
11-25   18
11-26   12
11-27    6
11-28    9
11-29   13
11-30    8
```

形态是「发版日尖峰 + 三天内衰减到 ~10/天」，与「自装 + 爬虫/镜像扫描」一致，与「有用户在用」不一致。若真有百量级用户，仓库不可能同时是 0 star / 0 issue / 0 fork。

## 4. 分渠道

| 渠道 | 动作 | 可测结果 |
|---|---|---|
| GitHub 仓库 | 231 commits、4 release、12 topics、徽章 | 0 star |
| PyPI | canari-mcp 0.1.7 | 见 §3，非用户信号 |
| HF 镜像 | 每周同步 | 843 下载 / 1 like（12-01 复测） |
| punkpeye/awesome-mcp-servers | PR #19310，4 条评论 | **未合并**；维护者称数千 open PR、优先带回链的 |
| TensorBlock/awesome-mcp-servers | PR #5914 **已合并 2026-11-14** | 已进 docs/security.md（298 条 bullet 里的一行，本次已实测存在）；非 README，故 README 搜不到 |
| yzfly/Awesome-MCP-ZH | PR #1035 **已合并 2026-11-14** | README「安全与分析」分区有中文条目（API 实测 merged=true） |
| Glama / mcpservers.org | 徽章、收录 | 无后台数据（未测） |
| registry PR #1404 | 技术评论 | 0 回复 |
| guarddog #938/#939 + PR #940 | 3 天前 | 0 review |
| in-toto/attestation #67 | 11-30 发了一条评论 | 0 回复（4 条评论里最后一条是我们的） |

## 4.1 对外投稿台账（2026-12-01 用 GitHub API 逐条复核）

| 位置 | 结果 | 证据 |
|---|---|---|
| TensorBlock/awesome-mcp-servers **#5914** | **已合併 2026-11-14** | merged=true，1 行进 docs/security.md（本次已在 298 条 bullet 中实测到） |
| TensorBlock/awesome-mcp-servers **#7230**（刷新条目） | **已合併 2026-11-29** | merged=true；维护者 wilsonccccc：「Merged after catalog validation」 |
| yzfly/Awesome-MCP-ZH **#1035** | **已合併 2026-11-14** | merged=true，README「安全与分析」有中文条目 |
| alexar76/warden **#15** | **已合併 2026-11-24** | merged=true，+545 行 / 8 文件 |
| devlab-group/mcp-scanner **#4** | **关闭，未合併** 2026-11-25（773 行） | 维护者 SergeevDmitry：scanner 只用自己的分析器出结论，不想引入别的生产者的裁决词表 |
| punkpeye/awesome-mcp-servers **#19310** | open，4 评论，11-25 后无动静 | 维护者：数千 open PR，先处理带回链的 |
| DataDog/guarddog **#940** | open，0 评论 | 上游 issue #938 已被关（2 评论） |
| registry **#1404** | open，25 评论；我们 3 条（11-25 / 26 / 30），**0 回复** | 最新一条仍是 11-30 我们那条 rule_set_ref |

**汇总：合併 4 · 有理由的拒绝 1 · 悬空 4 · 自我更正 2（12-03，两条都已得到回应或修正）。**

两件比「0 回复」信息量大得多的事：

1. 合併 4 个之后 star 依然是 0 —— **「被收进清单」和「被人用」是两件事**，前者我们已经有 4 次了。
2. 唯一的拒绝给的是**架构理由**（别的工具不愿嵌我们的裁决词表），不是「没人看见」。这个理由会推广到所有同类工具，不只 mcp-scanner。

## 4.2 12-03 追加：两条自我更正（本轮唯一新增的外部动作）

复核 #1783 时 NagaYu 主动问「若我把你的扫描数字写错了请说」。把账本重新推了一遍，**我们发出去的数字确实错了**：

| 项 | 当时发的 | 实测 | 结论 |
|---|---|---|---|
| server 数 | 468 | **471**（截至 11-30） | 错，468 是 11-28 快照 |
| 记录数 | 2,116 | **2,315** bundle | 错 |
| 0% 真实 digest | 0% | 2,315 条里非零 sha256 **恰好 0 条** | **成立** |
| 节奏 | daily over three weeks | mcp-registry 侧只有 **10 个扫描日**，缺 11 天 + 缺 1 天 | **错，且是最要紧的一条** |

已发更正：#1783 `issuecomment-7379486538`（评论 11→12）、#1404 `issuecomment-7379699719`（25→26，我们现 4 条）。
#1404 那条没人问、也没人回过我们前 3 条评论，仍然去更正——夸大覆盖率的声明不该因为没人读就留着。

根因不是算错，是**引用账本时拿了几天前的快照当现值**。账本每天在动，这类数字必须每次重新推导；
本仓 `docs/metrics/` 里可复算，但复算要真的跑，不能凭上次结果。

**结果（12-03 当天，7 分钟内）**：NagaYu 回了 `issuecomment-7379671796`，逐条照改——measured 一节改成 471 servers / 2,315 bundles / 0 of 2,315 非零 digest，节奏措辞按我们给的写法改；并且主动承认「我上一条回复里的 daily over three weeks 同样是错的，以更正后的文字为准」，最后落了一句：0% 这个结论成立，而且现在站在准确的数字上。

这是本项目至今**最快、最实质**的一次外部回应——比任何一次「求收录」都快。

对推广结论的影响：量级没变（仍然 0 star / 0 fork / 0 外部 issue，Action 也还没人装）。
但方向变了：过去 15 次对外动作里，唯一带来秒级回应的不是「请看看我们」，而是**「我们发现自己写错了，这是更正」**。

## 4.3 12-04 复核：昨天的台账口径是错的，而且漏掉了最大的一条

昨天那份「15 处投稿」是按 `author:lanbass869-cell` 拉的——**只算我们开的帖，不算我们只评论的线程**。
换成 `commenter:` 口径，真实参与面是 **58 个线程**；换成 `mentions:` 口径，**13 个线程有人点名过我们**。
差距不是遗漏边角，是漏掉了整轮对外动作里最有价值的一条：

### registry #1862：我们的审计变成了官方生产代码

- 我们 11-17 开的 issue #1862（标题原文：*Audit: 274 registry entries reference a package version that cannot be installed (full list)*）：
  274 条 registry 记录引用了一个任何客户端都解析不到的包版本，并给了根因拆解（npm HTTP 200 的空 tombstone、PyPI PEP 440 归一化）。
- 维护者 rdimitrov **11-24** 点名致谢并关闭（`issuecomment-7129547709`，同日 ClosedEvent，stateReason=COMPLETED），列出**已在生产上线**的东西：
  - **#1895** Report entries whose package is gone（已合并）
  - **#1902** Confirm missing packages before sending sweep findings（已合并）
  - **#1910** Preserve moderator holds on withdrawn server versions（已合并）
  - 覆盖 npm / PyPI / NuGet / crates.io 的**每日包存在性检查**
  - 并把「单版本下架 / PEP 440 非规范版本 / 空但仍有主的 PyPI 项目」与「整包下架」**刻意区分**，不做批量删除

  ★关联方式是**他在正文里点名**：GitHub 的 `linkedPullRequests` 与 `closedByPullRequestsReferences` 两个字段都是空的，
  也就是说 #1895/#1902/#1910 不是被机器判定为"实现了这个 issue"，而是维护者自己写的因果。
  这仍然是强证据（他自己写的、他自己是合并者），但要按"他声称的因果"读，不是"链接图证明的因果"。
- 口径说清楚：**这是我们的发现被别人实现，不是我们的代码被采纳**。我们自己的 4 个 registry PR（#1861 / #1868 / #1869 / #1872）**全部仍是 open，merged_at 全为 null，一个都没合**。
  rdimitrov 总结里把 #1868 与 #1895/#1902 并列写成"已上线"，而 #1868 是我们的、还没合并——这条是他写错了，不是我们合并了。

### 另一个被漏掉的点名

SEP-1913（`modelcontextprotocol#1913`，80 评论长线程）里 **justrunme 11-23 明确「Agreeing with @yaotsakpo and @lanbass869-cell」**，采纳的是我们那条「asserted by the server, not checked 应该是客户端携带的一个值，而不是布尔默认」。
我们在那个线程发了 3 条评论，其中一条被公开同意并写进了 SEP 的走向讨论。

### 12-04 当天新增：0

13 个点名线程逐个比对「我们最后一次发言之后有没有人回」：除 12-03 当天 NagaYu 那次之外，**没有任何新回应**。
guarddog #940 仍然 0 评论 0 review；#1404 我们那条更正后面仍然没人说话（我们已在那儿发了 4 条，0 回复）。

### 12-04 再核：那 4 个 open PR 的真实状态比"没人理"好，也比"没希望"更可操作

§4.3 只写到"我们 4 个 PR 全部 open"就停了。把 review 正文逐字读完后，实际情况是：

| PR | review | 我们有没有改 | 之后 |
|---|---|---|---|
| **#1868** | JosephDoUrden 11-26，本地跑 `go test ./internal/validators/registries/...` 全绿，并用真实 npm 包验证行为；**提了一个具体修改要求**：tombstone GET 会解码整个 packument，多版本包上约 **97 MB** 分配，建议用 `io.LimitReader(resp.Body, 1<<20)`（与 main 上 `confirmMissingPackage` 同一个上限），降到约 4 MB | **已改**，commit `edd8050`，并回复"Done in edd8050" 并补了一个性质说明 | 其余部分评审原话 **"Looks good otherwise."** |
| **#1869** | JosephDoUrden 11-27，三个新测试 head 上全过、base 上全挂；合入当前 main 后 `go test -race` auth 包 **63/63**（跳过 OIDC）；另测了 CRLF-only / Content-Length 0 + chunked / 恒空端点 / backoff 中取消；**提了一个改注释的要求**（超时中断本来就以读错误返回，不是空串），并指出 CI flake 已在 main 的 #1865 修掉 | **已改**，commit `f6b4940`，回复"Reworded in f6b4940" | 评审原话 **"Otherwise LGTM."** |
| #1861 / #1872 | 无 review | — | — |

**必须说准的边界**：两条 review 的正式状态都是 **COMMENTED，不是 approve**。"Otherwise LGTM" 写在一条 comment-review 的正文里，不构成正式批准，我也不能这么报。
而且我们提交 `edd8050` / `f6b4940` 之后，**评审者没有再回来看过**（各自仍只有 1 条 review）。

所以缺的不是代码质量，是**一个决定**：要么合并，要么由我们主动关掉并指向 #1895/#1902。
比 §4.3 的说法更准确的一句话是：**我们的 PR 被认真审过、意见全改完、拿到了 LGTM 措辞，然后停在原地 5 天没人再碰。**

已发出回复 rdimitrov 的评论（纠正他把 #1868 当作已上线 + 请对这 4 个 PR 给个合并或关闭的决定）：`issuecomment-7399023892`，2026-12-04 10:30 北京时间，该 issue 评论数 4→5，正文与 `docs/research/replies/1862-reply-rdimitrov-20261204.md` 逐字一致。通道是 Edge Bridge——API 侧三条路全断（PAT 401、MCP 401、core 限额 0），而浏览器通道不受限额影响，这也是本机目前唯一能对外写 GitHub 的口子。
### 这条修正改变了什么结论

量级指标一个没动：0 star / 0 fork / 0 外部 issue / Action 零装机。
但**"有没有真东西"这个问题有了肯定答案**：官方 MCP registry 的生产环境里跑着一条由我们的审计直接催生的检测逻辑，维护者署了我们的名。这条比 4 次 awesome-list 收录加起来都实在——它是别人改了代码，不是别人给了位置。

所以有效的形状现在有两个，都不是"请看看我们"：
1. **给出一份别人复现不了但绕不开的数据**（#1862 → 生产代码）
2. **发现自己写错了并公开更正**（#1783 → 7 分钟回应 + 对方自我更正）
## 5. 唯一真实的影响

1. **registry issue #1783 的提案正文采纳了我们的测量**，署名 `@lanbass869-cell`（2026-11-30）。
2. **WARDEN 合并了 Canari 集成**（PR #15，+545 行，2026-11-24）。

这两件事都不产生 star，但证明有人认真读了内容——而且是在维护者/集成者层，不是路人层。

3. **两条 awesome-list 已把我们写进去**（TensorBlock 的 docs/security.md、yzfly/Awesome-MCP-ZH 的 README，均 2026-11-14 合并），但同一天到今天 star 一直是 0——**被收录不等于被看到**。

## 6. 为什么推不动（诊断，不是结论）

1. **没有发现入口**：0 star 的仓库不会被推荐；按包名甚至搜不到自己（仓库名 canari ≠ 包名 canari-mcp）。
2. **没有使用场景**：要用户先有「我要验一个 agent 组件」的需求，而这个需求在 MCP 生态里还没成形。
3. **渠道错位**：发在 issue 区的是设计讨论，读者是维护者；他们认可内容，但不会去装工具。
4. **收录清单不产生流量**：两条 awesome-list 已合并 17 天，0 star / 0 fork / 0 外部 issue。清单只服务"已经在找的人"，我们缺的是让"还没意识到要验组件"的人产生需求的那一环。同榜邻域实测见 awesome-list-conversion-20261117.md 第 6 节：TensorBlock 同区 12 条里 8 条是 0 star、中位数 0；punkpeye 294 条样本中位 1。**「进榜不带量」不是我们的特例。**
5. **"让别人装我"这条路被架构性拒绝**：mcp-scanner 的维护者不要我们的验证器，理由是「scanner 不该为别人的裁决词表负责」。这不是态度问题，是职责边界问题——同类工具都会这么答。所以集成方向要反过来：不是把验证器塞进别人的工具，而是**在用户自己的流水线里当那个出结论的人**（CI / pre-commit），工具之间只认 in-toto 格式，不认谁的词表。

## 7. 如果还要推

只有能产生装机量的入口值得做：

- **GitHub Action**（一行 yaml 接入）→ 可测 marketplace 安装量；
- **pre-commit hook** → 可测被多少仓库引用。

否则继续发帖只会得到「0 回复」这类无信息结果。

## 8. 没测到的部分（口径交代）

- **GitHub Traffic：实测拿不到，原因是权限，不是渠道。**
  本机匿名读不到 /graphs/traffic，于是改成从 CI 取：新增 .github/workflows/traffic.yml
  与 scripts/collect_traffic.py，打算用仓库自身的 GITHUB_TOKEN 读 14 天 views / clones，
  连同 star/fork/watcher 写进 docs/metrics/traffic-history.jsonl，referrer 写进
  docs/metrics/traffic-referrers/当天日期.json。
  **2026-12-01 实测：GET /repos/.../traffic/views 返回 403，body 是
  "Resource not accessible by integration"。** 自动生成的 GITHUB_TOKEN 永远不带
  admin 权限，而 traffic 接口要 admin。所以这条采集线在当前凭证下**不可能产出数据**：
  不是「还没跑到」，是**根本不会跑出东西**。证据留在仓库里 ——
  docs/metrics/traffic-probe.json，每次 push 由 ci.yml 的 traffic-check 任务重写。
  结论：**「到底有没有人看过这个仓库」至今是未测项**，原因已定位，不是遗漏。
  要测到它需要一个带 admin 的凭证存进仓库 secret，这一步需要人操作，没有做。
- **全网提及**：Bing 实测可用（搜 "canari-mcp" 返回 10 条，全是卡娜莉、Canari 骑行服、
  北极气候等同名实体，**0 条与我们相关**；整页 0 次出现我们的仓库 URL 或 PyPI 链接）。
  Google / DuckDuckGo / Brave / Startpage / Mojeek / Marginalia 在本机一律空响应或机器人墙，
  所以「其他引擎也是 0」**不算测到**，只能说 Bing 上是 0。

## 9. 唯一一个非零的外部互动（12-01 复测）

- HF 数据集 mcp-research-alliance/mcp-ecosystem：**likes 从 0 变成 1**，下载 154 → 843（30 天口径）。
- 这 1 个 like 是到目前为止**所有渠道里唯一一个非零的外部互动**：0 star、0 fork、0 外部 issue、
  Bing 0 提及，只有它有反应。
- 但归因不了：HF 不提供点赞者列表（/likes 与 /followers 都是 404），无法判断是外部用户
  还是 HF 自己的机器人/同组织账号。下载数更是包含爬虫与镜像同步，不能当用户数。
- 所以这条记录的价值只有一个：**它是"值得继续观察"的唯一活体信号**，不是"推广有效"的证据。
