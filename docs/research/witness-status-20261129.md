# 见证（witness）现状：我们被列进去了，但还没有人替我们签（2026-11-29）

> 上一份对抗评估的结论留了一个洞：**持有签名私钥的人可以重签一个更小的历史**。
> 补这个洞唯一现实的办法是让一个独立方对我们的 checkpoint 做 cosignature —— 它签过的东西，
> 我们事后改不了。这份文档记录的就是这件事现在到底走到哪一步，不美化。

## 0. 结论

1. **我们确实在 Witness Network 的 testing 列表里** —— 不是"申请过"，是对方仓库的列表文件里
   有我们那一行（实取 `transparency-dev/witness-network` 的 `lists/testing/log-list.1`，
   含 `vkey github.com/lanbass869-cell/canari/log+7887c0a8+...`）。
2. **但到今天为止没有任何第三方 cosignature**。最新 checkpoint 只有 1 条签名线，是我们自己的；
   实测工具输出 `self-signed only: no witness has cosigned this checkpoint`。
3. 所以"密钥持有者也改不了历史"这句话**现在仍然不成立**，论文里不能这么写。
4. 今天补上了一个关键缺口：**把 store head 写进了 append-only log**（seq 67）。
   在此之前，即使有人 cosign 我们的 checkpoint，它只覆盖 log 里的条目，不覆盖 `dataset/attestations`
   这个集合。现在两者接上了：checkpoint → log 条目 → store head → 34,632 条 bundle。
5. 已有的外部锚是 **OpenTimestamps**：19 个不可变 head 里 15 个有 `.ots` 证明（比特币时间戳）。
   它证明"这些字节在某个时间点已经存在"，但**不证明"是谁"**，也不能防止分叉——只能当时间锚，
   不能当 witness。

## 1. 现在的状态（全部可复现）

| 项 | 值 | 怎么核 |
|---|---|---|
| c2sp origin | `github.com/lanbass869-cell/canari/log` | `docs/log/checkpoint.txt` 第一行 |
| checkpoint 大小 | size 68 / root `1850a78d…` | 同上 |
| 我们的签名 | 有效 | `python scripts/check_checkpoint.py` |
| checkpoint 与签名头一致 | 是 | 同上（`matches_signed_head: true`） |
| 未封存条目 | 0 | 同上（`unsealed_entries: 0`） |
| **第三方 cosignature** | **0 条** | 同上（`cosignatures: []`） |
| log 里的 store-head 条目 | seq 67，size 34,632，root `556f9368…` | `docs/log/log.jsonl` 最后一行 |
| 被列表收录 | 是（testing） | witness-network 仓库 `lists/testing/log-list.1` |

## 2. 今天改了什么（代码层面）

1. `scripts/log_store_head.py`：把 `dataset/store_head.json` 的 (size, root) 作为
   `kind=store-head` 写进 log，**幂等**（同一个 root 不重复写）。
   验证：先对 store head 验签（用 `dataset/public_key.json`），验不过就拒绝写入。
2. `scripts/check_checkpoint.py`：回答三个问题——①签名是否覆盖发布出去的那串字节；
   ②(size, root) 是否等于最新签名头；③有几条 cosignature、分别是谁的、多久以前。
   它同时报 `unsealed_entries`，因为 checkpoint 只覆盖"已封存的头"，不覆盖之后追加的条目。
3. `.github/workflows/append-only-log.yml`：在 `publish_log.py` 之前追加 store head，
   之后跑 `check_checkpoint.py` 作为发布断言。任何一项不符，工作流失败。

## 3. 一个自己踩的坑（写下来免得再踩）

第一次跑 `check_checkpoint.py` 报 `matches_log_on_disk: false`：checkpoint 写 size 67，
磁盘上 log 有 68 条。看起来像数据不一致，实际上是**脚本语义错了**——
c2sp checkpoint 覆盖的是"某个已签名头"，追加但未封存的条目本就不在覆盖范围内。
修法：对比对象从 `log.size()` 改成 `log.last_head()`，并单独报未封存条目数。
教训：**"不一致"要先分清是数据错还是口径错**，这个项目里两种都发生过。

## 4. 为什么还没有 witness（不猜，只说已知）

- Witness Network 的 testing 列表是"实验性发现列表"，列进去不等于有人会签；
- 是否 cosign 取决于对方 witness 的策略、轮询频率与我们对 `add-checkpoint` 的频率承诺
  （我们在申请里写的是"最多每天一次"）；
- 我们能做的只有：**把 checkpoint 稳定地发在固定 URL、每天前进、格式严格合规**，
  然后等。这三件今天都做了。

## 5. 怎么判断"已经被见证"（判据，不是感觉）

`python scripts/check_checkpoint.py` 输出里 `cosignatures` 非空即算，每条应包含：
- `name`：见证者的名字（不是我们）；
- `time`/`age_days`：cosignature/v1 的内嵌时间；
- 长度必须是 72 字节（8 字节大端时间 + 64 字节 Ed25519），这也是脚本识别它的依据。

到那天，论文里才能写"issuer cannot rewrite history undetected"。在那之前，只能写
"self-signed; external witnessing is wired but not yet exercised"。

## 6. 还没做

1. **验证见证者的公钥**：现在 `check_checkpoint.py` 只统计 cosignature 的条数与时间，
   没有拿见证者公布的 vkey 去验签。要做需要把 witness 的公钥固定进仓库（或做成配置）。
2. **一致性证明**：见证者通常还要求 log 提供 consistency proof（我们旧头 → 新头）。
   `canari/merkle.py` 有 `consistency_proof`，但还没接到对外接口上。
3. **第二个独立见证**：一个见证者仍可能与我们串通。至少两个、且互不相关，才有意义。
4. **把 OTS 与 checkpoint 的关系写清**：OTS 是时间锚不是身份锚，论文里不能混为一谈。
