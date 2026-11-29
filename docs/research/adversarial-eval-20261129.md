# 对抗性评估：我们自己的 gate 会被怎么打（2026-11-29）

> 目的：在投稿前把"有没有安全评估"这个洞补上。方法不是假设，是**真的写攻击、真的跑、
> 真的记录哪条挡住了、哪条没挡住**。所有数字来自本机 pytest 与真实 store 演练。
> 结论如果不体面，也照写。

## 0. 结论

1. **伪造全挡住**：9 种改法（改未签名副本、重编码签名载荷、移植签名、加第二签名、换公钥、
   篡改签名字节、删 envelope、改 keyid、签名对不上内容）全部 BLOCK。这是 2026-11-11/13 那两轮
   修复（BUG-102、F1 fail-closed）的功劳，本次没有发现新的伪造绕过。
2. **回滚全没挡住**：把最新的 fail 记录**删掉 / 截断 / 剥掉 envelope / 改个扩展名**，
   消费者会静默跳过这条读不出来的记录，回退到上一条 pass，**四条路径全部从 BLOCK 翻成 ALLOW**。
   根因是：签名保护的是"这一条"，没有任何东西保护"这一套"。
3. **已修**：新增签名 store head（`canari/store_head.py`），对全部 bundle 的文件名+内容摘要做
   Merkle 根，用同一把 Ed25519 密钥签；消费者在决策前先验 head，集合对不上就 BLOCK。
   修复后上述四条攻击全部 BLOCK，实测理由为
   `store does not match the signed head: 6 record(s) on disk vs 7 in the head`。
4. **边界（必须诚实写）**：head 也是同一把密钥签的，所以它能防的是**只有写权限、没有私钥**的人
   （镜像运营者、CDN、被入侵的 CI 缓存、本地磁盘）。持有签名密钥的人仍然可以重签一个更小的集合——
   实测确认：删掉最新记录后由密钥持有者重签，决策回到旧结论且 head 显示 verified。
   要防这一层需要外部见证（witness）或公开日志，属于下一阶段，不在本次修复范围。
5. **代价**：13,009 条 bundle、1,480 个组件的 store，签一次 head 5.3 秒，验一次同样量级；
   消费者只在决策时多一次目录遍历，不改变单条查询的复杂度。

## 1. 威胁模型

| 攻击者 | 能做什么 | 本次是否覆盖 |
|---|---|---|
| 镜像/托管方（HF、GitHub Pages、CDN） | 改、删、替换、回滚已发布文件；不能产生新签名 | 覆盖（修复后挡住） |
| 本地环境（恶意软件、误操作、半途中断的同步） | 同上，且在消费者本机 | 覆盖 |
| 上游 registry | 删包、撤版本、改元数据（这是被测量的对象，不是攻击者） | 不适用 |
| 持有签名私钥的人 | 签任何东西，包括重签一个更小的历史 | **不覆盖**（需要外部见证） |
| 供应链攻击者（投毒包） | 让一个包从 pass 变成 fail | 不在本研究（我们测的是账本，不是扫描器） |

## 2. 实验一：伪造（期望全 BLOCK，实测全 BLOCK）

复现：`tests/test_store_head.py::TestForgery`（5 条）+ 既有 `test_bug102_signature_bypass.py`。

| # | 攻击 | 期望 | 实测 |
|---|---|---|---|
| F1 | 改顶层未签名副本的 verdict（BUG-102 原样） | BLOCK | BLOCK |
| F2 | 解码 envelope.payload、改 verdict、重新 base64 | BLOCK | BLOCK |
| F3 | 把另一个 bundle 的 payload+signature 移植过来 | BLOCK | BLOCK |
| F4 | 往 signatures 里加第二把签名 | BLOCK | BLOCK（expected exactly 1） |
| F5 | 换一把公钥去验 | BLOCK | BLOCK |
| F6 | 删掉 envelope、只留顶层副本 | BLOCK | BLOCK |
| F7 | 改 keyid | BLOCK | BLOCK |
| F8 | 翻转签名字节一位 | BLOCK | BLOCK |
| F9 | 不带公钥直接问（历史上会 ALLOW） | BLOCK | BLOCK（fail-closed） |

## 3. 实验二：回滚与遗漏（修复前全 ALLOW，修复后全 BLOCK）

复现：`tests/test_store_head.py::TestRollbackWithoutHead` 与 `TestRollbackWithHead`。
构造：同一组件两条记录，T1=pass、T2=fail；不修任何东西时 gate 正确 BLOCK。

| # | 攻击（都作用在 T2=fail 这条上） | 修复前 | 修复后 |
|---|---|---|---|
| R1 | 删除 T2 文件 | **ALLOW** | BLOCK |
| R2 | 把 T2 截断成半截 JSON | **ALLOW** | BLOCK |
| R3 | 删掉 T2 的 `envelope` 字段 | **ALLOW** | BLOCK |
| R4 | 把 T2 改名成 `.json`（不再是 `*.bundle.json`） | **ALLOW** | BLOCK |
| R5 | 在 head 已签后新增一条 bundle | — | BLOCK |
| R6 | 改一条**旧**记录的字节 | — | BLOCK |
| R7 | 用另一把密钥签 head | — | BLOCK（signature FAILED） |
| R8 | 改 head 里的 size | — | BLOCK |

**为什么 R1–R4 会 ALLOW**：`iter_bundles()` 对读不出来的文件是 `continue`，
`latest_attestation()` 于是只看见 T1。这是典型的 fail-open，而且它藏得很深——
每条剩余记录的签名都是真的，验签全部通过。

## 4. 真实 store 演练（不是构造的 fixture）

- store：`out/`，**13,009 条 bundle / 1,480 个组件**（2026-11-29 本机实测）
- 组件：`dsh-registry/aegis`，7 条记录
- 复制该组件的 7 条到临时 store，签 head：
  - 基线：`head=verified`，决策 BLOCK（最新记录是 pass-with-findings，默认策略不收）
  - 删掉最新一条：`head=failed`，
    理由 `store does not match the signed head: 6 record(s) on disk vs 7 in the head`
  - 用密钥持有者重签：`head=verified`，决策退回旧结论 → **边界确认**
- 签 head 的耗时：13,009 条 5.3 秒（含 33k 级别文件的 sha256 遍历）

## 5. 修复的设计（写进论文的方法段）

1. **叶子**：`leaf = H(relpath ‖ 0x00 ‖ H(file_bytes))`，按 relpath 排序。把文件名绑进去，
   所以改名也会改变根（只绑内容的话，改名不可见）。
2. **根**：复用 `canari.merkle` 的 RFC 6962 式 Merkle 树；空集合用 `H("")` 哨兵。
3. **头**：复用 append-only log 的签名头格式（`canari.logstore.sign_head`），`log_id=canari-store`，
   字段 `size/root/timestamp/prev`；`prev` 是上一版头 body 的 sha256，形成链。
4. **消费者**：`check_component()` 决策前先 `verify_head()`：签名、body 结构、重算 size+root
   三样全过才继续；任一失败直接 BLOCK，理由带"磁盘 N 条 vs 头里 M 条"。
5. **默认兼容**：没有 head 的旧 store 仍能查，但结果里多了 `store_head: "absent"`，
   CLI 会打印出来；`--require-head` / `require_head=True` 让调用方要求必须验头。
6. **发布**：扫描流水线在 `sync_dataset.py` 之前签 head，同步之后再对 `dataset/` 验一遍，
   保证"发布出去的副本"和"签过名的集合"一致——半途中断的发布会在这里失败。

## 6. 这些能直接写进论文的哪一段

- **Evaluation / Attack resistance**：§2 与 §3 的两张表就是现成的实验。
- **Design**：§5 的六条，配一句"per-record signatures do not protect the set"。
- **Limitations**：§0.4 的密钥持有者边界，以及"没有外部见证"。
- **Related work 对照**：TUF 用角色+快照元数据解决同类问题，Sigstore 用透明日志；
  我们的差别是"每条记录本身就是可离线验的 in-toto Statement"，头只负责集合完整性，
  所以消费者可以在完全离线、只有公钥的情况下做完两件事。

## 7. 还没做（不要写成已完成）

- **外部见证**：把 head 推给 witness（c2sp signed-note cosignature 的代码已有，
  但还没有第二个独立方在签），这是"密钥持有者也骗不了"的唯一办法。
- **跨机一致性**：两台机器各自拉一份 dataset，head 是否一致——需要至少一次真实双机对照。
- **与 TUF/Sigstore 的定量对比**：消费者代码行数、离线可用性、每次查询的额外请求数。
  现在只有定性描述，没有数字。
- **拒绝服务面**：head 校验要对全目录做哈希，33k 条时 5.3 秒；若消费者每次查询都验，
  延迟不可接受——需要缓存或增量校验，本次没做。
