# 见证（witness）现状：从"没人签"到"3 个独立见证者已签"（2026-11-29）

> 上一版这份文档的结论是"我们被列进去了，但 11 天零 cosignature"。
> 半天之后结论变了：**3 个独立见证者对我们的 checkpoint 签了名，且每一条都用预先钉住的
> witness 公钥验证通过**。原因不是别人不理我们，是我们少走了一步。

## 0. 结论

1. **根因找到了：c2sp tlog-witness 是"日志推给见证者"，不是见证者来拉。**
   被列进 log list 只代表"见证者认你的公钥"；不主动调用 `<witness>/add-checkpoint`，
   就永远不会有人签。我们之前理解的"发邮件申请 → 等它来签"是错的。
2. **第一次调用后几分钟内拿到 3 个 cosignature**：`wit26n0.testing.archive.rip`、
   `witness1.smartit.nu/witness1`、`remora.n621.de`。三条都用各自公布的 vkey 验过，
   `witnesses_verified: 3`。
3. **它们签的东西现在覆盖 bundle 集合**：checkpoint(size=68) → log 条目 67（store-head,
   34,632 条 / root `556f9368…`）→ store head → bundle。之前见证者就算签了也覆盖不到这一层。
4. **仍然要说清的边界**：这三位都在 testing / staging 名单里，Witness Network 的**生产列表
   目前是 "Not available yet"**。所以准确说法是"被三个独立测试见证者见证"，
   不是"生产级见证"。而且只要见证者数量少、彼此可关联，"串通"就仍然可能。
5. 论文里现在可以写的一句话：
   > checkpoints are cosigned by three independent witnesses, each verified offline
   > against a key pinned before the request was made
   —— 但紧接着必须写明这只是 testing 网络，且生产网络尚不存在。

## 1. 现在的状态（可复现）

| 项 | 值 | 怎么核 |
|---|---|---|
| origin | `github.com/lanbass869-cell/canari/log` | `docs/log/checkpoint.txt` 第 1 行 |
| checkpoint | size 68 / root `1850a78d…` | 同上 |
| 签名线 | 4 条 = 我们 1 + 见证者 3 | `python scripts/check_checkpoint.py` |
| 见证者验签 | 3/3 通过（钉住的 vkey） | 同上，`witnesses_verified: 3` |
| 见证者名单 | `docs/log/witnesses.json`（名字 + 提交 URL + vkey） | 文件本身 |
| 推送状态 | `docs/log/witness-state.json`（每个见证者最后签到的 size） | 文件本身 |
| log 中的 store-head | seq 67，34,632 条，root `556f9368…` | `docs/log/log.jsonl` 末行 |
| 被列表收录 | testing，`qpd 1` | witness-network 仓库 `lists/testing/log-list.1` |

## 2. 协议跑通的样子（这就是论文里那张时序图的素材）

```
POST https://<witness>/add-checkpoint
old 0
                      ← 空行；有历史时这里是 old <P> 加若干 base64 一致性证明行
<origin>
<size>
<base64 root>

— <origin> <我们的签名>
```

见证者回一行 `— <witness 名> <8 字节时间 || 64 字节 Ed25519>`，即 cosignature/v1。
我们做的三件事，缺一条这条线就是假的：

1. **推送前先钉住对方的 vkey**（写在 `witnesses.json`），不是收到什么信什么；
2. **收到后立刻验签**：`verify_cosignature(text, line, verifier)`，不过就不写进 checkpoint；
3. **每天重发时带一致性证明**：`old <上次它签过的 size>` + `prove_consistency` 的证明，
   这才是 append-only 的证据；不带证明的"我又长大了"没有任何说服力。

## 3. 今天改了什么

| 文件 | 作用 |
|---|---|
| `scripts/push_checkpoint.py` | 按 c2sp tlog-witness 推送；自动读 `witness-state.json` 决定 `old`；验签后才落盘；幂等（同名同 key 不重复写） |
| `scripts/check_checkpoint.py` | 从"数条数"升级为"逐条对钉住的 vkey 验签"，输出 `witnesses_verified` |
| `scripts/publish_log.py` | 重新发布时**保留仍然有效的 cosignature**（文本没变就仍然有效；size 变了就丢弃，交给当天重新收集） |
| `docs/log/witnesses.json` | 5 个见证者的 URL + vkey（其中 3 个已回签） |
| `docs/log/witness-state.json` | 每个见证者最后签到的 size，决定下次 `old` |
| `.github/workflows/append-only-log.yml` | 发布后推送、再校验；见证者挂掉不让整个发布失败（`continue-on-error`） |

## 4. 一个必须记住的口径

`publish_log.py` 重建成 checkpoint 时只写我们自己的签名。如果没有 §3 里的合并逻辑，
**每天一发布就会把见证者的签名全部抹掉**，然后"我们被见证了吗"这个问题会永远答错。
这也是为什么"验签 + 保留"必须写在代码里，而不是写在文档里。

## 5. 还没做

1. **生产级见证**：Witness Network 生产列表尚未开放；现在三位都是 testing/staging。
2. **更多互不相关的见证者**：3 个里至少 2 个是个人测试实例，相关性未知；
   要抗串通，需要不同机构、不同法律辖区。
3. **见证者状态冲突处理**：如果某天它返回 409（它的状态比我们新），脚本目前只报告不处理；
   正确做法是拉它的 checkpoint、证明一致性后再推。
4. **consistency proof 的对外接口**：证明现在是脚本内部算的，没有做成
   `GET /proof?from=P&to=N` 这样的公开端点，第三方 monitor 没法自己核。
