# 验证器对比：TUF / Sigstore / Canari（2026-11-29 实测）

> 目的：审稿人一定会问"这跟 TUF、Sigstore 比好在哪"。这份文档只做一件事：
> 把能测的测出来，把测不了的说清楚，不把三个解决不同问题的东西硬拉成一条排行榜。
> 环境：本机 Windows、Python 3.13.14、`E:\Temp\tbdig\_venv_pr_a`、warm cache、单次串行。

## 0. 结论

1. **三者不是替代关系。** TUF 保证"你拿到的更新是仓库想给你的最新一版"；Sigstore 保证
   "这个制品是谁签的、且签名进过公开日志"；Canari 保证"关于这个制品的**结论**是谁下的、
   依据是什么、以及你手上这条是不是最新的"。一句话：
   **TUF 管通道，Sigstore 管签名人，Canari 管结论与新鲜度。**
2. **离线验证都能做，代价不同**：Canari 一条记录 5.3 KB、验一条 **0.19–0.22 ms**、只要一个 133 B 公钥、
   不需要刷新；TUF 要一套元数据（34,632 个制品 → **4.30 MB**），离线验一次 **158 ms**，
   但那是每次刷新付一次、之后每个制品摊销为 0；Sigstore 一个制品 6.1 KB bundle +
   8.2 KB trust root，**本次没能测出验签耗时**（见 §4，失败原因是证书链，不是签名）。
3. **依赖面差别很大**：`canari-mcp` 直接依赖 2 个（jsonschema、in-toto）；
   `tuf` 2 个（securesystemslib、urllib3）；`sigstore` **13 个，且其中一个就是 tuf**——
   它用 TUF 分发自己的信任根。所以"用 Sigstore 就不用 TUF"是错的。
4. **别宣称 superset**：TUF 的仓库级回滚/冻结防护、Sigstore 的公开可审计性与身份绑定，
   我们都没有。我们有的是"结论级、离线、逐条、带证据指针"，这是三者里只有我们做的。

## 1. 一组硬数字

| 指标 | Canari | TUF 7.0.1 | Sigstore 4.5.1 |
|---|---|---|---|
| 单制品证据体积 | **5,288 B**（中位数，n=34,632） | 元数据均摊：n=1 时 2.3 KB；n=34,632 时 4.30 MB | **6,060 B** bundle（制品 109 B）+ trust root 8,249 B |
| 离线验一条的耗时 | **0.215 ms**（中位数；200 条 × 5 轮，区间 0.193–0.220） | 一次性 156.7 ms / 34,632 条（≈0.005 ms 摊销） | **未测到**（§4） |
| 需要联网刷新？ | 否（记录内含 `expires_at`） | 是（timestamp/snapshot 决定新鲜度） | 否（bundle 自带证书链、SCT、inclusion proof） |
| 信任锚 | 公钥 133 B | root.json 982 B（自建） | trusted_root.json 8,249 B + signing_config 1,703 B |
| 直接依赖数 | 2（jsonschema、in-toto） | 2（securesystemslib、urllib3） | **13**（含 tuf、pydantic、pyjwt、rfc3161-client…） |
| 验证路径代码量（物理行） | 1,307（signing 623 / schema 170 / store_head 134 / verify_offline 380） | 1,527（metadata 418 / updater 580 / trusted_metadata_set 529） | verifier.py 671（包内共 30 个 py 文件） |

复现：`python scripts/measure_verifier_cost.py --store dataset --n 200`（输出 JSON，含两张表的原始数）。

数字口径：
- Canari 体积与耗时用 `dataset/attestations` 真实数据；耗时是 DSSE 验签本身，不含读文件。
- TUF 用 python-tuf 7.0.1 的 API 现场构造四角色仓库（root/targets/snapshot/timestamp，Ed25519 单签），
  产物是 `to_bytes()` 的真实字节；验签包含三处 `verify_delegate` + 两处 sha256 链校验 + 过期检查。
- Sigstore 的 bundle/trust root 字节数取自官方测试资产与本机安装包，不是估算。

## 2. TUF 的规模曲线（实测，单角色 Ed25519）

| 制品数 | root | targets | snapshot | timestamp | 合计 | 离线验一次 |
|---|---|---|---|---|---|---|
| 1 | 982 B | — | — | — | 2,385 B | 2.6 ms |
| 1,000 | 982 B | — | — | — | 129,261 B | 4.4 ms |
| 34,632 | 982 B | — | — | — | 4,400,526 B | 156.7 ms |

（分角色字节数见脚本输出；这里只报合计，因为 root 之外三份的大小随实现细节浮动，合计才是消费者要付的。）

读法很重要：targets 元数据随制品数线性增长，但**每次刷新只验一次**，之后查任意制品是 O(1)。
Canari 反过来——没有全局元数据要刷新，但**每条结论都要单独验一次**（0.19 ms）。
所以"谁更快"取决于查询模式：一次验完查一万个 → TUF 赢；只查一条、且不能联网 → Canari 赢。

## 3. 三者保护的东西不一样（写论文必须这么说）

| 攻击 | TUF | Sigstore | Canari |
|---|---|---|---|
| 仓库被入侵后发旧的元数据（回滚） | 挡（版本单调） | 部分（透明日志可查） | **本次才补上**（签名 head，2026-11-29） |
| 冻结攻击（不再更新） | 挡（timestamp 过期） | 不适用 | 只有 `expires_at`，**挡不住"合法但不更新"** |
| 混搭攻击（旧 targets + 新 snapshot） | 挡（哈希链） | 不适用 | 挡（head 的 size+root 一起比） |
| 中间人替换制品 | 挡（targets 里有摘要） | 挡（签名绑定制品） | 挡（记录绑定 `artifact_sha256`） |
| 伪造"这条是干净的"结论 | 不涉及（TUF 不表达结论） | 不涉及 | 挡（DSSE + fail-closed） |
| 删除最新结论、让你读旧的 | 不涉及 | 不涉及 | 挡（head，2026-11-29 修复） |
| 谁签的、身份是否可信 | 角色密钥（离线分发） | **强项**（OIDC 身份 + Fulcio） | 弱（单一操作者密钥，无身份绑定） |
| 公开可审计（第三方能看到你签过什么） | 否 | **强项**（Rekor） | 弱（head 还没推给 witness） |

一句话总结这张表：**我们的强项是"结论 + 集合完整性 + 完全离线"，弱项是"身份"和"公开见证"**，
而这两项恰好是 Sigstore 的强项——所以最合理的说法是互补，不是取代。

## 4. 一次诚实的失败：Sigstore 的离线验收没做成

用 sigstore-python 官方测试资产 `test/assets/bundle.txt.sigstore`（6,060 B，制品 109 B）
配合本机 `sigstore 4.5.1` 自带的生产 trust root 做离线验签，命令：

```
python -m sigstore verify identity --bundle bundle.txt.sigstore \
  --cert-identity nobody@example.com --cert-oidc-issuer https://accounts.google.com bundle.txt
```

结果（约 2.0 秒后失败）：

```
failed to build timestamp certificate chain: validation failed:
candidates exhausted: signature does not match
```

失败在 **时间戳证书链**，不在制品签名——测试资产的时间戳证书不在随包发布的 trust root 里
（或已过期）。因此本报告**不给 Sigstore 的验签耗时数字**：给一个"跑失败用了 2 秒"当性能数据
是误导。要补这个数字，需要一份在生产实例上真实签发的 bundle，这需要一次联网签发。

## 5. 这组数字能怎么用（以及不能怎么用）

可以用：
- 在 Evaluation 里放 §1 与 §2 两张表，说明"结论级证据的单价约 5.3 KB / 0.19 ms"；
- 在 Related work 里用 §3 说明"我们与 TUF/Sigstore 解决的是不同层的问题"；
- 在 Limitations 里用 §1 依赖数说明"我们的验证路径依赖更少，但功能也更窄"。

不能用来：
- 不能说"比 TUF 快"——TUF 摊销后接近 0，我们的 0.19 ms 是每条都付；
- 不能说"比 Sigstore 安全"——我们既没有身份绑定也没有公开见证，这两项我们明显更弱；
- 不能把 LOC 当质量指标——行数多不等于不安全，只说明审阅面大小。

## 6. 还没做（下次要补的）

1. **Sigstore 真实 bundle 的离线验签耗时**：需要一次生产签发（或找到未过期的公开 bundle），
   然后把 6.1 KB / 8.2 KB 这两档也给出毫秒数。
2. **TUF 多角色/委托/一致快照**的真实仓库（我们用单角色 Ed25519 简化过），
   真实 TUF 部署通常还有 delegations 与 consistent snapshot，元数据会更大。
3. **同一查询模式的端到端对比**：消费者只问"这个包现在能不能装"这一件事，
   三家各写一条最短路径，比代码行数与依赖数——目前只比了库的大小。
4. **witness**：把 head 推给 c2sp signed-note 见证者，才能补上"密钥持有者也能骗你"这个洞；
   `canari/checkpoint.py` 的格式已经对齐，缺的是第二个独立签名方。
