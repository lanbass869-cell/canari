# 四个生态，两个根本没有字节级证据（2026-11-25 实测）

> 口径：dataset/attestations 全量 8,332 条，按 subject.registry 分组，
> "bound" = subject.artifact_sha256 是 64 位 hex 且非全零。

## 1. 结果

| registry | 记录数 | 绑定字节 | 未绑定 | 绑定率 |
|---|---|---|---|---|
| pypi | 3,943 | 3,943 | 0 | **100.0%** |
| npm | 1,664 | 1,646 | 18 | **98.9%** |
| dsh-registry | 2,067 | 0 | 2,067 | **0.0%** |
| mcp-registry | 658 | 0 | 658 | **0.0%** |

## 2. 这意味着什么

我们一直说"记录绑定到制品的 SHA-256"。数据说：**这只对 npm 和 PyPI 成立。**
dsh 和 MCP registry 的每一条记录都是元数据/端点级的，没有任何字节。

这不是我们偷懒——这两个生态本身不公开可哈希的制品（dsh 是市场索引，
MCP registry 是条目注册表）。所以在那两个生态里，**"clean" 从一开始就不可能是关于字节的判断**。

## 3. 一个具体的、很难反驳的例子

2026-11-11 我们记录了 4 个 dsh 插件"已不在市场索引里"（absent）。
到 2026-11-25 再看：

| 插件 | 11-09 | 11-11 | 11-25 |
|---|---|---|---|
| dsh-ai4scholar | pass-with-findings | **absent** | pass-with-findings |
| dsh-connect-trae | pass-with-findings | **absent** | pass-with-findings |
| dsh-ops | pass-with-findings | **absent** | pass-with-findings |
| dsh-llm-codex | pass-with-findings | **absent** | 仍 absent |

三个消失了又回来了。而它们的摘要**全是零**——我们无法判断回来的那个是不是同一份东西。

这就是"钉版本"在 dsh 上失效的完整链条：没有字节 → 无法比对 → 消失再出现这件事在数据里
只有名字，没有身份。

## 4. 对 receipt 的影响

#1404 的 receipt 里已经有 `scan_scope`（artifact_bytes / endpoint_only / metadata_only）。
加上我们新加的 `registry_immutability`，消费方第一次能同时知道两件事：

- **这条结论是关于字节的，还是只关于条目的？**（scan_scope）
- **就算关于字节，这个 registry 的字节能不能变？**（registry_immutability）

两者缺一，clean 都会被高估。现在两者都有了。

## 5. 为什么 MCP registry 是 0%：结构性原因，不是我们漏了

假设：MCP registry 的条目如果声明了它背后的 npm/PyPI 包，我们就能顺着包把字节接上。

实测（2026-11-25，抽样 60 个 ledger 里的 mcp-registry 名称，逐个查官方 registry API）：

| 项 | 数量 |
|---|---|
| 抽样 | 60 |
| 成功取到条目 | 59（1 个查询失败） |
| 声明 packages | 3 |
| 只声明 remotes（端点） | 56 |
| 能接上我们已有摘要的 | 0 |

结论：MCP registry 的绝大多数条目是远端端点声明，背后根本没有可哈希的制品。

所以 0% 不是覆盖不足，是那个生态里没有字节这个东西可绑。

推论：想通过顺着包接字节来提高 MCP registry 的绑定率，上限只有约 5%，实际为 0。这条路走不通，记下来避免以后再试。

## 6. 那么这两个生态的 clean 该怎么说

- 对 pypi / npm：clean 是关于这份字节的判断（绑定率 100% / 98.9%）
- 对 mcp-registry：clean 只能意味着这个条目当时存在且端点可达
- 对 dsh：clean 只能意味着这个插件当时在市场索引里

这三种 clean 完全不是一件事，而它们在同一个字段里写着同样的值。这正是 receipt 必须同时带 scan_scope 和 registry_immutability 的原因。

## 7. dsh 的 0% 其实是我们的覆盖缺口（2026-11-25 补测，推翻上文关于 dsh 的部分）

上文说 dsh 绑定率 0%，并把它归为"生态里没有字节可绑"。补测后要修正：

dsh 的市场索引 `https://cdn.dsh.so/market/index.json`（12.4 MB）里，每个插件带一个 `versions` 数组，
每个版本对象长这样：

```json
{"version": "2.9.0",
 "publishTimestamp": 1795426894,
 "source": {"type": "git",
            "url": "https://github.com/Ebony-Vinyl/dsh-our-free-model",
            "commit": "b8c029b85503e5de7783be76f801a98225ca6682"}}
```

**它带 git commit SHA——一个内容地址。**

实测（2026-11-25 全量 16,256 个插件）：

| 项 | 值 |
|---|---|
| 插件数 | 16,256 |
| 版本条目 | 16,256 |
| 带 40 位 hex commit | **9,088（55.9%）** |
| 同 plugin+version 出现多个 commit | 0（单次快照内不可能有，需跨日比较） |

结论修正：

- dsh **不是**"没有可哈希制品"，它有 commit 级的内容地址，只是我们没采。
- 我们的 dsh 记录因此是 0% 绑定，但那是我方缺口，不是生态性质。
- commit 绑定比字节绑定弱一档（commit 指向源码树，不等于发布产物字节），所以要在
  `scan_scope` 里作为独立等级表达，不能和 artifact_bytes 混为一谈。

## 8. 下一步（明确的工程改动）

1. `dsh_enumerate` 把 `source.commit` 带出来；
2. 写进 attestation 的 evidence（不改 subject schema，用 `dsh-so:commit=<sha>` 这样的引用串）；
3. 跨日比较同一 plugin+version 的 commit —— 这才是 dsh 版的"同版本换内容"检验。

## 9. 修复后的首次实测（2026-11-25 10:46 UTC 那次扫描）

修完两个 bug（versions 按列表读、闸门把 commit 当凭据）后，用修好的提交重跑了一次完整扫描，全绿。

| 指标 | 修复前 | 修复后 |
|---|---|---|
| dsh 记录数 | 2,067 | 2,549（新增 482 条） |
| 有版本号的 | 0 | **482** |
| 带 commit 的 | 0 | **119** |

即：新扫的 482 条 dsh 记录全部带上了版本号，其中 119 条（24.7%）拿到了 commit 级内容地址。

**一个还没解释的差**：市场索引全量口径是 9,088/16,256 = 55.9% 带 commit，
而我们跟踪的这批只有 24.7%。可能原因：我们跟踪的是历史扫描累计的名字集合，
不是随机样本（老名字更可能是纯 tarball 来源）；也可能是按名字匹配时命中了不同的条目。
这一条标记为**待查**，不写成结论。

## 10. 两个 bug 的教训（写给以后的自己）

1. **按字典读列表**，让 2,067 条记录的 version 变成空串。空值不会报错，只会让统计结论错得
   很平静——我们据此得出"dsh 不可绑定"，而真相是"我们没读到"。
2. **凭据闸门把 commit SHA 当秘密**。同一类误报在 BUG-97 已经发生过一次（Sigstore 身份），
   这次是从自由文本字段进来的。修法是给"带标签的内容地址"开一条窄路：
   `commit=` / `sha256=` / `digest=` 之类放过，裸露 hex 和 `token=<hex>` 仍然拦。

## 11. 24.7% 与 55.9% 的差，查清了（2026-11-25）

把 482 条有版本号的 dsh 记录逐个回查索引：

| 分类 | 条数 |
|---|---|
| 名字不在索引里 | 0 |
| 版本号与索引不一致 | 0 |
| 索引有 commit 且我们也记了 | 119 |
| 索引有 commit 但我们漏记 | 0 |
| 索引本身没有 commit | 363 |

1. 管线是对的：索引里有 commit 的 119 条，我们一条没漏。
2. 差来自样本不同：跟踪的 482 个插件里 git 来源只占 24.7%，全量索引 16,256 条是 55.9%。

跟踪集来自历史扫描累计的名字，不是随机抽样。报 dsh 的 commit 覆盖率必须写清分母。
