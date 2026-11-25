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
