# JOSS 投稿作业包（2026-11-25 实测落定）

> 目的：把 JOSS 投稿从"到时候再研究"变成"到时候照着填"。所有字段值都是实取页面确认的，
> 不是凭记忆写的。**现在不能投**，原因见第 1 节。

## 1. 为什么现在不能投（硬事实）

JOSS 2026 版预审四条 Must-meet（joss.readthedocs.io/en/latest/submitting.html，2026-11-25 实取）：

| 门槛 | 我们 | 状态 |
|---|---|---|
| 仓库公开 > 6 个月且持续开发 | created 2026-11-08 | 到 **2027-05-08** 才满 |
| 已证实的科研影响（"aspirational ... not sufficient"） | WARDEN PR #15 已合并（第一条真证据），0 引用 | 有一条，不够 |
| 良好开源实践 | CI/测试/文档/CHANGELOG/CONTRIBUTING 都有，无外部 issue | 接近 |
| 迭代式开发 | 317+ commits 集中在两周 | 时间会自证 |

结论：**最早提交日 2027-05-08**。

## 2. 账号（已完成）

- ORCID iD：`0009-0006-0462-0348`（Zijie Wang，lanbass869@gmail.com，邮箱已验证）
- JOSS 登录链：`https://joss.theoj.org/` 首页 `Log in with ORCID`（**POST /auth/orcid**，
  直接 GET 会 404）-> ORCID OAuth 授权页点 `Authorize access`
- JOSS 个人资料已填：email = lanbass869@gmail.com，GitHub = lanbass869-cell（页面回显 "Profile updated"）
- 未填机构：学校信息未知，宁缺勿编；以后可在 ORCID 里补 Employment

## 3. 投稿表单字段（2026-11-25 实取 field name）

入口：`https://joss.theoj.org/papers/new`（登录后可见）

| 字段 name | 类型 | 准备填的值 |
|---|---|---|
| `paper[title]` | text | Canari: signed, offline-verifiable evidence for AI agent components |
| `paper[repository_url]` | text | https://github.com/lanbass869-cell/canari |
| `paper[git_branch]` | text | `main`（只填分支名，不填路径） |
| `paper[software_version]` | text | 提交当天的最新 tag（当前 0.1.7） |
| `paper[submission_kind]` | select | New submission |
| `paper[suggested_subject]` | text | software engineering / security（按当年下拉实际可选项填） |
| `paper[body]` | textarea | 给编辑的话，见第 5 节草稿 |
| `author-check` | checkbox | 勾：我是主要作者 |
| `paper-check` | checkbox | 勾：已按 JOSS 格式写好 paper.md |
| `coc-check` | checkbox | 勾：遵守行为准则 |

## 4. 提交时正文必须已经在仓库里

JOSS 要求 `paper.md` + `paper.bib` 与代码同仓（我们已满足，在仓库根目录）：

- `paper.md`：1,199 词（要求 750-1750），五节齐全，作者 Zijie Wang / ORCID 0009-0006-0462-0348
- `paper.bib`：8 条，全部被引用、无未使用条目
- 归档：Zenodo DOI `10.5281/zenodo.24494977`（tag v0.1.7 源码包）
  - 注意：JOSS 流程是 accept 时才要求"该 tag 的 DOI"，投稿阶段不是硬门槛；我们已经提前具备。

## 5. 给编辑的话（草稿，投前按当时状态改数字）

> Canari is a verification ledger for AI agent components: it records what was
> observed about a component (MCP server, skill, plugin), signs the record with
> Ed25519 in a DSSE/in-toto envelope, and lets anyone verify it offline with a
> published key. Records bind to the artifact's SHA-256, expire, and are
> superseded rather than overwritten.
>
> The submission is an artifact/software paper, not a new algorithm: the research
> contribution is the verifiable substrate - 6,958 signed records across four
> registries, plus 92/92 conformance vectors for the published
> `mcp-tool-set-digest/1` specification.
>
> External use: the WARDEN MCP firewall merged an adapter that consumes a Canari
> record (upstream PR #15, merged by its maintainer), with that maintainer's own
> 37-test suite running in their CI on Node 20/22/24.
>
> Archived at Zenodo: 10.5281/zenodo.24494977.

## 6. 投前 30 天检查清单

1. `python scripts/quality_gate.py` 全绿；
2. 仓库满 6 个月（2027-05-08 之后），且这半年有**分散**的 commit（不是一次性爆发）；
3. 至少一条引用/采用证据更新到 paper.md 的 Research impact 段（WARDEN 之外最好再加一个消费者）；
4. 打新 tag + 发 GitHub release，Zenodo 同步新版本 DOI，更新到投稿说明里；
5. `paper.md` 词数复查在 750-1750；
6. 确认 `paper.md` front matter 的 orcid 与 JOSS 账号一致。
