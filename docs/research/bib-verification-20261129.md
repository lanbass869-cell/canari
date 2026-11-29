# 参考文献逐条核实（2026-11-29）

> 规则：论文里每一条引用都必须能打开、标题与作者对得上。不能凭记忆写。
> 核实手段：arXiv API（`export.arxiv.org/api/query?id_list=...`）取元数据；RFC 取
> `rfc-editor.org/rfc/rfcNNNN.txt` 的正文头；规范取官方站点。

## 1. arXiv 条目（12 条，逐条比对标题/作者/年份）

| id | 标题（API 返回） | 首作者 | 年 |
|---|---|---|---|
| 2609.14119 | Same Name, Different Server: A Security Census of Silent Drift in the MCP Ecosystem | O. Kraishan | 2026 |
| 2401.14635 | Signing in Four Public Software Package Registries: Quantity, Quality, and Influencing Factors | T. R. Schorlemmer | 2024 |
| 2606.22593 | A Difference Without a Distinction: A Measurement Study of Release Trust Evidence in Package Registries | I. Santos-Grueiro | 2026 |
| 2112.10165 | What are Weak Links in the npm Supply Chain? | N. Zahan | 2021 |
| 1901.04217 | On the Diversity of Software Package Popularity Metrics: An Empirical Study of npm | A. Zerouali | 2019 |
| 2605.03309 | Cryptographic Registry Provenance: Structural Defense Against Dependency Confusion in AI Package Ecosystems | A. L. McCann | 2026 |
| 2609.08810 | Measuring the Security of the Evolving Software Supply Chain: a Research Agenda | S. M. Ourari | 2026 |
| 2608.18180 | Reproducibility is Not Enough: Artifact Verifiability in Decentralized-Build Package Ecosystems | O. Solarin | 2026 |
| 2005.09535 | Backstabber's Knife Collection: A Review of Open Source Software Supply Chain Attacks | M. Ohm | 2020 |
| 2204.04008 | Taxonomy of Attacks on Open-Source Software Supply Chains | P. Ladisa | 2022 |
| 2609.02690 | ACLE-MCP: Attested Capability Leases for Execution-Time Trust in Remote LLM Tool Use | Z. Ding | 2026 |
| 2610.08771 | Mission-Aware Attestation Envelopes for Time-Critical Autonomous Action: A Hardware-in-the-Loop V2I Study | D. Nikou | 2026 |

注：`2204.04008` 的正式标题没有 `SoK:` 前缀（API 原文如此），论文里按原文写。
`2605.03309` 与 `2610.08771` 都带副标题，论文里保留。

## 2. 标准与规范（逐条打开过）

| 条目 | 核实方式 | 结果 |
|---|---|---|
| TUF v1.0.31 | theupdateframework.io 规范页 | 版本号与年份一致 |
| RFC 6962 Certificate Transparency | rfc-editor.org 正文头 | Laurie / Langley / Kasper，Experimental |
| RFC 9334 RATS Architecture | rfc-editor.org 正文头 | Birkholz / Thaler，Informational |
| C2SP DSSE | c2sp.org/dsse | 页面存在 |
| C2SP tlog-witness v1.1.0 | c2sp.org/tlog-witness | 页面存在，版本号与日期 2026-10-07 一致 |
| SLSA v1.0 | slsa.dev/spec/v1.0 | 页面存在 |
| GUAC | guac.sh | 站点在线 |
| SPDX 3.0 / CycloneDX 1.6 | 各自规范站 | 版本号与年份一致 |
| Go sumdb / transparent logs | research.swtch.com/tlog | 文章存在 |

## 3. 这次核出并修掉的问题

- 初稿 Related work 里引了 `mccann2026provenance`、`ourari2026agenda`、
  `solarin2026verifiability` 三条，但**书目里没有对应条目**——编译时产生了未解析引用。
  已补三条 `\bibitem`，现在 22 条引用 / 22 条书目，双向零差集。
- `spdx` 与 `cyclonedx` 原本在书目里但正文没引（旧版 SBOM 段落被重写时丢了），
  现在补进 §9.1 的一句话里，避免"书目堆条目"的观感。

## 4. 自查命令

```
python - <<'PY'
import io, re
s = io.open("paper/ase-2027/main.tex", encoding="utf-8").read()
cites = {k.strip() for m in re.finditer(r"\\cite\{([^}]+)\}", s) for k in m.group(1).split(",")}
bibs = set(re.findall(r"\\bibitem\{([^}]+)\}", s))
print(len(cites), len(bibs), sorted(cites - bibs), sorted(bibs - cites))
PY
```

输出应为 `22 22 [] []`。
