# Artifact evaluation: self-audit against ACM badging (2026-11-29)

> ASE 2027 的 artifact 评审页面目前是 access-restricted（2026-11-29 实取，需要登录），
> 所以这份清单按 **ACM artifact badging（Available / Functional / Reusable）** 组织，
> 等 ASE 自己的标准公布后再照抄替换。每条都写"证据在哪、怎么复现"，不写"应该没问题"。

自动复核：`python scripts/ae_selfcheck.py` —— 10 项，全过的输出在 §4。

## 1. Available

| 要求 | 我们的证据 | 状态 |
|---|---|---|
| 制品有稳定位置 | `artifact/canari-artifact.zip`，由 `scripts/build_artifact.py` 一条命令构建 | 本地有 |
| 有许可证 | Apache-2.0（`code/LICENSE`，与数据集 CC-BY-4.0 分开） | ✅ |
| 匿名可访问链接 | 还没上传到匿名托管 | ❌ **待做，投稿前** |
| 存档完整性 | `MANIFEST.sha256`（71 个文件），构建时必然重新生成 | ✅ |

**已知取舍**：日志目录（checkpoint + 见证者签名）**不在 artifact 里**。origin 行是签名覆盖的字节，
改写即失效、原样即暴露账号。这条写在 artifact 的 README 和 REDACTION.md 里，
不藏。代价是评审无法复现"三个见证者 cosign"那一条，只能等 camera-ready。

## 2. Functional

| 要求 | 判据 | 结果（2026-11-29 实跑） |
|---|---|---|
| 能解压、能读 | zip 打开，71 个文件逐个对摘要 | PASS |
| 语料可还原 | `unpack.py` → 34,632 条 | PASS |
| 论文数字可复现 | `paper_stats.py` → 34,632 / 4,605 / 63.7% | PASS |
| 核心机制可运行 | `canari-gate` → `store_head=verified` | PASS |
| 对抗测试可运行 | `pytest tests/test_store_head.py tests/test_witness.py` → 23 passed | PASS |
| 图可重新生成 | `make_figures.py` → 两个面板的 PDF | PASS |
| 成本可测量 | `measure_verifier_cost.py` → 0.154 ms/record（本机） | PASS |

**环境要求**（必须写清，否则评审会卡）：一次 `pip install -r requirements.txt`
（in-toto、securesystemslib、jsonschema，约 2 MB）。之后所有命令都不联网。
`pip install -e .` 在无 build 后端的环境里会失败，所以 README 用的是 requirements.txt 而不是 -e。

## 3. Reusable

| 要求 | 现状 | 差距 |
|---|---|---|
| 代码结构清晰 | `code/canari`（库）+ `code/scripts`（复现脚本）+ `code/tests` | — |
| 不依赖作者机器 | 绝对路径由泄漏扫描强制拦截 | — |
| 有容器/环境锁定 | **没有 Dockerfile，只有 requirements.txt** | 中 |
| 有扩展点文档 | README 说明每个脚本做什么；没有贡献指南 | 低 |

容器这条是真实缺口：评审机器上 Python 3.13，我们用 3.13 测过，但 3.9 以下大概率挂
（类型语法）。要补就补一个 `Dockerfile`（python:3.12-slim + pip install -r），
不需要联网跑测试。

## 4. 自检输出（`scripts/ae_selfcheck.py`，今日实跑）

```
A1 archive opens                       PASS  73 entries, 25.0 MB
A2 manifest verifies                   PASS  71 files match their digests
F1 corpus unpacks                      PASS  extracted 34632 records
F2 paper_stats reproduces              PASS  34632 records / 4605 components
F3 gate + set head                     PASS  gate: ALLOW (policy=default, store_head=verified)
F4 adversarial tests                   PASS  23 passed
F5 figure regenerates                  PASS  both panels, from the corpus
F6 cost measurement                    PASS  0.154 ms/record
R1 no identity tokens in text          PASS  none
R2 library imports standalone          PASS  ...
10/10 checks passed
```

这套检查进 CI 是有意义的：任何一条挂，说明 artifact 已经不能支撑论文的主张，
不该投出去。

## 5. 投稿前必须做的三件

1. **上传到匿名托管**并拿到链接（anonymous.4open.science 之类）；链接有时效，投稿前一两天做。
2. **补 Dockerfile**，让"评审不用配环境"成立。
3. **等 ASE 的 AE 页面公开后**，把这份清单换成它的原文条目逐条对照——现在这份是代理标准。
