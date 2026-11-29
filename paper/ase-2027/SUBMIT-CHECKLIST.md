# 投稿 checklist（ASE 2027）

> 目标：从现在到按下 submit 之间的每一步，**每步都有判据**。
> 能自动化的都在 `scripts/preflight_submit.py`（8 项）；这份文件只负责需要人判断的部分。
> 截止（2026-11-29 实取）：摘要 2027-03-04，全文 2027-03-10。

## A. 需要人定的五件事（脚本管不了）

| # | 事项 | 现状 | 判据 |
|---|---|---|---|
| A1 | 截止与页数规则 | 摘要 3-04 / 全文 3-10；10 页正文 + 2 页参考文献 | 投稿前一周再打开 CFP 核一次，不靠记忆 |
| A2 | 匿名政策 | 双匿名；允许 arXiv 预印本，但**不得写明投给 ASE** | 正文、artifact、PDF 元数据三处都无作者痕迹 |
| A3 | IEEE 生成式 AI 政策 | 未声明 | 投稿表里如实勾选/填写 AI 使用范围 |
| A4 | 作者名单与顺序 | 单人 | 与 CMT 账号一致 |
| A5 | 是否同时投 SCORED 2027 | 未定 | 若投 workshop，会议稿需与其内容区分，且遵守双重投稿规则 |

## B. 机械项（一条命令）

```
python scripts/preflight_submit.py        # 8 项，含 artifact 自审
python scripts/ae_selfcheck.py            # 10 项 artifact 细则
git status --porcelain                    # 应为空或仅本清单
```

今天实跑：preflight **8/8**，ae_selfcheck **10/10**。

八项分别是：编译 / 页数预算 / 未解析引用 / 语料数字仍成立 / 图可重生成 /
正文无身份 token / artifact 自审 / 书目闭合。

## C. 投稿当天（按顺序，别跳）

1. **重跑 preflight**。数据每天在变，昨天的"数字仍成立"今天可能不成立；
   如果 FAIL，先改论文再谈投稿。
2. **构建 artifact 并上传**
   ```
   python scripts/build_artifact.py          # 产出 artifact/canari-artifact.zip (~24 MB)
   python scripts/ae_selfcheck.py            # 再确认 10/10
   ```
   上传到匿名托管，拿到链接。**链接有时效**，别提前几天做。
3. **回填链接**：把匿名链接写进 Data Availability（或投稿表的 artifact 字段），再编译一次。
4. **填表**：标题、摘要纯文本、topics、conflicts。摘要纯文本要注意 `\texttt{}` 与数学符号会被原样带过去。
5. **上传 PDF 并检查**：页数、字体嵌入、`??` 为 0、PDF 元数据无作者名
   （实测现在只有 Creator/Producer/CreationDate，干净）。
6. **提交后**：保存确认邮件；`git tag ase2027-submitted`；把提交的 PDF 单独存档一份。

## D. 最容易漏的五处

1. **PDF 元数据**里的作者字段——现在没有，但每次改导言区都要复查。
2. **图里**的仓库 URL 或账号——图由脚本生成，改脚本时要一并扫。
3. **致谢段**——匿名期内不能出现。
4. **自引写法**——必须第三人称，不能写"我们之前的工作"。
5. **artifact 里的 .git**——构建脚本已排除，但换打包方式时要重新确认。

## E. 已知未完成（写在这里，别假装没有）

| 项 | 影响 | 谁来做 |
|---|---|---|
| 母语润色 | 语言分会扣，但不是 desk reject 的理由 | 需真人或付费服务 |
| Dockerfile | artifact 的 Reusable 等级会低一档 | 需要一台有 docker 的机器验证后再写 |
| 匿名托管链接 | 没有它就不能声称 artifact 可用 | 投稿前一两天 |
| ASE 的 AE 具体条目 | 现在按 ACM badging 代理 | 等页面公开后替换 |
