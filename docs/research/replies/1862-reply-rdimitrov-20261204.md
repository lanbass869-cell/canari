# 回复 registry #1862（rdimitrov 的上线总结）

> 状态：**已发出** 2026-12-04 10:30:52（北京时间）。链接：https://github.com/modelcontextprotocol/registry/issues/1862#issuecomment-7399023892（该 issue 评论数 4 → 5，正文与下方稿子逐字一致，textarea 提交后已清空）。发送通道：Edge Bridge（GitHub API 无可用凭证：PAT 401、MCP 401、core 限额 0）。
> 目标：https://github.com/modelcontextprotocol/registry/issues/1862

---

Thank you for the summary, and for crediting the audit — the daily existence sweep across npm / PyPI / NuGet / crates.io, and the deliberate split between `version-absent` and whole-package takedown, are exactly the shape the data was pointing at. That is the outcome we were after, and it is now enforced in production by your code.

Two things, one factual and one ask.

**Factual:** the summary lists #1868 alongside #1895 / #1902 as shipped. #1868 is ours and is **still open and unmerged** — `merged_at` is null on it, and on #1861, #1869 and #1872 as well. What closed that failure mode in production was your own #1895 / #1902. Flagging it so nobody later assumes the tombstone-handling gap was fixed by a PR that has not landed.

**Ask:** #1868 and #1869 both went through a real review from @JosephDoUrden, and every point raised was addressed:

- **#1868** — they found that the tombstone GET decoded the whole packument (~97 MB on a package with many versions). Fixed in `edd8050` with the `io.LimitReader(resp.Body, 1<<20)` cap suggested in the review, matching `confirmMissingPackage`; the verdict on the rest was "Looks good otherwise."
- **#1869** — they asked for the comment at `http.go:290` to be reworded, since a timeout mid-body already surfaces as a read error rather than `""`, and noted the CI flake was the test handler returning on `r.Context().Done()`, fixed on main in #1865. Both done in `f6b4940`. The verdict: **"Otherwise LGTM."**

So #1869 has "Otherwise LGTM" from the reviewer and a clean local `go test -race` (63/63 in the auth package, OIDC skipped, run by the reviewer), and #1868 has its only change request implemented — and both have sat unmerged since late November. If #1895 / #1902 already cover #1868's ground, tell us and we will close ours with a pointer to yours, so the tombstone case is not reported twice against an already-fixed tree. If they do not, we would like #1869 looked at: it guards a fail-open path where an empty HTTP key body is accepted as a successfully fetched key.

To be precise about the review state: both reviews came in as COMMENTED, not as formal approvals, and neither was revisited after `edd8050` / `f6b4940` landed. That is the missing step, not the code.

No action needed on the audit itself — it landed. This is only about four open PRs that are one decision away from either merging or being closed honestly.