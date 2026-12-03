# 上游发帖草稿（2026-11-30）
## 更正（2026-12-03）

本文记录的是**当时发出去的原文**，所以下面的草稿正文一律照抄保留、不改写。
但其中两处关于扫描节奏/规模的表述经复核是错的，已在上游各自追加更正评论：

- **#1783**：`daily for three weeks` / `2,116 records over 468 servers` → 实测 **2,315 条 bundle / 471 个 server**，且该窗口只有 10 个扫描日（11 天空洞 11-11→11-23、1 天空洞 11-23→11-25）。已更正 `issuecomment-7379486538`。
- **#1404**：`a signed daily scanner over four registries for three weeks` → 发评论当时全库口径是 **13 个扫描日 / 23 天窗口**（9 天空洞 11-13→11-23、1 天空洞 11-23→11-25），11-25 起才连续。已更正 `issuecomment-7379699719`。

仍然成立、逐条重推过的：`0% 带真实 artifact digest`，以及 `4,247 / 872 / 872-of-872 / 22,056 / 1,819` 这组判定与归因数字（它们是"已存在记录"的性质，不依赖覆盖天数；扫描日更少只会让 872 更保守）。

---

**已全部发布，见各节标题下的链接。** 保留原文以便对照实际发出内容。

---

## 1. DataDog/guarddog issue — import fails on non-UTF-8 locale

**Title:** guarddog 2.10.0 fails to import on Windows with a non-UTF-8 locale (rules YAML opened without encoding)

**Body:**

```
Environment: Windows 11, Python 3.13.14, guarddog 2.10.0 (pip), system locale zh-CN (GBK)

guarddog cannot start at all on a Windows machine whose default encoding is not
UTF-8. The failure is at import time, before any scanning happens:

  File "...guarddoganalyzersourcecode__init__.py", line 79, in <module>
    data = yaml.load(fd, Loader=SafeLoader)
UnicodeDecodeError: 'gbk' codec can't decode byte 0xab in position 722: illegal multibyte sequence

Cause: line 78 opens the bundled semgrep rule file without specifying an
encoding, so Python uses the locale codec:

    with open(os.path.join(current_dir, file_name), "r") as fd:

The rule files are UTF-8. Setting PYTHONUTF8=1 or passing -X utf8 hides the
problem, which is presumably why it does not show up in CI.

Proposed fix (one line):

    with open(os.path.join(current_dir, file_name), "r", encoding="utf-8") as fd:

Verified by A/B on the same machine and command, with no PYTHONUTF8 and no -X utf8:
- unpatched: UnicodeDecodeError as above
- patched:   `python -m guarddog pypi scan mcp-server-llmling --version 0.2.0 --output-format json`
             returns the normal JSON result
- reverted:  the same UnicodeDecodeError returns

Happy to send a PR if that is preferred.
```

---

## 2. DataDog/guarddog issue — temp cleanup masks scan results

**Title:** TemporaryDirectory cleanup raises WinError 32 on Windows and masks the scan result (.git pack still locked)

**Body:**

```
Environment: Windows 11, guarddog 2.10.0, scanning PyPI packages

For some packages the scan completes but the result is replaced by an error,
because the failure happens in TemporaryDirectory.__exit__:

  ERROR: Error occurred while scanning target mcp-server-llmling:
  '[WinError 32] The process cannot access the file because it is being used by
   another process: C:Users...Temp	mpc_5cmbfvsourcesmcp-server-llmling.gitobjectspackpack-....pack'

GuardDog clones the upstream source repository under sources/<name>/, and on
Windows the .git pack file is still held when the context manager tries to
delete the tree. The exception is raised after the scan has finished, so a
usable result is thrown away.

scanners/scanner.py:219

    with tempfile.TemporaryDirectory() as tmpdirname:

GuardDog requires Python >=3.10, which has ignore_cleanup_errors:

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdirname:

Trade-off: in the rare case a handle is still open, the directory stays in
%TEMP% instead of the scan failing. A log.debug on cleanup failure would make
that visible.

Verified by A/B, same command, same package, serial (-j 1):
- unpatched: WinError 32 as above, no result
- patched:   normal JSON returned
- reverted:  WinError 32 returns deterministically

Frequency in our sample: 6 of 130 packages (4.6%) on Windows, none on Linux CI.
```

---

## 3. modelcontextprotocol/registry PR #1404 — comment on rule_set_ref

**Body:**

```
One field in this receipt is doing more work than its type allows: rule_set_ref.

The PR describes rule_set_ref and scanner_version as open strings so any
community scanner can populate them. We ran a signed daily scanner over four
registries for three weeks and can report what that costs. Of 4,247
component-versions scanned more than once, 872 (20.5%) were not always scored
the same. Every one of the 872 carries a byte-identical scanner tuple across the
change: our version string stayed constant while our rules moved. Across 22,056
byte-bound records, none is attributable from the record alone. Replaying the
two rule versions over the stored checks attributes 1,819 of 1,819 disagreeing
records and leaves nothing unexplained - but only to someone holding the rule
table.

So a string identifier does not make a receipt comparable; it makes it look
comparable. The minimum that works is a digest of the decision procedure: which
statuses veto, in what order, which checks exist. We compute sha256 over a
canonical table of exactly that, and also a digest over the emitting sources,
because a change in what a check reports moves the verdict without touching the
fold (on 2026-11-23 one check moved from skip to not_applicable and flipped
unsupported->pass on identical bytes).

Concrete ask, no key distribution involved: allow rule_set_ref to be either an
opaque string or sha256:<hex>, and say in the description that a digest is the
form two receipts can be compared by. Scanners that cannot produce one keep
working; scanners that can, become diffable.

The fixture is already public if you want to check the claim yourself: 22,056
minimal records (registry, name, version, artifact digest, verdict, and the
per-check id/verdict/evidence_ref) in a 380 KB gzipped JSONL, plus a ~70-line
offline verifier. No corpus, no store, no network: the verifier applies both
folds and prints 19,408 / 829 / 1,819 / 0, and exits non-zero if the numbers
ever stop matching.
```

---

## 4. modelcontextprotocol/registry issue #1783 — comment

**Body:**

```
One registry-side number. We scanned the official registry daily for three
weeks: 2,116 records over 468 servers, and 0% carry a real artifact digest. Not
a coverage gap - the entries expose endpoints and the schema has no place for a
package digest, so a client cannot check bytes even in principle.

The design constraint we hit in #1404 is worth planning for here: a required
digest field cannot express "no bytes obtained", and the workaround (all-zero
digest) is the silent upgrade we are all trying to avoid. Optional digest plus
an explicit digest_absent_reason keeps the absent case honest and the present
case checkable.
```

---

## 5. in-toto/attestation issue #67 — comment

**Body:**

```
A working shape, if useful: revocation as set membership rather than a
per-record flag. Records carry supersedes (advisory) plus a signed Merkle head
over the whole set; the consumer resolves "newest" by timestamp over the set and
refuses when the store does not match the head. Before the head, four rollback
variants (delete newest, truncate, strip envelope, rename away) all returned
ALLOW with every surviving signature valid; after it, all four BLOCK. Superseded
records are never deleted - the history is the evidence.
```
