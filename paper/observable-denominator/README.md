# paper/observable-denominator

Workshop draft: *The denominator is an instrument - three biases in ecosystem
coverage claims*.

- `main.tex` is the source. It compiles with a stock TeX Live (`article`,
  `geometry`, `times`, `microtype`, `booktabs`, `amsmath`, `hyperref`,
  `enumitem`); no custom class files.
- **The PDF is not committed on purpose.** A built binary in git drifts from its
  source the moment someone edits the `.tex` and forgets to rebuild. The build
  happens in CI instead: `.github/workflows/paper.yml` compiles this file on
  every change under `paper/` and uploads `main.pdf` as a run artifact. A LaTeX
  error fails the job, which is the only compilation evidence we have on a
  machine without TeX.
- Numbers in the paper come from `scripts/coverage_bias.py`; re-run it before
  claiming any figure still holds.

Last verified build: run 45799363582, 4 pages, no overfull box at the margins
(the first build had one: an unbreakable `text=keywords:...` token).
