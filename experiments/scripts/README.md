# FirmFuzz Paper Experiments (RQ1–RQ4)

Reproducible scripts that compute the evaluation tables in
`/root/usenix-firmfuzz-paper/sections/evaluation.tex` from pipeline run
artifacts and the recorded human-adjudication ground truth. All computed
outputs are written to `/root/usenix-firmfuzz-paper/experiment_SP`.

## Why parse artifacts instead of re-running

The pipeline consumes a per-image IDA-NO-MCP export (`*_export_for_ai`). This
environment has **no IDA** and only one export, so the 20-image campaign cannot
be regenerated here. The paper's numbers already come from completed runs whose
artifacts are archived under
`experiment/test-0818/output1` (6 h / 60-contract batch) and
`experiment/rq1_semantic_drift`. These scripts derive every metric from those
artifacts and from the recorded review ground truth — one parse per firmware, no
re-execution, no fabricated values.

## Layout

| File | Role |
|------|------|
| `common_execution.py` | Walks run-tree root(s) → one normalized `ContractRecord` per **canonical** attempted contract (`contracts/contract_*`, depth-1; nested resume copies ignored). Detects compiled ELF (`<entry>_fuzzer`), fuzz entry (phase 7/8 or crash artifacts), gate-fail, crash reports; classifies pool. Emits `ledger.json/.csv/_summary.json`. |
| `RQ1.py` | Drift detection: DDR/FNR per drift class → `RQ1_results.json`, `RQ1_table.tex`. |
| `RQ2.py` | Reconstruction success: BSR/CER/GRR + withheld, overall and per pool → `RQ2_results.json`, `RQ2_table.tex`. |
| `RQ3.py` | Pipeline false positives: ACR/FPR, FirmFuzz vs Decompiler-C → `RQ3_results.json`, `RQ3_table.tex`. |
| `RQ4.py` | Discovery: 15 findings, image/anchor exposure, public-status split, TTE → `RQ4_results.json`, `RQ4_table.tex`. |
| `run_all.py` | Build ledger, then run RQ1–RQ4 in order. |
| `data/rq1_mutations.json` | Ground truth: per-class injected/caught tallies (from `数据提取(1).md`, `evaluation.tex`). |
| `data/rq3_review.json` | Ground truth: 39 adjudicated crash records + config summaries (from `最终汇总.md`, `分歧仲裁.md`, `evaluation.tex`). |
| `data/rq4_findings.json` | Ground truth: 15 findings, exposure, TTE (from `evaluation.tex`, `最终汇总.md`). |

Each `data/*.json` carries a `_provenance` block naming its source. RQ2 and
RQ4-TTE are re-derived from artifacts; RQ1 and RQ3 recompute published ratios
from the recorded experiment outcomes and (RQ3) re-tally the per-record list to
verify the config-level totals.

## Run

```bash
cd /root/FirmFuzz-io-dedup/paper_experiments
source ../.venv/bin/activate
python3 run_all.py                       # archived 6 h batch
python3 run_all.py --run-root /path/a --run-root /path/b   # merge multiple batches
```

## Reproduction status vs. the paper

| RQ | Numbers | Status in this environment |
|----|---------|----------------------------|
| RQ1 | DDR 98.2% / FNR 1.8% (98.5 / 100 / 95.7 per class) | **Exact** — recomputed from recorded tallies. |
| RQ3 | ACR 61.5%, FPR 51.6%; Decompiler-C 79.5% / 66.7% | **Exact** — recomputed and per-record re-tally verifies 15/16/8. |
| RQ4 | 15 findings, 6 CVE / 1 family / 8 0-day, image 47.1%, anchor 43.8%, TTE median 0.280 s | **Exact** — from recorded ground truth; TTE cross-checked against artifacts when present. |
| RQ2 | Overall 1,617 / 152 / 34 (paper, merged 3 h + 6 h + additional batches) | **Subset only.** This environment has just the 6 h batch → 950 / 32 / 23. The 6 h per-directory counts match `数据提取(1).md` Appendix A exactly (e.g. compiled = 32). |

**To reproduce the full RQ2 totals**, extract the other batch trees (the paper
references 3 h/30-contract and 3 h-additional batches; archived alongside as
`experiment/test-0818/output.zip` and `test-0818.zip`) and pass every batch root
via repeated `--run-root`. The extractor sums numerators and denominators across
roots, matching the paper's cross-batch accounting.

## Guarantees

- No value is invented. Metrics with no supporting artifact are left absent, not
  zero-filled (mirrors the `无编造` principle of the prior analysis).
- The ledger counts each attempted contract once; resume-nested duplicates are
  excluded.
- Ground-truth data files are the single source of the human-adjudicated results;
  editing them and re-running regenerates every table deterministically.
