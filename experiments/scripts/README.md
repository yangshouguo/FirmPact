# FirmPact Experiment Results

From the artifact root, run the offline summary with Python 3.10 or newer.

```bash
python3 experiments/scripts/run_all.py --out-dir experiments/recomputed
```

| Script | Bundled input | Output |
| --- | --- | --- |
| `RQ1.py` | `data/rq1_mutations.json` | Detection and miss rates by mutation class |
| `RQ2.py` | `../results/ledger.json` | Build, fuzz-entry, gate-failure, and admission rates |
| `RQ3.py` | `data/rq3_review.json` | ACR, FPR, and false-positive causes for the 39-record comparison |
| `RQ4.py` | `data/rq4_findings.json` | Finding counts, exposure, and recorded timing statistics |

The input paths are relative to this directory. Outputs go to
`experiments/recomputed/` by default. See the [reproduction notes](../../REPRODUCE.md)
for individual commands and the limits of the bundled records.
