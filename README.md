
# FirmPact — Contract-Guided Reconstructive Firmware Fuzzing (Artifact)

This repository is the anonymized research artifact accompanying the paper
*"Contract-Guided Reconstructive Firmware Fuzzing."* It contains the pipeline
implementation and recorded experimental results for double-blind review.

## Layout

```
code/                         The FirmPact pipeline (10-agent reconstruction + verification + fuzzing)
  agents/                     Declarative JSON agent configs (one per pipeline stage)
  main.py                     Pipeline entry point
  pipeline_runner.py          Pipeline orchestration
  symbolic_contracts.py       SPSC schema + bounded equivalence checker
  spsc_extractor.py           SPSC extraction from decompiler C
  IDANoMCP/                   Reader for IDA export directories
  proj.conf.example           Config template — supply your own LLM API key
  CLAUDE.md / AGENTS.md        Architecture and agent documentation

experiments/
  scripts/                    RQ1–RQ4 computation + harness/replay/adjudication tooling
    RQ1.py RQ2.py RQ3.py RQ4.py    Recompute each research question from the result records
    data/                     Static inputs (mutation list, review/finding tables)
  results/                    Recorded experiment outputs
    RQ{1,2,3,4}_results.json  Per-RQ computed outputs
    ledger.{json,csv}         RQ2 build/fuzz-stage ledger (1,543 attempted contracts)
    final_adjudication.csv    130 adjudications (32 confirmed, 36 FP, 62 non-vuln)
  adjudication_package/       Per-candidate crash evidence used for RQ3/RQ4 manual review
    <firmware>/contracts/<id>/  crash_report.json, trigger_input.bin, reconstructed
                                source, fuzzer driver, SPSC contract, adjudication notes
```

The artifact includes recorded results and curated evidence. Full per-contract
run trees and IDA exports are external to the artifact. See [reproduction notes](REPRODUCE.md).

## Recompute the recorded results

From the artifact root, run this command with Python 3.10 or newer.

```bash
python3 experiments/scripts/run_all.py --out-dir experiments/recomputed
```

The command uses the Python standard library and the bundled records. It writes
four result JSON files and three LaTeX tables to `experiments/recomputed/`.

| Result | Expected output |
| --- | --- |
| RQ1 | 160 of 163 mutations detected (98.2% DDR, 1.8% FNR) |
| RQ2 | 1,543 attempts, 324 builds, 223 fuzz entries, 102 builds without a fuzz entry |
| RQ3 | 39 FirmPact review records (61.5% ACR, 51.6% FPR) |
| RQ4 | 15 findings, 47.1% image exposure, 43.8% anchor exposure |

The RQ2 comparison draft reports a 1,617-attempt cohort. The bundled ledger
recomputes the 1,543-attempt cohort shown above. Individual commands and metric
definitions are in [reproduction notes](REPRODUCE.md).

