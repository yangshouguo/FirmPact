# FirmPact — Contract-Guided Reconstructive Firmware Fuzzing (Artifact)

This repository is the anonymized research artifact accompanying the paper
*"Contract-Guided Reconstructive Firmware Fuzzing."* It contains the pipeline
implementation and the records needed to reproduce the paper's experimental
claims. It is provided for double-blind review and carries no author, history,
or credential information.

## Layout

```
code/                         The FirmPact pipeline (10-agent reconstruction + verification + fuzzing)
  agents/                     Declarative JSON agent configs (one per pipeline stage)
  firmfuzz/                   Orchestration, contracts, pipeline services
  symbolic_contracts.py       SPSC schema + bounded equivalence checker
  spsc_extractor.py           SPSC extraction from decompiler C
  IDANoMCP/                   Reader for IDA export directories
  proj.conf.example           Config template — supply your own LLM API key
  CLAUDE.md / AGENTS.md        Architecture and agent documentation

experiments/
  scripts/                    RQ1–RQ4 computation + harness/replay/adjudication tooling
    RQ1.py RQ2.py RQ3.py RQ4.py    Recompute each research question from the result records
    data/                     Static inputs (mutation list, review/finding tables)
  results/                    Result records the paper reports
    RQ{1,2,3,4}_results.json  Per-RQ computed outputs
    ledger.{json,csv}         RQ2 build/fuzz-stage ledger (1,543 attempted contracts)
    final_adjudication.csv    Merged 169-record adjudication ledger (47 confirmed / 52 FP / 70 non-vuln)
  adjudication_package/       Per-candidate crash evidence used for RQ3/RQ4 manual review
    <firmware>/contracts/<id>/  crash_report.json, trigger_input.bin, reconstructed
                                source, fuzzer driver, SPSC contract, adjudication notes
```

The 21 GB of raw per-contract run trees and the multi-hundred-MB IDA export
directories are intentionally **not** included; only the result records and the
curated crash evidence needed to check the paper's numbers are shipped. See
`REPRODUCE.md`.

## Quick check of the headline numbers

```bash
cd experiments
python3 scripts/RQ3.py results/      # pipeline false positives (ACR / FPR)
python3 scripts/RQ4.py results/      # confirmed findings, class split, CVE status
```

Hardcoded paths inside the scripts assume a checkout under a project root; adjust
them to this repository's location (see `REPRODUCE.md`).
