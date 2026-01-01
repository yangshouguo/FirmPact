# Reproduction Notes

This artifact separates **what the pipeline does** (`code/`) from **the recorded
results** (`experiments/`). Full end-to-end reruns require firmware images, an
IDA export, and an LLM endpoint; the records here let a reviewer re-derive every
reported metric without that infrastructure.

## 1. Environment for the pipeline (`code/`)
- Python 3.10+, `clang` with 32-bit multilib (see `code/CLAUDE.md`).
- The `claude` CLI, pointed at any OpenAI/Anthropic-compatible endpoint.
- Copy `code/proj.conf.example` to `code/proj.conf` and fill in `API_KEY`
  (left blank in this artifact). No credentials are distributed.
- Validate wiring: `python3 code/pipeline_runner.py --validate`.

## 2. Recomputing the research questions (`experiments/`)
Each `RQ*.py` reads the records under `experiments/results/` (and
`experiments/scripts/data/`) and prints the figures the paper reports.

- **RQ1** — semantic-drift detection (DDR/FNR over the injected mutation set).
- **RQ2** — build-and-fuzz-stage yield from `ledger.{json,csv}`.
- **RQ3** — pipeline-introduced false positives (ACR, FPR, FP-cause split) from
  `final_adjudication.csv` (169-record merged ledger).
- **RQ4** — confirmed vulnerability instances, class distribution, and
  public-record (CVE) status, plus time-to-exposure.

> The scripts contain absolute paths from the original environment. Point them at
> this repository's `experiments/` directory (edit the path constants at the top
> of each script, or set the documented environment variables) before running.

## 3. Inspecting individual findings
`experiments/adjudication_package/<firmware>/contracts/<id>/` holds, per
candidate: the sanitizer crash report, the triggering input, the reconstructed
source compiled into the harness, the fuzzer driver (seed ABI), the symbolic
path contract, and the manual-adjudication notes. These are the evidence behind
each confirmed/false-positive/non-vulnerability verdict in
`final_adjudication.csv`.
