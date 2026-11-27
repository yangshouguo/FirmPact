# Reproduction Notes

The recorded results in this artifact support offline recomputation. The
pipeline implementation lives in `code/`. End-to-end execution requires
firmware images, IDA exports, and an LLM endpoint.

## 1. Environment for the pipeline (`code/`)
- Python 3.11+, `clang` with 32-bit multilib (see `code/CLAUDE.md`).
- The `claude` CLI, pointed at any OpenAI/Anthropic-compatible endpoint.
- Copy `code/proj.conf.example` to `code/proj.conf` and fill in `API_KEY`
  (left blank in the template).
- Validate wiring: `python3 code/pipeline_runner.py --validate`.

## 2. Recomputing the research questions

Run these commands from the artifact root with Python 3.10 or newer.

```bash
python3 experiments/scripts/run_all.py --out-dir experiments/recomputed
```

To recompute an individual result, use the corresponding command.

```bash
python3 experiments/scripts/RQ1.py --out-dir experiments/recomputed
python3 experiments/scripts/RQ2.py --out-dir experiments/recomputed
python3 experiments/scripts/RQ3.py --out-dir experiments/recomputed
python3 experiments/scripts/RQ4.py --summary-only --out-dir experiments/recomputed
```

- **RQ1** reads `scripts/data/rq1_mutations.json` and recomputes DDR and FNR for
  163 injected mutations. `results/RQ1_combined_results.json` records a separate
  expanded experiment covering 3,914 mutations.
- **RQ2** reads `results/ledger.json` and recomputes yield over 1,543 attempts.
  It counts builds without a fuzz entry directly and computes the gate-failure
  rate over the 1,541 attempts with a recorded pass, warning, or failure.
  The 1,617-attempt RQ2 table in the comparison draft requires a different ledger.
- **RQ3** reads `scripts/data/rq3_review.json` and recomputes ACR and FPR for
  the 39-record comparison. The 130-row `results/final_adjudication.csv` is a
  separate ledger.
- **RQ4** reads `scripts/data/rq4_findings.json` and recomputes finding counts,
  public-record and class breakdowns, and exposure percentages. The 0.280 s
  event median comes from the recorded timing summary. Independent timing
  recomputation requires the campaign timing records.

## 3. Inspecting individual findings
`experiments/adjudication_package/<firmware>/contracts/<id>/` holds, per
candidate: the sanitizer crash report, the triggering input, the reconstructed
source compiled into the harness, the fuzzer driver (seed ABI), the symbolic
path contract, and the manual-adjudication notes. These are the evidence behind
each confirmed/false-positive/non-vulnerability verdict in
`final_adjudication.csv`.
