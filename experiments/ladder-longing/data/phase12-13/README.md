# Ladder Longing · Phase 12 and Phase 13 publication tables

Derived publication tables from the Phase 12 and Phase 13 offline laboratory
runs (2026-12-23 to 2026-12-24). They accompany
[`../../PHASE-11-13.md`](../../PHASE-11-13.md). Raw receipts, signed zones,
test keys and lab host paths remain in the private laboratory archives; these
files contain summary rows and derived numeric fields only.

Run the offline checks from this directory:

```sh
python3 check.py
```

`check.py` verifies `SHA256SUMS`, row counts, key published values and the
absence of local absolute paths.

## Phase 12: name codec candidate

### `phase12-signing.csv`

End-to-end signing matrix B12. 128 rows: 4 hosts × 16 cells × 2 metrics
(`wall_ns`, `cpu_ns`). Columns are `host`, `cell`, `metric`, `pairs`,
`base_ms`, `test_ms`, `paired_change_pct`, `wins`, `waves_pct`,
`base_first_pct`, `test_first_pct`, `lower_all_splits`. Each cell has 18
measured pairs (3 waves × 6 pairs) after one excluded warmup pair. Pair
values are medians of paired `test / base` ratios; `paired_change_pct` is
`100 × median(test/base ratio) − 100`, so a negative value records a
test/base ratio under 1. Hosts are R710
(shared Xeon reference host with persistent background load), Kenzie and
Queensland (Milan VMs) and Hammerbarn (EPYC; transferred helper built on
Kenzie, reported separately). Results are never pooled across hosts.

Headline rows: `codec-4096-127-dedup-plain` wall change is -15.748% R710,
-17.755% Kenzie, -17.570% Queensland and -16.808% Hammerbarn. The combined
`both-4096-127` and `both-4096-128` comparisons are direct legacy-to-combined
measurements; do not add separate planning, codec and native-builder
percentages.

### `phase12-verification.csv`

Verification matrix C12. 80 rows: 4 hosts × 10 cells × 2 metrics. Same columns
except that there is no `dir` path column. Each cell has 18 measured pairs
after one excluded warmup. The R710 rows show positive changes (+0.402% to
+24.290% wall). Phase 13 A13 later reproduced this sign with identical-source
stale-bytecode controls and traced it to an asymmetric Python bytecode cache
in the local R710 staging; treat the R710 C12 candidate change as an
artefact. Clean symmetric controls and the supported candidate effect are in
`../../PHASE-11-13.md`.

C12 archive continuity is not in this CSV: `264` A10 index entries, `256`
IXFR events and `225` resolver phase references matched, with `264` signed
zones verified under both Assay engines (`231` strict checks).

## Phase 13: tokenizer, scoped verifier and lifecycle

### `phase13-tokenizer-cells.csv`

A13D tokenizer and combined verification economics. 39 rows: 28 Queensland
primary cells plus 11 R710 prioritized cells. Each row is one fixture,
host, mode (`full` or `dedup`), family (`ordinary` or `mixed`), size and
decimal-owner percentage. Metrics include fresh CLI and persistent scoped
worker medians for reference and candidate codecs, wall/CPU p50/p95/p99,
RSS fields, throughput, tokenizer call counts and signed-zone metadata.
Medians come from three balanced waves; fresh cells have 18 measured
processes per arm and persistent cells have 6 workers per arm. Strict
verification runs outside timing. All 28 Queensland cells and 11 R710 cells
completed; no cell was discarded, and positive or near-zero deltas are
retained. `phase13-tokenizer-mode-pairs.csv` (17 rows) records the paired
full/dedup fixture metadata used for mode-pair differences.

The tokenizer parity suite compared original, Phase 12 reference and
candidate codecs across 703,885 cases with 0 mismatches; the repository
regression is `tests/test-zone-tokenizer.py`.

### `phase13-sustained-aggregate.csv` and `phase13-sustained-waves.csv`

B13D sustained scoped-verifier operation. 12 cells × 3 waves = 36 wave rows
and 12 aggregate rows. Every wave reports `all_ok=True` and equal verdict
chains. `phase13-longrun-10k.csv` (2 cells) and `phase13-longrun-50k.csv`
(1 cell) record longer confirmations. The 50,000-call run shows a median RSS
delta of 5,360 KiB and late slope of 136.6 KiB per 1,000 calls after zero
retained Operations and zero tracked cache occupancy; the residual is
reported as small and not fully plateaued. `phase13-crossover.csv` (10 rows)
records fresh CLI and persistent worker totals for workload sizes 1 through
1024: at N=1 fresh records 0.1322 s total and persistent 0.1415 s; from N=2
onward persistent records the lower total wall time on the principal
algorithm-19 N144 dedup cell.

The B13D regression record is 17 CLI/sequence cases with 0 mismatches,
0 live Operations after GC and all cleanup gates passing. The shared-main
Assay callable integration is present in the toolkit release and checked by
`tests/test-assay-shared-main.py`.

### `phase13-lifecycle-decision.csv`

C13D renewal-width and resolver-cache economics. 70 rows: 7 configured cache
allocations × 10 renewal widths. Fields include configured bytes, 4-slab
usable entry bytes for one signer, peak event/rolling/96-event transfer
bytes, active ladder bytes, event-96 hit rate, fresh authentications per
1,000 validations, CPU and latency percentiles, and the published Pareto
frontier flag. Values are medians of three waves on Hammerbarn with a
7-cell Queensland confirmation subset. The simulated clock is a per-process
realtime LD_PRELOAD shim; ordinary caches are flushed per query window and
the ladder cache persists within a run. One signer maps to one slab, so
usable entry bytes are configured bytes divided by 4. No compaction event is
in this schedule, and no production or live DNS policy follows from these
rows.

Key rows: at 128 KiB, width 8 has peak event 766,215 B, event-96 hit 0.9867
and 13.289 fresh authentications per 1,000; width 32 has peak event 267,506 B,
hit 0.5980 and 401.9934 fresh authentications per 1,000. At width 1 the peak
event is 5,785,129 B and the 96-event total is 18,279,178 B.

## Scope and non-claims

All runs are offline laboratory measurements with deterministic public test
seeds. No production DNS, registry, resolver configuration, host clock,
package install, upstream merge or deployment was changed. Hosts are shared
lab systems; R710 carries persistent background load. Numbers are
host-specific observations, not production forecasts, and no percentage
changes from separate experiments are added.
