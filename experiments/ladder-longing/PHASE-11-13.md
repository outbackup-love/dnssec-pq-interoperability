# Ladder Longing · Phase 11–13 results and review

Status: offline laboratory record for the Phase 11 review and Phase 12–13
runs completed 2026-12-23 to 2026-12-24. No production DNS, registry,
resolver configuration, host clock, package install, live service or
deployment was changed. The toolkit code from these phases is in the 0.4.8
release; this document publishes the run results, corrections and derived
tables that accompanied it.

Derived publication tables are in
[data/phase12-13/](data/phase12-13/README.md). Run
`python3 experiments/ladder-longing/data/phase12-13/check.py` to verify
their hashes, row counts and key values. Raw receipts, generated signed
zones, test keys and lab host paths remain in the private laboratory
archives.

## Phase 11 review and standalone replication

**Review decision:** keep the selected-plan shortcut; keep
`--mtl-tree native-packed` opt-in; measure the Phase 12 name-codec candidate
next. No default signing mode, serving mode or live zone changed.

B11 replicated the Phase 11 builder, planning and CLI measurements on three
hosts with a local compiler (R710, Kenzie, Queensland); Hammerbarn had no
compiler and was not used. Two contended R710 attempts were stopped and
retained separately. The three full matrices contributed 1,296 measured
pairs and 72 excluded warmups; planning first-pass runs added 108 measured
pairs and 6 warmups.

| Phase 11 stream | R710 | Kenzie | Queensland |
|---|---:|---:|---:|
| Builder wall change, 10 cells | -33.96% to -27.17% | -28.86% to -21.54% | -28.29% to -21.35% |
| Planning-127 wall change | -35.15% | -35.07% | -34.62% |
| Planning-128 wall change | -35.15% | -34.61% | -34.95% |
| CLI 4,096/16,384 wall change | -5.93% to -4.90% | -6.33% to -3.79% | -5.20% to -3.59% |

Small CLI cells (127/128/1024) showed wave reversals and mixed CPU results;
the complete CLI effect was not uniform. The reviewer noted subprocess
polling in `subprocess.run` as a possible cause on R710 and called for a
blocking-child-wait retest. Native-packed remains experimental and opt-in.
The A11 archived-signature audit checked 264 ordinary and 231 strict outcomes
against 259 distinct signed byte strings with complete-profile in-zone keys;
no parent chain was asserted.

## Phase 12 · name codec, signing and verification

### Correctness (A12) — PASS

A12 verified candidate parity and the full offline suite on R710:
15,169 name cases / 121,352 comparisons across eight name APIs, Phase 11
builder checks (162 packed comparisons, 9 planner comparisons, 10 signed
zone/DS pairs, 20 DS-pinned Assay checks), generic-canonical 127 checks,
new-records 83 checks, ladder-longing offline and planner checks, 262,144
A7 mappings, and extended node-sweep/complete-zone runs. Both staged trees
and manifests matched; no failing test was recorded.

### Signing (B12)

B12 ran 16 cells × 3 waves × 6 pairs = 288 measured pairs per host, with 16
excluded warmups. All four attempted hosts passed smoke and sign:
R710, Kenzie, Queensland and Hammerbarn (transferred helper built on
Kenzie). Selected paired wall changes:

| Cell | R710 | Kenzie | Queensland | Hammerbarn |
|---|---:|---:|---:|---:|
| `codec-4096-127-dedup-plain` | -15.748% | -17.755% | -17.570% | -16.808% |
| `codec-16384-0-dedup-plain` | -19.424% | -23.880% | -23.852% | -22.083% |
| `both-4096-127` | -19.098% | -20.547% | -20.958% | -17.103% |
| `both-4096-128` | -19.569% | -21.091% | -21.432% | -18.880% |

The `both` rows are direct legacy-to-combined measurements, not sums of
separate percentages. The native builder at R710 showed +0.729% at 127
(8/18 wins), -5.374% at 4,096 and -6.126% at 16,384; small-zone results
were mixed. Native-packed stays opt-in. Full 128-row results are in
`data/phase12-13/phase12-signing.csv`.

### Verification (C12) and the R710 stale-bytecode correction

C12 ran 10 cells × 3 waves × 6 pairs = 180 measured pairs per host. Kenzie
and Queensland showed small candidate wall changes (-2.610% to +0.191%
Kenzie; -2.527% to -0.046% Queensland); Hammerbarn was mixed (-3.739% to
+1.884%). R710 recorded positive changes of +0.402% to +24.290% wall
(ordinary-128 +21.496%, strict-128 +24.290%).

**Correction:** the R710 C12 result was not a candidate effect. Phase 13 A13
found `__pycache__`/`.pyc` files created during local A12 review in the R710
staging tree. The baseline arm loaded valid old bytecode; the candidate arm
compiled source under `PYTHONDONTWRITEBYTECODE=1`. Stale-bytecode controls
with identical source reproduced the R710 pattern (+17.5% to +27.1% wall on
CPU 0; +19.97% to +23.34% on CPU 2). The full 80-row C12 table is retained
in `data/phase12-13/phase12-12` (file
`phase12-verification.csv`); use A13 clean controls for candidate effects.

C12 archive continuity passed independently: 264 A10 index entries, 256
IXFR events and 225 resolver phase references matched; 264 signed zones
passed both Assay engines, including 231 strict checks. This is a
complete-profile in-zone check and does not assert parent trust.

## Phase 13 · trustworthy controls and tokenizer

### A13 reference controls

A13 resolved the R710 Phase 12 discrepancy with explicit clean source
inventories, symmetric cold and precompiled conditions, stale-asymmetric
and stale-identical controls, balanced-order matrices and separate
interpreter/import/parse/verify timers. Stale candidate import probe deltas were +54 ms to +56 ms
(measured import-probe wall: stale asymmetric old 120.8 ms, new 175.1 ms;
stale identical old 118.1 ms, new 173.7 ms). Clean cold imports were
174.5/173.1 ms and clean precompiled imports were 72.2/72.3 ms (old/candidate). Under clean
conditions candidate paired wall changes spanned -3.388% to +3.109% and CPU
changes -3.396% to +0.703%. The harness is
[`phase13/controls.py`](phase13/controls.py); no measurement result in this
repository uses the uncorrected R710 C12 rows as a candidate benefit.

### A13B/C/D tokenizer and combined verification economics

The tokenizer change adds a decimal-escape fast path to
`Zone-Codecs.tokenize_zone_line`. Parity suites compared original, Phase 12
reference and candidate codecs over 703,885 cases (generated, curated,
historical fixtures and Unicode/escape edge cases): 690,315 token-list
matches, 13,570 exact exception matches, 0 mismatches. The repository
regression is `tests/test-zone-tokenizer.py` (4,062 cases plus downstream
validation checks). A13C corrected an A13B prose claim: the regex checks the
shape of backslashes, not all non-ASCII text; downstream name validation
still handles Unicode digits and non-ASCII escapes. A13D repaired an A13C
export column-name bug from original raw receipts without rerunning
measurements; the corrected CSV has 75 clean columns and 44 cells.

Queensland primary results below are wall medians in milliseconds
(`fresh reference → fresh candidate`; `persistent reference → persistent
candidate`) from `data/phase12-13/phase13-tokenizer-cells.csv`:

| Fixture | Mode | Fresh reference | Fresh candidate | Persistent reference | Persistent candidate |
|---|---|---:|---:|---:|---:|
| N512 ordinary p=25 | full | 271.424 | 172.641 | 191.468 | 91.480 |
| N512 ordinary p=25 | dedup | 152.807 | 141.646 | 75.577 | 63.544 |
| N4096 ordinary p=25 | full | 1740.247 | 939.346 | 1594.523 | 803.227 |
| N4096 ordinary p=25 | dedup | 778.816 | 675.976 | 679.104 | 575.742 |

p=0 cells recorded near-zero or mixed changes and are retained in the CSV
(for example N512 ordinary fresh full -0.570 ms and fresh dedup -1.349 ms;
N4096 mixed dedup fresh -11.741 ms and persistent -4.190 ms). R710 replicated
the pattern on an 11-cell prioritized subset; its background load produced
noisy wall tails. All 28 Queensland cells and 11 R710 cells completed with
authenticated verdicts; no cell was rerun, replaced or discarded.

### Scoped callable verifier and sustained operation (B13D)

`Assay.main(argv=None)` and the scoped Operation lifecycle are present in
this repository; `Assay` SHA-256 is `d0d29fc9...` matching the B13D
integration candidate. `tests/test-assay-shared-main.py` exercises the
shared-main wrapper against the CLI. B13D reported:

- 12 sustained cells × 3 waves × 1,000 calls; 39/39 tasks ok, equal verdict
  chains, 0 live Operations after GC, FD constant 6.
- Algorithm-19 dedup/full latency change measured -31.6% to -33.5%;
  rotating/unchanged latency ratios were 0.978–0.995; N512/N144
  latency ratios were 3.34–3.46; algorithm 18/algorithm 19 full latency
  ratios were 2.10–2.14×.
- A 50,000-call N144 confirmation left 0 retained Operations and zero
  tracked cache occupancy; RSS delta was about 5.3 MiB total with a late
  slope of 136.6 KiB per 1,000 calls, still positive and reported as a small
  residual. Empty control slope was about 7 KiB per 1,000 calls.
- Persistent worker crossover on the principal N144 dedup cell was N=2:
  N=1 fresh 0.1322 s and persistent 0.1415 s; N=2 fresh 0.2703 s and
  persistent 0.1555 s; N=1024 fresh 137.189 s and persistent 16.659 s.
  Import cost was about 74 ms.
- The integration patch is review-tested; strict engine coverage was
  regression-only, Hammerbarn was not replicated, and B13D correction
  repaired B13C's whitespace-insensitive diff. Full aggregates are in
  `phase13-sustained-*.csv`, `phase13-longrun-*.csv` and
  `phase13-crossover.csv`.

## Phase 13 · renewal scheduling and cache economics

C13B's advancing-clock DNSKEY signatures failed authenticated verification:
the RRSIG used the DS-bound KSK tag but was signed by the ZSK. C13C fixed
DNSKEY signing to the KSK and replaced the time predicate with inclusive
RFC 4035 validity; 388 states and 679 engine checks passed, with six-instant
boundary controls and missing-signature controls. C13D preserved those
controls and ran ten renewal widths across 96 events, with all widths
authenticated at 970 states / 1,060 engine checks and real NSD secondary
replay with zero AXFR fallback.

Selected C13D width results (`data/phase12-13/phase13-lifecycle-decision.csv`,
medians of three waves on Hammerbarn; Queensland confirmed 7 cells):

| Width | Peak event IXFR B | Rolling-32 IXFR B | Event-96 hit at 128 KiB | Fresh auth / 1,000 at 128 KiB |
|---:|---:|---:|---:|---:|
| 1 | 5,785,129 | 6,148,020 | 0.9983 | 1.6694 |
| 8 | 766,215 | 6,181,131 | 0.9867 | 13.289 |
| 16 | 436,936 | 6,156,094 | 0.7860 | 214.0468 |
| 32 | 267,506 | 6,144,633 | 0.5980 | 401.9934 |

Source audit found that all single-signer ladders map to one cache slab;
usable entry capacity at 4 slabs is configured bytes divided by 4 (128 KiB
gives 32,768 B usable). Slab sweep at 128 KiB width 12: 1 slab gives hit
0.9795 and 20.51 fresh auth/1,000; 4 slabs gives hit 0.8725 and 127.52
fresh auth/1,000; 8 slabs gives 0.4816 and 518.39. Across query workloads at
width 16 / 128 KiB, event-96 hit was 0.7887 repeated, 0.7717 skewed, 0.6605
uniform and 0.6277 rotating. C13D recorded no compaction events and kept the
simulated LD_PRELOAD clock limitation; no production width or cache policy
is selected by these observations.

## Publication files and scope

- [data/phase12-13/README.md](data/phase12-13/README.md) documents every
  field and exclusion.
- `phase12-signing.csv` (128 rows) and `phase12-verification.csv` (80 rows).
- `phase13-tokenizer-cells.csv` (39 rows), `phase13-tokenizer-mode-pairs.csv`
  (17 rows), `phase13-sustained-aggregate.csv` (12 rows),
  `phase13-sustained-waves.csv` (36 rows), `phase13-longrun-10k.csv` (2 rows),
  `phase13-longrun-50k.csv` (1 row), `phase13-crossover.csv` (10 rows) and
  `phase13-lifecycle-decision.csv` (70 rows).
- Raw laboratory archives are not published here: they contain host-local
  paths, full receipts and signed test-zone trees. No private keys,
  credentials or production data are included. See
  `data/phase12-13/check.py` for the offline integrity checks.

No default signing, serving, resolver-cache or live policy follows from
these tables. The checks are offline and no live service was changed.
