# Ladder Longing · draft 07 interoperability lab

These tests preserve a result that ordinary signature vectors miss. Two zones can carry the same total signature payload and the same distribution of proof depths while putting the most frequently requested records on very different numbers of ladders. The workload, placement and resolver state are part of the test input.

## Run from the repository root

| Command | What it checks |
|---|---|
| `python3 tests/test-ladder-longing.py --data-only` | The recorded A6 byte budgets, decoded fixture signatures, lifecycle references and numeric replays. No OpenSSL needed. |
| `python3 tools/check-ladder-maps.py` | All 262,144 A7 mappings, their content hashes, canonical subtrees, slot assignments, payloads, hot ladder counts and weighted depths. |
| `python3 tests/test-ladder-longing.py` | Also runs the repository Assay against a pinned DS for eight signed zones, an algorithm 18 control, a signature-order control and a changed-data negative control. |
| `python3 experiments/ladder-longing/run.py` | With the A5 r2 research port, builds temporary native helpers and runs the targeted A5, sparse, B5 and A6 suites, both existing vector sets, the strict verifier, planner and A6 fixture regeneration. |
| `python3 experiments/ladder-longing/run.py --extended` | Also re-signs and verifies 140 single-set rows and 32 complete-zone rows, compares full and deduplicated SHA-256 and payloads, then repeats both 16,384-message placement controls. |
| `python3 tools/check-ladder-lifecycle.py --zones /path/to/fixtures-c10` | Optional read-only check against all 264 original local zone files, using file size and SHA-256. |

Use Python 3.10+ without optimisation. Signing and DS checks need an OpenSSL with ML-DSA-44 and deterministic test support. The native suites use Linux, Bash, GCC and a compatible libcrypto. Run in a disposable work area with space for temporary signed zones. They generate public test keys from counting seeds. Never deploy these fixtures or use their keys outside the lab. Run the wrapper, which stages source in a fresh temporary directory. The historical helper scripts assume a particular directory layout and write working files.

The test pins the clock at 2026-12-22 00:00 UTC. DS-pinned verification exercises the local zone and supplied trust material. It does not follow the public delegation chain. Ordinary and strict Assay share code. A second implementation is a separate test. Draft 05 and 07 vectors remain separate. Deduplicated files exercise offline verification with a full carrier available in the file. An arbitrary network response containing only a condensed signature may lack that carrier.

## What the bytes mean

For a positive batch size n in this draft-07 profile, write n as a descending sum of distinct powers of two. Each term 2^d gives that many leaves at proof depth d. Let D be the sum of the depths and r the number of terms.

* Condensed fields use P = 76n + 16D octets in total.
* One signed ladder uses L = 2460 + 32r octets.
* The full representation costs P + nL. Keeping one carrier per set costs P + L. The plain algorithm 18 control costs 2420n.
* Count only the signature field of each data RRSIG. DNSKEY signatures, DNS framing, presentation text, compression, transfers and cache memory have other costs.

At 127 leaves the one-carrier payload is 22,608 bytes. At 128 it is 26,556. The perfect tree shortens the ladder but brings every proof to depth seven. A 4,096-message stream cut at 127 has 32 complete batches **and a 32-message remainder**, costing 730,940 bytes. A fixed-size sweep cannot establish the best arbitrary partition or the fastest service.

### Why the paired substitution works

Take n = 4m + 2. The high bits of n−1, n and n+1 are identical. Their low bits are 01, 10 and 11. Replacing two n-sized sets with n−1 and n+1 preserves the total leaf count. The low subtrees contribute two fewer depth steps overall, saving 32 proof bytes. One extra rung costs 32 ladder bytes. These changes cancel with one carrier per set. With full carriage, the larger ladder appears n+1 times, so the net cost rises by 32n. This is an accounting identity for the stated layout. It makes no claim about the security of the primitives.

The six substitutions at n = 126 add 24,192 full bytes. The measured fixture hashes in the two endpoint runs accompany a seven-point model. Intermediate points in that series are modelled. The A7 Wave 1 map separates the tie order from the depth change.

| Assignment | Weighted proof depth | Hot ladders | Full bytes | One-carrier bytes |
|---|---:|---:|---:|---:|
| Together | 1.837060 | 6 | 46,047,168 | 2,925,432 |
| A6 frequency | 1.837060 | 10 | 46,047,168 | 2,925,432 |
| Apart | 1.837060 | 16 | 46,047,168 | 2,925,432 |
| Six substitutions | 1.274560 | 16 | 46,071,360 | 2,925,432 |

The synthetic profile puts 75% of the weight on 16 messages, dividing the balance equally among the others. The original set uses the first 16 canonical data positions. The A-only variant uses the apex, ns1 and r00000 through r00013. Use the latter when asking A questions. A hot ladder count measures placement. Resolver hits, CPU per validation, transfer bytes and latency depend on the workload and implementation.

## Interpreting the records

Read [the table dictionary](data/README.md) for units, sampling and source identities. Compare within matched blocks. Count concurrent first misses, separate warmup from evaluation, retain failed runs, and keep request order and zone hashes together. An identical signed file does not establish identical query order. A cache size of zero in the experimental resolver did not reliably suppress reuse.

* A6 uses synthetic placements. The 140 rows reuse some signed outputs. Count distinct hashes when reporting independent fixtures.
* A7 uses full and one-carrier modes for two hot sets and four layouts. The map records the designated carrier position even in the full variant. Its hashes cover mapping lines. Actual signed zone hashes appear separately.
* A9 secondary observations, A10 framed IXFR totals and C10 resolver checkpoints have distinct denominators. In the 32-event series, report scheduled renewal at event 19 separately. Use A10 for transfer accounting. Preserve the original observation if a later correction changes its interpretation.
* B9/B10 predictions are conditional on their host and fit. Signed error here means prediction minus observation. C10 external campaigns include incomplete runs, excluded from complete paired ratios. The 225 longitudinal rows comprise five sequences, five blocks and nine measured phases each, including event zero after warmup.

Do not multiply results across different experiments. No default signing, serving or cache policy follows from these observations. These are development tools and experimental draft profiles.

See [Phase 11](phase11/README.md) for paired Mint measurements, optional native rung construction and offline A10 signature checks.

## Phase 13 trustworthy reference controls

`phase13/controls.py` stages clean source inventories, runs identical-baseline
and stale-bytecode controls, compares candidate and original trees under
symmetric cold and precompiled bytecode conditions on separate physical cores,
and records interpreter startup, import, parsing and verification timings.
See [phase13/README.md](phase13/README.md).

## Phase 11–13 results and review

The Phase 11 review decision, Phase 12 name-codec signing and verification
runs, Phase 13 reference controls, decimal-escape tokenizer, scoped callable
verifier and renewal/cache lifecycle results are collected in
[PHASE-11-13.md](PHASE-11-13.md). Derived publication tables are in
[data/phase12-13/README.md](data/phase12-13/README.md); the offline check is
`python3 experiments/ladder-longing/data/phase12-13/check.py`. The R710
Phase 12 verification anomaly and its stale-bytecode correction are retained
there as part of the record.
