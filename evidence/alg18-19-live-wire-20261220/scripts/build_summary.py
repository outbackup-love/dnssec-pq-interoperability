#!/usr/bin/env python3
"""Build evidence_summary.json, summary.json and summary.md from the saved live
measurements and read-only existing evidence."""
import base64
import collections
import glob
import json
import os
import re

OUT = os.path.dirname(os.path.abspath(__file__))
EVID = "<repo>/evidence"
OUTBOX = "<home>/agents/outbox"
UPSTREAM_EVID = os.path.join(OUTBOX, "bind-alg19-draft07-upstream-20261219", "evidence", "alg19-bind-live-20261219")


def zone_rrsig_stats(path):
    recs = []
    cur = ""
    for line in open(path):
        if line.startswith(";") or not line.strip():
            continue
        if line[0] in " \t" and cur:
            cur += " " + line.strip()
        else:
            if cur:
                recs.append(cur)
            cur = line.strip()
    if cur:
        recs.append(cur)
    rows = []
    for line in recs:
        f = line.split()
        if len(f) > 4 and f[3] == "RRSIG":
            raw = base64.b64decode(f[-1])
            rows.append({"owner": f[0], "type": f[4], "alg": int(f[5]),
                         "keytag": int(f[10]), "raw_bytes": len(raw),
                         "flags_hex": raw[:2].hex()})
    by_alg_size = collections.Counter((r["alg"], r["raw_bytes"]) for r in rows)
    return {
        "file": path,
        "file_bytes": os.path.getsize(path),
        "record_count": len(recs),
        "rrsig_count": len(rows),
        "by_alg_raw_bytes": {f"{a}:{n}": c for (a, n), c in sorted(by_alg_size.items())},
        "alg19_sizes": dict(sorted(collections.Counter(r["raw_bytes"] for r in rows if r["alg"] == 19).items())),
        "alg19_flags_prefix_hex": dict(sorted(collections.Counter(r["flags_hex"] for r in rows if r["alg"] == 19).items())),
    }


def build_evidence():
    ev = {}

    # Existing resolver matrices
    refresh = json.load(open(os.path.join(EVID, "alg19-resolver-matrix-20261215-refresh/matrix.json")))
    resolvers = ["patched-unbound", "cloudflare", "google", "quad9", "stock-bind", "stock-unbound"]
    valid_rows = []
    for r in refresh["rows"]:
        if r["category"] != "valid":
            continue
        row = {"zone": r["zone"], "algorithms": r["algorithms"], "query": r["query"]}
        for name in resolvers:
            rr = r["results"].get(name, {})
            row[name] = {"status": rr.get("status"), "ad": rr.get("ad")}
        valid_rows.append(row)
    failure_rows = []
    for r in refresh["rows"]:
        if r["category"] == "valid":
            continue
        row = {"zone": r["zone"], "category": r["category"], "algorithms": r["algorithms"],
               "expected_ub": r.get("expected_ub"), "query": r["query"]}
        for name in resolvers:
            rr = r["results"].get(name, {})
            row[name] = {
                "status": rr.get("status"), "ad": rr.get("ad"),
                "ede": [e if isinstance(e, str) else e.get("text") or e.get("code")
                        for e in rr.get("ede", [])],
            }
        failure_rows.append(row)
    ev["resolver_matrix_20261215_refresh"] = {
        "source": os.path.join(EVID, "alg19-resolver-matrix-20261215-refresh/matrix.md"),
        "captured_utc": refresh.get("started_utc"),
        "resolvers": refresh.get("resolvers"),
        "valid_zones": valid_rows,
        "failure_and_policy_zones": failure_rows,
        "summary": {
            "valid_18_only_public": "Cloudflare AD; Google noAD; Quad9 noAD; stock BIND 9.21.28 AD; stock Unbound 1.21.0 noAD; patched Unbound AD",
            "valid_19_only_public": "Cloudflare noAD (EDE 1 unsupported); Google noAD; Quad9 noAD; stock BIND noAD; stock Unbound noAD; patched Unbound AD",
            "valid_13_18_19_mixed": "Cloudflare/Google/Quad9/stock BIND/stock Unbound/patched Unbound all AD through the algorithm 13 path",
            "valid_18_19_mixed": "Cloudflare AD; Google noAD; Quad9 noAD; stock BIND AD; stock Unbound noAD; patched Unbound AD",
            "failure_18": "Cloudflare SERVFAIL (EDE 6/7/8/9), stock BIND SERVFAIL, patched Unbound SERVFAIL; Google/Quad9/stock Unbound return NOERROR noAD because algorithm 18 is outside their validated chain",
            "failure_19": "patched Unbound SERVFAIL; Cloudflare/Google/Quad9/stock BIND/stock Unbound return NOERROR noAD because algorithm 19 is unsupported",
            "policy": "downgrade19 accepted with AD by public resolvers and stock BIND/Unbound (algorithm 13 path); upgrade19 and reverse-pq SERVFAIL at resolvers that reject policy violations; patched Unbound SERVFAIL on all four policy zones",
        },
    }

    pq = json.load(open(os.path.join(EVID, "postquantum-love-20261216/matrix.json")))
    pq_rows = []
    for z in pq["zones"]:
        row = {"zone": z["zone"], "algorithms": z["algorithms"]}
        for rr in z["results"]:
            row[rr["resolver"]] = {"status": rr["status"], "ad": rr["ad"], "answer": z.get("answer", [])}
        pq_rows.append(row)
    ev["postquantum_love_matrix_20261216"] = {
        "source": os.path.join(EVID, "postquantum-love-20261216/matrix.md"),
        "date": pq.get("date"),
        "query": pq.get("query"),
        "zones": pq_rows,
        "summary": {
            "cloudflare": "AD for 13,14,15,18 and mixed zones with a supported path; noAD for 16 and 19 alone",
            "google": "AD for 13,14,15 and mixed zones with 13; noAD for 16,18,19,8teen-9teen",
            "quad9": "AD for 13,14,15,16 and mixed zones with a supported path; noAD for 18,19,8teen-9teen",
            "lab_host_patched_unbound": "AD for all ten zones including nineteen and 8teen-9teen",
            "delv_at_1_1_1_1": "fully validated for 13,14,15,16; unsigned answer for eighteen and nineteen (delv.txt)",
        },
    }

    ev["quantum_pentagon_20261216"] = {
        "source": os.path.join(EVID, "quantum-pentagon-20261216/resolver-ad.txt"),
        "query": "www.quantum-pentagon.postquantum.love A +dnssec +tcp",
        "result": "Cloudflare, Google, Quad9 and lab-host patched Unbound: NOERROR, AD, RRSIG algorithms 13,17,18,19,23; authoritative: NOERROR, no AD, same five algorithms",
    }

    ev["draft07_zone_20261217"] = {
        "sources": [
            os.path.join(EVID, "alg19-draft07-zone-20261217/resolver-matrix.txt"),
            os.path.join(EVID, "alg19-draft07-zone-20261217/README.md"),
        ],
        "result": "Cloudflare, Google, Quad9: NOERROR without AD, algorithm-19 RRSIG present; draft-05 Unbound SERVFAIL; draft-07 Unbound NOERROR with AD; NS-Global and primary authoritative NOERROR aa",
    }
    ev["nineteen_draft07_cutover_20261217"] = {
        "source": os.path.join(EVID, "alg19-draft07-cutover-20261217/after-resolver-matrix.txt"),
        "result": "After cutover to serial 2026121703: Cloudflare, Google, Quad9 NOERROR without AD; draft-05 Unbound SERVFAIL; draft-07 Unbound NOERROR with AD; NS-Global/primary authoritative NOERROR aa",
    }
    ev["nine_teen_public_validation_20261219"] = {
        "source": os.path.join(UPSTREAM_EVID, "public-validation.txt"),
        "captured_utc": "2026-12-19T08:32:42Z per file header",
        "result": "Cloudflare and Google: AD 3/3 for A, AAAA, www A, mint TXT and NXDOMAIN; patched Unbound 3/3 AD; Quad9 mixed during DS cache rollout (A 1/3 AD, AAAA 1/3, www A 2/3, mint TXT 3/3, NXDOMAIN 3/3); follow-up Quad9 A samples 2/4 AD on 9.9.9.9 and 1/4 AD on 149.112.112.112; every answer returned RRSIG algorithms 13 and 19",
    }

    # Nine-teen zone evidence and journal AXFR excerpt
    signed = os.path.join(EVID, "alg19-bind-live-20261220/9teen-bind-2026122004.signed")
    unsigned = os.path.join(EVID, "alg19-bind-live-20261220/9teen-bind-2026122004.zone")
    stats = zone_rrsig_stats(signed)
    dedup_fixture = zone_rrsig_stats(os.path.join(EVID, "alg19-draft07-ldns-20261217/dedup-zone.signed"))
    journal_path = os.path.join(UPSTREAM_EVID, "live-config.txt")
    journal_lines = []
    for line in open(journal_path):
        if "9teen-bind.outbackup.love" in line and ("AXFR" in line or "IXFR" in line):
            journal_lines.append(line.rstrip("\n"))
    ev["nine_teen_2026122004_signed_zone"] = {
        "unsigned_file": unsigned,
        "unsigned_file_bytes": os.path.getsize(unsigned),
        "signed_file": signed,
        "signed_file_bytes": os.path.getsize(signed),
        "record_count": stats["record_count"],
        "rrsig_count": stats["rrsig_count"],
        "by_alg_raw_bytes": stats["by_alg_raw_bytes"],
        "alg19_sizes": stats["alg19_sizes"],
        "alg19_flags_prefix_hex": stats["alg19_flags_prefix_hex"],
        "dedup_fixture_comparison": {
            "file": dedup_fixture["file"],
            "alg19_sizes": dedup_fixture["alg19_sizes"],
            "note": "dedup-zone.signed mixes full alg19 RRSIGs (2568/2664 bytes) with condensed-only alg19 RRSIGs (76/92/108 bytes); 9teen-bind-2026122004.signed has only 2568/2600/2680-byte alg19 RRSIGs",
        },
        "interpretation": "All 35 algorithm-19 RRSIGs in the serial 2026122004 signed zone are full signatures (Flags 0x0000); no condensed-only RRSIGs are present. Wire responses return full 2680-byte algorithm-19 RRSIGs for A/AAAA/TXT and 2568-byte algorithm-19 RRSIGs for DNSKEY. The live zone is non-deduplicated.",
    }
    ev["nine_teen_bind_journal"] = {
        "source": journal_path,
        "lines": journal_lines,
        "parsed": {
            "serial": "2026121902",
            "transfers": 2,
            "messages_per_transfer": 2,
            "records_per_transfer": 43,
            "bytes_per_transfer": 39152,
            "duration_seconds_per_transfer": 0.001,
            "bytes_per_sec_per_transfer": 39152000,
            "client": "204.87.183.53",
            "timestamps_as_recorded": ["Dec 19 20:24:53", "Dec 19 20:26:07"],
            "note": "Journal records AXFR ended, not IXFR; no AXFR/IXFR journal excerpt for serial 2026122004 was found in evidence",
        },
    }
    ev["signed_snapshot_rrsig_stats"] = {
        "thirteen.postquantum.love": zone_rrsig_stats(os.path.join(EVID, "postquantum-love-20261216/zones/thirteen.postquantum.love.signed")),
        "eighteen.postquantum.love": zone_rrsig_stats(os.path.join(EVID, "postquantum-love-20261216/zones/eighteen.postquantum.love.signed")),
        "nineteen.postquantum.love_draft05_snapshot": zone_rrsig_stats(os.path.join(EVID, "postquantum-love-20261216/zones/nineteen.postquantum.love.signed")),
        "draft07.postquantum.love": zone_rrsig_stats(os.path.join(EVID, "alg19-draft07-zone-20261217/draft07.postquantum.love.signed")),
        "nineteen.postquantum.love_after_draft07": zone_rrsig_stats(os.path.join(EVID, "alg19-draft07-cutover-20261217/after-nineteen-draft07.signed")),
        "quantum-pentagon.postquantum.love": zone_rrsig_stats(os.path.join(EVID, "quantum-pentagon-20261216/quantum-pentagon.postquantum.love.signed")),
    }
    ev["query_traffic_evidence"] = {
        "found": False,
        "note": "No authoritative DNS query-count log was found in the reviewed evidence. The BIND journal excerpt contains AXFR transfer events only (2 transfers, 43 records, 39152 bytes each for serial 2026121902). Web traffic reports contain HTTP request reports, not DNS query counts. Query counts are not inferred.",
    }
    return ev


def measurement_summary(m):
    w = m["wire_observation"]
    rep = w["representative_rrsigs"]
    return {
        "zone": m["zone"],
        "server_label": m["server_label"],
        "server_ip": m["server_ip"],
        "role": m["role"],
        "qname": m["qname"],
        "qtype": m["qtype"],
        "repeats": m["repeats"],
        "first_utc": m["first_utc"],
        "last_utc": m["last_utc"],
        "transport_full": m["full_response_transport"],
        "udp_probe": m["udp_probe"],
        "status_counts": m["status_counts"],
        "flags_counts": m["flags_counts"],
        "ad_returns": m["ad_returns"],
        "ede_counts": m.get("ede_counts", {}),
        "wire_observation": {
            "deterministic_in_repeats": w["deterministic_in_repeats"],
            "msg_sizes_seen": w["msg_sizes_seen"],
            "representative_msg_size": w["representative_msg_size"],
            "representative_status": w["representative_status"],
            "representative_flags": w["representative_flags"],
            "representative_rrsig_count": w["representative_rrsig_count"],
            "rrsig_raw_bytes_all": w["rrsig_raw_bytes_all"],
            "rrsig_details": [
                {k: r.get(k) for k in ("section", "owner", "type_covered", "alg", "keytag", "raw_bytes", "raw_sha256_prefix")}
                for r in rep
            ],
            "variants": w["variants"],
            "rrsig_order_stable": w["rrsig_order_stable"],
        },
        "latency_query_time_ms": m["latency_query_time_ms"],
    }


def main():
    evidence = build_evidence()
    with open(os.path.join(OUT, "evidence_summary.json"), "w") as fh:
        json.dump(evidence, fh, indent=2)

    live = json.load(open(os.path.join(OUT, "live_measurements.json")))
    meta = live["metadata"]
    zones = live["zones"]
    measurements = live["measurements"]

    # Summary JSON: full per-measurement wire/RRSIG/latency raw stats.
    summary = {
        "title": "Live DNS wire and latency observations — algorithm 18 and 19 public zones",
        "observation_date_utc": "2026-12-20",
        "observed_utc": {"start": meta["started_utc"], "end": meta["finished_utc"]},
        "observed_love_time_utc_plus_12": {"start": "2026-12-20T19:54:03Z+12", "end": "2026-12-20T20:00:11Z+12"},
        "labels": {
            "wire_bytes": "Live observations on 2026-12-20 UTC from R710. MSG SIZE rcvd and RRSIG raw payload bytes are deterministic for the given response and dig flags; EDE options and NS-Global NXDOMAIN encoding account for observed size variants.",
            "latency": "Network-dependent and variable. dig Query time is integer milliseconds. Public resolver timings are cache-hit timings and reflect anycast path and cache state at the configured resolver; all raw repeats are listed.",
        },
        "method": {
            "host": "R710",
            "dig_version": meta["dig_version"],
            "dig_common_flags": meta["dig_common_flags"],
            "udp_probe": "dig +notcp +ignore +bufsize=1232 +nocookie; +tcp used for full-response repeats when UDP probe had TC=1",
            "repeats_per_measurement": meta["repeats_per_measurement"],
            "rd_bit": "RD=1 (dig default stub query) for authoritative and recursive servers",
            "ipv6": meta["ipv6_note"],
            "rrset_owner": "apex for A/AAAA/DNSKEY; seal.9teen-bind.outbackup.love for TXT; nx-dedup-measure-20261220.<zone> for NXDOMAIN",
        },
        "zones": zones,
        "measurements": {k: measurement_summary(m) for k, m in measurements.items()},
        "parity_ns_global_collector_204_87_183_53": live.get("parity_ns_global_collector_204_87_183_53", {}),
        "evidence": evidence,
        "files": {
            "raw_dig_logs": "raw/dig-<zone>.log",
            "full_parsed_measurements": "live_measurements.json",
            "repeat_jsonl": "live_repeats.jsonl",
            "preflight": ["preflight.txt", "preflight.json"],
            "evidence_summary": "evidence_summary.json",
            "scripts": ["measure_live.py", "reparse_raw.py", "build_summary.py"],
        },
    }
    with open(os.path.join(OUT, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)

    # Build concise markdown tables.
    zone_order = list(zones.keys())
    qlabels = {}
    for z in zone_order:
        for k, m in measurements.items():
            if m["zone"] == z:
                if m["server_label"] == "auth-primary":
                    label = m["qtype"]
                    if m["qtype"] == "A" and m["qname"].startswith("nx-dedup"):
                        label = "NXDOMAIN A"
                    if m["qtype"] == "TXT":
                        label = "TXT seal"
                    qlabels[(z, m["qname"], m["qtype"])] = label

    def get_m(z, srv, qname, qtype):
        return measurements.get(f"{srv}|{qname}|{qtype}")

    def rrsig_str(m, compact_repeat=False):
        rr = m["wire_observation"]["representative_rrsigs"]
        if not rr:
            return "none"
        grouped = collections.Counter(f"{r['alg']}:{r['raw_bytes']}" for r in rr)
        s = ", ".join(f"{k}x{v}" if v > 1 else k for k, v in sorted(grouped.items()))
        return s

    # Wire table
    lines = []
    lines.append("# Live DNS wire and latency observations — algorithm 18 and 19 zones")
    lines.append("")
    lines.append("Live observations made read-only from R710 on 2026-12-20 UTC "
                 f"({meta['started_utc']} to {meta['finished_utc']}; love time UTC+12 19:54–20:00).")
    lines.append("Wire byte counts are live observations for the stated date/time and dig flags. "
                 "Latency is network-dependent and variable; every raw repeat is in `summary.json`, "
                 "`live_measurements.json` and `live_repeats.jsonl`.")
    lines.append("")
    lines.append("## Live status and authority")
    lines.append("")
    lines.append("| Zone | SOA serial | Authoritative NS | Resolved IPv4 | Parent DS observed |")
    lines.append("|---|---:|---|---|---|")
    for z in zone_order:
        zm = zones[z]
        ns = ", ".join(zm.get("ns_from_primary_auth", []))
        ips = []
        for nsname in zm.get("ns_from_primary_auth", []):
            key = nsname.rstrip(".")
            entry = zm.get("ns_resolved", {}).get(key, {})
            ans = entry.get("A", [])
            ips.append(f"{key} {ans[-1].split()[-1] if ans else '?'}")
        ds = []
        for line in zm.get("ds_from_resolver_1_1_1_1", []):
            f = line.split()
            if len(f) >= 5:
                ds.append(f"{f[5]}:{f[4]}")
        lines.append(f"| `{z}` | {zm.get('serial')} | {ns} | {'; '.join(ips)} | {', '.join(ds)} |")
    lines.append("")
    lines.append("All NS queries via primary authoritative servers returned `aa`; "
                 "NS names and serials matched at `ns.postquantum.love`/`eminem.outbackup.love` and "
                 "`ns-global.kjsl.com` (`23.128.97.53`; collector `204.87.183.53` matched). "
                 "NS AAAA records were resolved (Onesies `2402:1f00:8102:100::93f`, Love "
                 "`2404:9400:5adc:6500::1`, NS-Global `2607:7c80:53::53`); R710 has no IPv6 route "
                 "(`network unreachable`), so all measurements used IPv4.")
    lines.append("")
    lines.append("## Wire sizes and RRSIG raw payload bytes")
    lines.append("")
    lines.append("Query flags: `dig +dnssec +time=5 +tries=1 +bufsize=1232 +nocookie`, RD=1, "
                 "UDP probe with `+notcp +ignore`, full-response repeats over TCP where the UDP probe "
                 "had TC=1. 20 repeats per measurement. Wire sizes shown are the representative "
                 "`MSG SIZE rcvd` (bytes). RRSIG raw bytes are base64-decoded signature-field sizes "
                 "in answer+authority. Public columns show `wire / AD count` (`x/20`).")
    lines.append("")
    lines.append("| Zone | Query | Auth primary wire | UDP probe | RRSIG raw bytes (alg:bytes) | NS-Global wire | Cloudflare wire / AD | Google wire / AD | Quad9 wire / AD |")
    lines.append("|---|---|---:|---|---|---:|---|---|---|")
    for z in zone_order:
        for k, m in measurements.items():
            if m["zone"] != z or m["server_label"] != "auth-primary":
                continue
            qname, qtype = m["qname"], m["qtype"]
            label = qlabels.get((z, qname, qtype), qtype)
            probe = m["udp_probe"]
            probe_s = f"{probe['msg_size']} {'TC' if probe['tc_flag'] else 'noTC'}"
            sec = get_m(z, "auth-secondary-ns-global", qname, qtype)
            cf = get_m(z, "cloudflare-1.1.1.1", qname, qtype)
            gg = get_m(z, "google-8.8.8.8", qname, qtype)
            qq = get_m(z, "quad9-9.9.9.9", qname, qtype)
            def cell(m):
                if not m:
                    return "-"
                return f"{m['wire_observation']['representative_msg_size']} / {m['ad_returns']}/{m['repeats']}"
            def sizes_cell(m):
                if not m:
                    return "-"
                szs = m["wire_observation"]["msg_sizes_seen"]
                if len(szs) == 1:
                    return str(szs[0])
                return ",".join(map(str, szs))
            lines.append(f"| `{z}` | {label} | {m['wire_observation']['representative_msg_size']} | {probe_s} | {rrsig_str(m)} | {sizes_cell(sec)} | {cell(cf)} | {cell(gg)} | {cell(qq)} |")
    lines.append("")
    lines.append("Notes on the table:")
    lines.append("")
    lines.append("- All 18/19 query families had UDP probe `TC=1` at EDNS 1232 (probe sizes 53–120 B); the 13-only zone fit UDP for A/AAAA/DNSKEY/NXDOMAIN (191/203/335/431 B).")
    lines.append("- Cloudflare responses for `nineteen.postquantum.love` (Cloudflare 2809 B; authoritative 2743 B; delta +66 B) and `draft07.postquantum.love` (Cloudflare 2886 B; authoritative 2821 B; delta +65 B) carried `EDE: 1 (Unsupported DNSKEY Algorithm)` on all 20/20 repeats and on the UDP probe; the EDE text adds 66/65 B. Cloudflare returned no AD on those alg19 zones.")
    lines.append("- Quad9 `NXDOMAIN` repeats varied: `eighteen` 13×5143 B no EDE, 4×5191 B noAD + EDE 29 negative cache, 3×5191 B AD + EDE 29; `nineteen` 16×5535 B no AD, 4×5583 B AD + EDE 29; `quantum-pentagon` 11×17189 B AD, 9×17250 B AD + EDE 29 aggressive NSEC cache; `9teen-bind` 19×8822 B AD, 1×8883 B AD + EDE 29. EDE 29 adds 48 B (naming) or 61 B (synthesis).")
    lines.append("- NS-Global `nx-dedup-measure-20261220` NXDOMAIN wire sizes (primary / NS-Global, same RRSIG counts and payload sizes): thirteen 431/451, eighteen 5143/5163, nineteen 5535/5555, draft07 8515/8559, pentagon 17189/17242, 9teen 8822/8836. Positive-query wire sizes matched primary at both NS-Global endpoints (23.128.97.53 and collector 204.87.183.53).")
    lines.append("- Google returned RRSIG records in varying order on some mixed-alg/RRSIG responses (quantum-pentagon A/AAAA/DNSKEY and 9teen A/AAAA/TXT/DNSKEY); wire sizes were stable and RRSIG payload totals identical.")
    lines.append("- All statuses: positive queries NOERROR, nx-dedup queries NXDOMAIN across all 125 measurements. No failed/timed-out measurement.")
    lines.append("")
    lines.append("### RRSIG payload byte facts (live and snapshot)")
    lines.append("")
    lines.append("| Zone | Live RRSIG payload bytes by query | Evidence signed snapshot |")
    lines.append("|---|---|---|")
    lines.append("| `thirteen.postquantum.love` | A/AAAA/DNSKEY/NXDOMAIN: 13=64 B (NXDOMAIN 2×64 B) | 9×64 B |")
    lines.append("| `eighteen.postquantum.love` | A/AAAA/DNSKEY: 18=2420 B; NXDOMAIN authority 2×2420 B | 9×2420 B |")
    lines.append("| `nineteen.postquantum.love` | A/AAAA: 19=2616 B; DNSKEY 19=2568 B; NXDOMAIN 2×2616 B | after-draft07 snapshot 8×2616 B, 1×2568 B |")
    lines.append("| `draft07.postquantum.love` | A/AAAA: 19=2696 B; DNSKEY 19=2568 B; NXDOMAIN 3×2696 B | 8×2616 B, 1×2568 B (pre-live snapshot); live 2696 B reflects current signing |")
    lines.append("| `quantum-pentagon.postquantum.love` | A/AAAA: 13/17/23=64 B each, 18=2420 B, 19=2697 B; DNSKEY 19=2569 B; NXDOMAIN 3×(same 5-alg set)=15 RRSIGs | 10 each alg 13/17/18/23; 19: 2×2569 B, 8×2617 B |")
    lines.append("| `9teen-bind.outbackup.love` | A/AAAA/TXT: 13=64 B + 19=2680 B; DNSKEY 13=64 B + 19=2568 B; NXDOMAIN 3×(13=64+19=2680 B) | 35×13=64 B; 35×19: 32×2680, 1×2600, 2×2568 B |")
    lines.append("")
    lines.append("Note: live `draft07` alg19 A/AAAA RRSIG payload is 2696 B, while the 2026-12-17 evidence snapshot had 2616 B; live nineteen A/AAAA is 2616 B and pentagon 19 is 2697 B. The evidence snapshot values are cited as captured; live values are the 2026-12-20 observation.")
    lines.append("")
    lines.append("### AD flags at public resolvers (live, 20 repeats each)")
    lines.append("")
    lines.append("| Zone | Cloudflare AD | Google AD | Quad9 AD |")
    lines.append("|---|---:|---:|---:|")
    for z in zone_order:
        row = [z]
        for srv in ["cloudflare-1.1.1.1", "google-8.8.8.8", "quad9-9.9.9.9"]:
            ms = [m for m in measurements.values() if m["zone"] == z and m["server_label"] == srv]
            ad = sum(m["ad_returns"] for m in ms)
            tot = sum(m["repeats"] for m in ms)
            row.append(f"{ad}/{tot}")
        lines.append(f"| `{row[0]}` | {row[1]} | {row[2]} | {row[3]} |")
    lines.append("")
    lines.append("Per-query detail: Cloudflare AD 20/20 on thirteen, eighteen, quantum-pentagon and 9teen-bind; 0/20 on nineteen and draft07 (EDE 1). Google AD 20/20 on thirteen, quantum-pentagon and 9teen-bind; 0/20 on eighteen, nineteen and draft07. Quad9 AD 20/20 on thirteen, quantum-pentagon and 9teen-bind for positive/TXT/DNSKEY queries; 0/20 on eighteen, nineteen and draft07 positives; Quad9 NXDOMAIN eighteen 3/20 AD and nineteen 4/20 AD on EDE 29 cached replies; Quad9 NXDOMAIN 9teen 20/20 AD. Authoritative servers returned no AD.")
    lines.append("")
    lines.append("## Latency (network-dependent, variable)")
    lines.append("")
    lines.append("All 20 repeats per measurement are recorded in `summary.json` and `live_measurements.json` "
                 "(`latency_query_time_ms.raw`), with per-repeat timestamps and wall times in `live_repeats.jsonl`. "
                 "Dig `Query time` is integer milliseconds. Public resolver samples are cache-hit samples; "
                 "authoritative primary/secondary samples traverse the public IPv4 path from R710. Summary for the apex `A` query (ms, min/median/max):")
    lines.append("")
    lines.append("| Zone | auth primary | auth NS-Global | Cloudflare | Google | Quad9 |")
    lines.append("|---|---:|---:|---:|---:|---:|")
    for z in zone_order:
        label = "A"
        vals = []
        for srv in ["auth-primary", "auth-secondary-ns-global", "cloudflare-1.1.1.1", "google-8.8.8.8", "quad9-9.9.9.9"]:
            ms = [m for m in measurements.values() if m["zone"] == z and m["server_label"] == srv and m["qtype"] == "A" and not m["qname"].startswith("nx-dedup")]
            lat = ms[0]["latency_query_time_ms"]
            vals.append(f"{lat['min']}/{lat['median']}/{lat['max']}")
        lines.append(f"| `{z}` | " + " | ".join(vals) + " |")
    lines.append("")
    lines.append("Observed latency outliers in individual repeats (present in raw arrays): Cloudflare nineteen AAAA 900 ms, Cloudflare 9teen DNSKEY 923 ms, Quad9 9teen A 1116 ms, Quad9 9teen TXT 1803 ms; most samples were 3–40 ms at anycast resolvers and 112–126 ms at Love primary (9teen-bind) or 15–38 ms at Onesies primary.")
    lines.append("")
    lines.append("## `9teen-bind.outbackup.love` evidence and live checks")
    lines.append("")
    lines.append("- Live serial `2026122004`; authoritative `eminem.outbackup.love` `103.100.37.56` and `ns-global.kjsl.com` `23.128.97.53`; parent DS13 `35700 13 2` only (DS19 refused by parent API per evidence README).")
    lines.append("- Live wire: A 2928 B (RRSIG 13=64 + 19=2680), AAAA 2940 B (64+2680), seal TXT 2996 B (64+2680), DNSKEY 5616 B (64+2568), NXDOMAIN 8822 B primary / 8836 B NS-Global (6 RRSIGs: 3×64 + 3×2680). Public Cloudflare/Google/Quad9 returned AD 20/20 on all five query types; all returned both RRSIG algorithms.")
    lines.append("- Evidence signed zone `alg19-bind-live-20261220/9teen-bind-2026122004.signed` is 143,855 B (unsigned 1,426 B), 113 records, 70 RRSIGs: 35 alg13 (64 B each) and 35 alg19 (32×2680 B, 1×2600 B, 2×2568 B). All alg19 signatures carry Flags `0x0000` and full signature lengths. No condensed-only RRSIGs (76–108 B) are present; the dedup fixture `alg19-draft07-ldns-20261217/dedup-zone.signed` contains condensed 76/92/108 B entries. The live zone uses full, non-deduplicated signatures.")
    lines.append("- BIND journal excerpt `outbox/bind-alg19-draft07-upstream-20261219/evidence/alg19-bind-live-20261219/live-config.txt` (JOURNAL section) records AXFR from `204.87.183.53` for serial `2026121902`: two transfers at Dec 19 20:24:53 and 20:26:07, each `2 messages, 43 records, 39152 bytes, 0.001 secs`. The excerpt labels these AXFR (not IXFR). No AXFR/IXFR journal excerpt for serial 2026122004 was found.")
    lines.append("- Query traffic: no authoritative query-count logs found in the evidence reviewed; the journal records AXFR events only (2 transfers, 43 records, 39,152 bytes each). No query counts inferred. This measurement run itself sent 125 measurement configs × 20 repeats = 2,500 repeat queries, 125 UDP probes, 25 collector parity queries and preflight NS/SOA/DS/TXT queries.")
    lines.append("")
    lines.append("## Existing resolver-validation matrix evidence")
    lines.append("")
    lines.append("- `alg19-resolver-matrix-20261215-refresh` (2026-12-15T10:12:42Z, `matrix.md`/`matrix.json`):")
    lines.append("  - Valid 18-only zones (`eighteen`, `nsec3-18`, `wildcard18`): Cloudflare AD, Google noAD, Quad9 noAD, stock BIND 9.21.28 AD, stock Unbound 1.21.0 noAD, patched Unbound AD.")
    lines.append("  - Valid 19-only zones (`nineteen`, `rollover19`, `nsec3-19`, `wildcard19`): Cloudflare noAD (EDE 1 unsupported), Google noAD, Quad9 noAD, stock BIND noAD, stock Unbound noAD, patched Unbound AD.")
    lines.append("  - Valid 13+18+19 (`quanta-classic`) and 13+19 (`3teen-9teen`): all six resolvers returned AD through the algorithm-13 path.")
    lines.append("  - Valid 18+19 (`quantum-jewels`): Cloudflare AD, Google noAD, Quad9 noAD, stock BIND AD, stock Unbound noAD, patched Unbound AD.")
    lines.append("  - Fault zones: Cloudflare/stock BIND/patched Unbound SERVFAIL for invalid/expired/future/bad-key/bad-ds algorithm-18 zones; Google/Quad9/stock Unbound returned NOERROR noAD (algorithm 18 outside their validated chain). For algorithm-19 faults, patched Unbound SERVFAIL; Cloudflare/Google/Quad9/stock BIND/stock Unbound returned NOERROR noAD (Cloudflare EDE 1). Policy `upgrade19` SERVFAIL at all inspected resolvers; `downgrade19` accepted with AD via 13 path by public resolvers and stock BIND/Unbound; patched Unbound SERVFAIL on all four policy zones.")
    lines.append("- `postquantum-love-20261216` (`matrix.md`/`matrix.json`, `delv.txt`): Cloudflare AD for 13,14,15,18 and mixed zones with supported path; Google AD for 13,14,15 and mixed with 13; Quad9 AD for 13,14,15,16 and mixed with supported path; patched Unbound AD all ten; `delv @1.1.1.1` fully validated 13,14,15,16 and unsigned answer for eighteen/nineteen.")
    lines.append("- `quantum-pentagon-20261216/resolver-ad.txt`: Cloudflare, Google, Quad9 and lab-host patched Unbound all NOERROR AD with five RRSIGs 13,17,18,19,23; authoritative noAD.")
    lines.append("- `alg19-draft07-zone-20261217/resolver-matrix.txt` and `alg19-draft07-cutover-20261217/after-resolver-matrix.txt`: Cloudflare/Google/Quad9 NOERROR without AD with algorithm-19 RRSIG present; draft-05 patched Unbound SERVFAIL; draft-07 patched Unbound NOERROR AD.")
    lines.append("- `alg19-bind-live-20261219/public-validation.txt` (2026-12-19): Cloudflare and Google AD 3/3 for A, AAAA, www A, mint TXT and NXDOMAIN; patched Unbound 3/3 AD; Quad9 mixed during DS cache rollout (A 1/3 AD, AAAA 1/3, www A 2/3, mint TXT 3/3, NXDOMAIN 3/3; follow-up A 2/4 AD on 9.9.9.9 and 1/4 AD on 149.112.112.112); all answers returned RRSIG 13 and 19. `alg19-bind-live-20261220/propagation-summary-20261220.md` records Cloudflare, Google and Quad9 AD for serial 2026122004.")
    lines.append("- Live observation today adds: Cloudflare AD on eighteen (20/20) and noAD+EDE1 on nineteen/draft07; Google/Quad9 noAD on eighteen/nineteen/draft07; all three public resolvers AD on thirteen, pentagon and 9teen-bind.")
    lines.append("")
    lines.append("## Files")
    lines.append("")
    lines.append("- `summary.md`, `summary.json` — this summary and structured summary with full latency raw repeats.")
    lines.append("- `live_measurements.json` — full parsed measurements incl. every repeat and RRSIG details.")
    lines.append("- `live_repeats.jsonl` — one JSON record per repeat (2,500 lines).")
    lines.append("- `raw/dig-<zone>.log` — raw dig outputs for probes, repeats and parity queries (~18 MB).")
    lines.append("- `preflight.txt`, `preflight.json` — NS/A/AAAA/SOA/DS/TXT preflight raw and parsed.")
    lines.append("- `evidence_summary.json` — structured existing-evidence summary.")
    lines.append("- `measure_live.py`, `reparse_raw.py`, `build_summary.py` — measurement and summary scripts.")
    lines.append("")
    with open(os.path.join(OUT, "summary.md"), "w") as fh:
        fh.write("\n".join(lines))
    print("wrote evidence_summary.json, summary.json, summary.md")


if __name__ == "__main__":
    main()
