#!/usr/bin/env python3
"""Re-parse saved raw dig logs to enrich live_measurements.json with EDE and
canonical wire variants without sending any new queries."""
import json
import os
import re
import sys
import statistics

OUT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, OUT)
import measure_live as m


def parse_header(line):
    # ===== t=... zone=... server=... role=... qname=... qtype=... repeat=... transport=...
    d = {}
    for k, v in re.findall(r"(\w+)=([^ ]+)", line):
        d[k] = v
    return d


def variant_key_from_row(r):
    sig_key = tuple(sorted((x.get("section"), x.get("type_covered"), x.get("alg"), x.get("raw_bytes"),
                            x.get("keytag")) for x in r["rrsigs"]))
    return (r["status"], tuple(sorted(r["flags"])), r["msg_size"], tuple(r.get("ede", [])), sig_key)


def make_variant(r):
    return {
        "count": 1,
        "status": r["status"],
        "flags": r["flags"],
        "msg_size": r["msg_size"],
        "ad": r["ad"],
        "aa": r["aa"],
        "tc": r["tc"],
        "edns_udp": r.get("edns_udp"),
        "ede": r.get("ede", []),
        "rrsig_count": len(r["rrsigs"]),
        "rrsigs": [{k: x.get(k) for k in ("section", "owner", "type_covered", "alg", "keytag", "raw_bytes")}
                   for x in r["rrsigs"]],
        "answer_count": r["answer_count"],
        "authority_count": r["authority_count"],
    }


def aggregate(rows, mrec):
    variants = {}
    ordered_sig_forms = {}
    for r in rows:
        key = variant_key_from_row(r)
        if key not in variants:
            variants[key] = make_variant(r)
        else:
            variants[key]["count"] += 1
        of = tuple((x.get("type_covered"), x.get("alg"), x.get("raw_bytes"), x.get("keytag")) for x in r["rrsigs"])
        ordered_sig_forms[of] = ordered_sig_forms.get(of, 0) + 1
    rep = max(variants.values(), key=lambda v: v["count"]) if variants else None
    lat = m.summarize_latency([r["query_time_ms"] for r in rows if r["query_time_ms"] is not None])
    wall = m.summarize_latency([r["wall_ms"] for r in rows if r["wall_ms"] is not None])
    msg_sizes = sorted(set(r["msg_size"] for r in rows if r["msg_size"] is not None))
    statuses = {}
    flags_counts = {}
    ede_counts = {}
    ad_count = 0
    for r in rows:
        statuses[r["status"]] = statuses.get(r["status"], 0) + 1
        fl = " ".join(sorted(r["flags"]))
        flags_counts[fl] = flags_counts.get(fl, 0) + 1
        if r["ad"]:
            ad_count += 1
        ek = tuple(r.get("ede", []))
        ede_counts[str(list(ek))] = ede_counts.get(str(list(ek)), 0) + 1
    mrec["wire_observation"] = {
        "deterministic_in_repeats": len(variants) == 1,
        "msg_sizes_seen": msg_sizes,
        "representative_msg_size": rep["msg_size"] if rep else None,
        "representative_status": rep["status"] if rep else None,
        "representative_flags": rep["flags"] if rep else None,
        "representative_rrsig_count": len(rep["rrsigs"]) if rep else 0,
        "representative_rrsigs": rep["rrsigs"] if rep else [],
        "rrsig_raw_bytes_all": [x["raw_bytes"] for x in (rep["rrsigs"] if rep else [])],
        "variants": sorted(variants.values(), key=lambda v: -v["count"]),
        "rrsig_order_stable": len(ordered_sig_forms) == 1,
        "rrsig_order_variants": [
            {"count": c, "rrsig_order": [f"{t}:{a}:{n}" for (t, a, n, k) in of]}
            for of, c in sorted(ordered_sig_forms.items(), key=lambda kv: -kv[1])
        ],
    }
    mrec["status_counts"] = statuses
    mrec["flags_counts"] = flags_counts
    mrec["ede_counts"] = ede_counts
    mrec["ad_returns"] = ad_count
    mrec["latency_query_time_ms"] = lat
    mrec["latency_wall_ms_including_dig_startup"] = wall
    mrec["raw_repeats"] = rows
    mrec["first_utc"] = rows[0]["timestamp_utc"]
    mrec["last_utc"] = rows[-1]["timestamp_utc"]


def main():
    data = json.load(open(os.path.join(OUT, "live_measurements.json")))
    rawdir = os.path.join(OUT, "raw")
    rebuilt = {}
    probes = {}
    parity = {}
    for fn in sorted(os.listdir(rawdir)):
        if not fn.endswith(".log"):
            continue
        txt = open(os.path.join(rawdir, fn)).read()
        # Split on headers, keeping header text.
        parts = re.split(r"(?m)^===== ", txt)
        for part in parts[1:]:
            header, _, body = part.partition("\n")
            h = parse_header(header)
            p = m.parse_dig(body)
            if "repeat" in h and "qname" in h and "server" in h and "role" in h:
                key = f"{h['server']}|{h['qname']}|{h['qtype']}"
                row = None
                # locate existing measurement by zone+key
                for mk, mrec in data["measurements"].items():
                    if mk == key and mrec["zone"] == h["zone"]:
                        row = {
                            "repeat": int(h["repeat"]),
                            "timestamp_utc": h["t"],
                            "status": p["status"], "flags": p["flags"],
                            "ad": "ad" in p["flags"], "aa": "aa" in p["flags"], "tc": "tc" in p["flags"],
                            "msg_size": p["msg_size"], "query_time_ms": p["query_time_ms"],
                            "wall_ms": next((x["wall_ms"] for x in mrec["raw_repeats"]
                                             if x["repeat"] == int(h["repeat"]) and x["timestamp_utc"] == h["t"]), None),
                            "answer_count": p["answer_count"], "authority_count": p["authority_count"],
                            "additional_count": p["additional_count"],
                            "ede": p["ede"], "edns_udp": p["edns_udp"],
                            "rrsigs": p["rrsigs"], "failed": p["failed"],
                        }
                        rebuilt.setdefault((h["zone"], key), []).append(row)
                        break
            elif "PROBE_UDP" in header and "qname" in h and "server" in h and "role" in h:
                key = f"{h['server']}|{h['qname']}|{h['qtype']}"
                probes[(h["zone"], key)] = {
                    "truncated": "tc" in p["flags"],
                    "tc_flag": "tc" in p["flags"],
                    "status": p["status"], "flags": p["flags"],
                    "msg_size": p["msg_size"], "query_time_ms": p["query_time_ms"],
                    "rrsig_count": len(p["rrsigs"]),
                    "rrsig_raw_bytes": [x.get("raw_bytes") for x in p["rrsigs"]],
                    "ede": p["ede"], "edns_udp": p["edns_udp"],
                }
            elif "parity" in header and "server" in h and "qname" in h:
                key = f"{h['server']}|{h['qname']}|{h['qtype']}"
                parity[key] = {
                    "status": p["status"], "flags": p["flags"], "msg_size": p["msg_size"],
                    "rrsig_raw_bytes": [x.get("raw_bytes") for x in p["rrsigs"]],
                    "rrsig_count": len(p["rrsigs"]),
                    "ede": p["ede"], "edns_udp": p["edns_udp"],
                }

    # Enforce that all 20 repeats were captured for each measurement.
    for (zone, key), rows in rebuilt.items():
        rows.sort(key=lambda r: r["repeat"])
        mrec = data["measurements"][key]
        assert mrec["zone"] == zone
        assert len(rows) == mrec["repeats"], (key, len(rows), mrec["repeats"])
        if (zone, key) in probes:
            mrec["udp_probe"] = probes[(zone, key)]
        aggregate(rows, mrec)
    data["parity_ns_global_collector_204_87_183_53"] = parity
    with open(os.path.join(OUT, "live_measurements.json"), "w") as fh:
        json.dump(data, fh, indent=2)
    with open(os.path.join(OUT, "live_repeats.jsonl"), "w") as fh:
        for key, mrec in data["measurements"].items():
            for r in mrec["raw_repeats"]:
                rec = {
                    "measurement": key,
                    "zone": mrec["zone"], "server_label": mrec["server_label"],
                    "server_ip": mrec["server_ip"], "role": mrec["role"],
                    "qname": mrec["qname"], "qtype": mrec["qtype"],
                    "transport": mrec["full_response_transport"],
                    "repeat": r["repeat"], "timestamp_utc": r["timestamp_utc"],
                    "status": r["status"], "flags": r["flags"], "ad": r["ad"],
                    "msg_size": r["msg_size"], "query_time_ms": r["query_time_ms"],
                    "wall_ms": r["wall_ms"],
                    "answer_count": r["answer_count"], "authority_count": r["authority_count"],
                    "rrsig_count": len(r["rrsigs"]),
                    "rrsig_raw_bytes": [x.get("raw_bytes") for x in r["rrsigs"]],
                    "rrsig_algs": [x.get("alg") for x in r["rrsigs"]],
                    "ede": r["ede"],
                }
                fh.write(json.dumps(rec) + "\n")
    print("reparsed", len(rebuilt), "measurements; wrote live_measurements.json")


if __name__ == "__main__":
    main()
