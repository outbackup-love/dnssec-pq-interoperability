#!/usr/bin/env python3
"""Read-only live DNS measurements for algorithm 18 vs 19 zones.

Writes raw dig outputs and structured JSON under the directory containing this
script (live/). Sends only DNS queries (A/AAAA/TXT/DNSKEY/NS/SOA); makes no
changes to any server, zone or service.
"""
import base64
import concurrent.futures
import datetime
import hashlib
import json
import os
import re
import statistics
import subprocess
import sys
import time

OUT = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(OUT, "raw")
os.makedirs(RAW, exist_ok=True)

REPEATS = int(os.environ.get("DEDUP_LIVE_REPEATS", "20"))
PUBLIC_TIMEOUT = 5
DIG = "/usr/bin/dig"
DIG_VERSION = "9.20.30"

ZONES = [
    {
        "zone": "thirteen.postquantum.love",
        "queries": [
            ("thirteen.postquantum.love", "A"),
            ("thirteen.postquantum.love", "AAAA"),
            ("thirteen.postquantum.love", "DNSKEY"),
            ("nx-dedup-measure-20261220.thirteen.postquantum.love", "A"),
        ],
        "expected_auth": ["ns.postquantum.love", "ns-global.kjsl.com"],
        "primary_ip": "139.99.227.152",
    },
    {
        "zone": "eighteen.postquantum.love",
        "queries": [
            ("eighteen.postquantum.love", "A"),
            ("eighteen.postquantum.love", "AAAA"),
            ("eighteen.postquantum.love", "DNSKEY"),
            ("nx-dedup-measure-20261220.eighteen.postquantum.love", "A"),
        ],
        "expected_auth": ["ns.postquantum.love", "ns-global.kjsl.com"],
        "primary_ip": "139.99.227.152",
    },
    {
        "zone": "nineteen.postquantum.love",
        "queries": [
            ("nineteen.postquantum.love", "A"),
            ("nineteen.postquantum.love", "AAAA"),
            ("nineteen.postquantum.love", "DNSKEY"),
            ("nx-dedup-measure-20261220.nineteen.postquantum.love", "A"),
        ],
        "expected_auth": ["ns.postquantum.love", "ns-global.kjsl.com"],
        "primary_ip": "139.99.227.152",
    },
    {
        "zone": "draft07.postquantum.love",
        "queries": [
            ("draft07.postquantum.love", "A"),
            ("draft07.postquantum.love", "AAAA"),
            ("draft07.postquantum.love", "DNSKEY"),
            ("nx-dedup-measure-20261220.draft07.postquantum.love", "A"),
        ],
        "expected_auth": ["ns.postquantum.love", "ns-global.kjsl.com"],
        "primary_ip": "139.99.227.152",
    },
    {
        "zone": "quantum-pentagon.postquantum.love",
        "queries": [
            ("quantum-pentagon.postquantum.love", "A"),
            ("quantum-pentagon.postquantum.love", "AAAA"),
            ("quantum-pentagon.postquantum.love", "DNSKEY"),
            ("nx-dedup-measure-20261220.quantum-pentagon.postquantum.love", "A"),
        ],
        "expected_auth": ["ns.postquantum.love", "ns-global.kjsl.com"],
        "primary_ip": "139.99.227.152",
    },
    {
        "zone": "9teen-bind.outbackup.love",
        "queries": [
            ("9teen-bind.outbackup.love", "A"),
            ("9teen-bind.outbackup.love", "AAAA"),
            ("seal.9teen-bind.outbackup.love", "TXT"),
            ("9teen-bind.outbackup.love", "DNSKEY"),
            ("nx-dedup-measure-20261220.9teen-bind.outbackup.love", "A"),
        ],
        "expected_auth": ["eminem.outbackup.love", "ns-global.kjsl.com"],
        "primary_ip": "103.100.37.56",
    },
]

RESOLVERS = [
    ("cloudflare-1.1.1.1", "1.1.1.1", "recursive"),
    ("google-8.8.8.8", "8.8.8.8", "recursive"),
    ("quad9-9.9.9.9", "9.9.9.9", "recursive"),
]


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def run_dig(args, timeout=15):
    cmd = [DIG] + args
    t0 = time.perf_counter()
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, text=True)
        out = p.stdout
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or "") + "\n;; subprocess timeout\n"
    wall_ms = (time.perf_counter() - t0) * 1000.0
    return cmd, out, wall_ms


def parse_dig(out):
    res = {
        "status": None,
        "flags": [],
        "answer_count": None,
        "authority_count": None,
        "additional_count": None,
        "msg_size": None,
        "query_time_ms": None,
        "rrsigs": [],
        "answer_records": [],
        "authority_records": [],
        "ede": [],
        "edns_udp": None,
        "failed": False,
    }
    m = re.search(r"EDNS: version: \d+, flags: ([^;]*); udp: (\d+)", out)
    if m:
        res["edns_udp"] = int(m.group(2))
    res["ede"] = [ln.strip()[1:].strip() for ln in out.splitlines()
                  if ln.startswith(";") and not ln.startswith(";;") and "EDE:" in ln]
    m = re.search(r"status: ([A-Z]+), id:", out)
    if m:
        res["status"] = m.group(1)
    m = re.search(r"flags: ([^;]*); QUERY: (\d+), ANSWER: (\d+), AUTHORITY: (\d+), ADDITIONAL: (\d+)", out)
    if m:
        res["flags"] = m.group(1).split()
        res["answer_count"] = int(m.group(3))
        res["authority_count"] = int(m.group(4))
        res["additional_count"] = int(m.group(5))
    m = re.search(r"MSG SIZE\s+rcvd:\s+(\d+)", out)
    if m:
        res["msg_size"] = int(m.group(1))
    m = re.search(r"Query time:\s+(\d+)\s+msec", out)
    if m:
        res["query_time_ms"] = int(m.group(1))
    if not m or res["status"] is None:
        if "no servers could be reached" in out or "connection timed out" in out or "communications error" in out:
            res["failed"] = True

    # Parse ANSWER and AUTHORITY sections with continuation-line joining.
    sections = {}
    cur_section = None
    cur_recs = []
    def flush():
        if cur_section is not None:
            sections.setdefault(cur_section, []).extend(cur_recs)
    for line in out.splitlines():
        if line.startswith(";; ") and line.strip().endswith("SECTION:"):
            flush()
            cur_section = line.strip().strip(";: ").split()[0].lower()  # answer/authority/additional
            cur_recs = []
            continue
        if line.startswith(";;") or line.startswith(";"):
            if line.startswith(";;") and not line.strip().endswith("SECTION:"):
                flush(); cur_section = None; cur_recs = []
            continue
        if not line.strip():
            flush(); cur_section = None; cur_recs = []
            continue
        if cur_section in ("answer", "authority"):
            if line[0] in " \t" and cur_recs:
                cur_recs[-1] = cur_recs[-1] + " " + line.strip()
            else:
                cur_recs.append(line.strip())
    flush()

    for sec_name, key in (("answer", "answer_records"), ("authority", "authority_records")):
        for rec in sections.get(sec_name, []):
            f = rec.split()
            if len(f) < 4:
                continue
            owner, rtype = f[0], f[3]
            res[key].append({"owner": owner, "type": rtype})
            if rtype == "RRSIG" and len(f) >= 12:
                try:
                    type_covered = f[4]
                    alg = int(f[5])
                    keytag = int(f[10])
                    b64 = "".join(f[12:])
                    raw = base64.b64decode(b64)
                    res["rrsigs"].append({
                        "section": sec_name,
                        "owner": owner,
                        "type_covered": type_covered,
                        "alg": alg,
                        "keytag": keytag,
                        "b64_chars": len(b64),
                        "raw_bytes": len(raw),
                        "raw_sha256_prefix": hashlib.sha256(raw).hexdigest()[:16],
                    })
                except Exception as e:
                    res["rrsigs"].append({
                        "section": sec_name, "owner": owner,
                        "type_covered": f[4] if len(f) > 4 else None,
                        "alg": int(f[5]) if len(f) > 5 and f[5].isdigit() else None,
                        "error": str(e), "raw_bytes": None,
                    })
    return res


def parse_rrsig_text(out):
    return parse_dig(out)["rrsigs"]


def dig_args(server, qname, qtype, tcp=False, ignore_udp=False, norecurse=False):
    args = [f"@{server}", "+dnssec", "+time=5", "+tries=1", "+bufsize=1232", "+nocookie"]
    args.append("+tcp" if tcp else "+notcp")
    if ignore_udp:
        args.append("+ignore")
    if norecurse:
        args.append("+norecurse")
    args += [qname, qtype, "+cmd", "+comments", "+question", "+answer", "+authority", "+stats"]
    return args


def summarize_latency(vals):
    if not vals:
        return {"n": 0, "raw": []}
    s = sorted(vals)
    n = len(s)
    # median via statistics.median; p95 nearest-rank for small n
    p95_idx = min(n - 1, int((0.95 * n) + 0.999999) - 1)
    return {
        "n": n,
        "raw": vals,
        "min": min(vals),
        "median": statistics.median(vals),
        "max": max(vals),
        "mean": round(sum(vals) / n, 3),
        "p95": s[p95_idx],
    }


def preflight():
    lines = []
    data = {"started_utc": utcnow(), "zones": {}}
    def add(title, server, qname, qtype, extra=None):
        args = [f"@{server}", "+time=5", "+tries=1", "+nocookie"]
        if extra:
            args += extra
        args += [qname, qtype, "+cmd", "+comments", "+question", "+answer", "+authority", "+stats"]
        cmd, out, wall = run_dig(args)
        lines.append("===== " + title + " | " + " ".join(cmd[1:]) + "\n" + out + "\n")
        return out, parse_dig(out)

    # Resolve NS host addresses and parent delegation views.
    for name, rtype in [
        ("ns.postquantum.love", "A"), ("ns.postquantum.love", "AAAA"),
        ("ns-global.kjsl.com", "A"), ("ns-global.kjsl.com", "AAAA"),
        ("eminem.outbackup.love", "A"), ("eminem.outbackup.love", "AAAA"),
    ]:
        out, p = add(f"resolve {name} {rtype}", "1.1.1.1", name, rtype)
        data.setdefault("ns_host_addresses", {})[f"{name}|{rtype}"] = {
            "answer": [rec for rec in out.splitlines() if re.match(r"^\S+\s+\d+\s+IN\s+" + rtype + r"\s", rec)],
            "parsed_msg_size": p["msg_size"],
        }

    for z in ZONES:
        zone = z["zone"]
        zd = {"zone": zone, "captured_utc": utcnow()}
        # NS via public resolver and via primary auth
        out_ns, p_ns = add(f"NS {zone} via 1.1.1.1", "1.1.1.1", zone, "NS")
        ns_answers = []
        for rec in p_ns.get("answer_records", []):
            if rec["type"] == "NS":
                # re-extract rdata from raw output lines
                pass
        ns_lines = []
        for line in out_ns.splitlines():
            if re.match(r"^" + re.escape(zone) + r"\.\s+\d+\s+IN\s+NS\s+", line):
                ns_lines.append(line.split()[-1])
        zd["ns_from_resolver_1_1_1_1"] = ns_lines
        out_soa, p_soa = add(f"SOA {zone} via primary auth", z["primary_ip"], zone, "SOA")
        soa_lines = []
        for line in out_soa.splitlines():
            if re.match(r"^" + re.escape(zone) + r"\.\s+\d+\s+IN\s+SOA\s+", line):
                soa_lines.append(line.strip())
        zd["soa_primary_auth"] = soa_lines
        if soa_lines:
            fields = soa_lines[0].split()
            # SOA rdata starts at first token after class: mname rname serial ...
            try:
                idx = fields.index("SOA")
                zd["soa_mname"] = fields[idx + 1]
                zd["soa_rname"] = fields[idx + 2]
                zd["serial"] = fields[idx + 3]
            except Exception:
                pass
        # NS via primary auth
        out_nsa, p_nsa = add(f"NS {zone} via primary auth", z["primary_ip"], zone, "NS")
        ns_auth = []
        for line in out_nsa.splitlines():
            if re.match(r"^" + re.escape(zone) + r"\.\s+\d+\s+IN\s+NS\s+", line):
                ns_auth.append(line.split()[-1])
        zd["ns_from_primary_auth"] = ns_auth
        zd["ns_aa"] = "aa" in p_nsa["flags"]
        zd["primary_msg_size_soa"] = p_soa["msg_size"]
        zd["zone_soa_rrsig"] = [
            {k: r[k] for k in ("section", "type_covered", "alg", "keytag", "raw_bytes")}
            for r in p_soa["rrsigs"]
        ]
        # Parent DS view from public resolver (read-only)
        out_ds, p_ds = add(f"DS {zone} via 1.1.1.1", "1.1.1.1", zone, "DS")
        ds_lines = []
        for line in out_ds.splitlines():
            if re.match(r"^" + re.escape(zone) + r"\.\s+\d+\s+IN\s+DS\s+", line):
                ds_lines.append(" ".join(line.split()[:8]))
        zd["ds_from_resolver_1_1_1_1"] = ds_lines

        # Apex TXT probe: record whether TXT is present (NODATA vs answer).
        out_txt, p_txt = add(f"TXT {zone} via primary auth", z["primary_ip"], zone, "TXT")
        zd["apex_txt_status"] = p_txt["status"]
        zd["apex_txt_answer_records"] = [r["type"] for r in p_txt["answer_records"]]
        zd["apex_txt_rrsig_count"] = len(p_txt["rrsigs"])
        data["zones"][zone] = zd
    data["finished_utc"] = utcnow()
    with open(os.path.join(OUT, "preflight.txt"), "w") as fh:
        fh.write("\n".join(lines))
    with open(os.path.join(OUT, "preflight.json"), "w") as fh:
        json.dump(data, fh, indent=2)
    return data


def measure_one(zone_cfg, server_label, server_ip, role, qname, qtype, raw_fh):
    zone = zone_cfg["zone"]
    # Use normal stub-resolver RD=1 for every server (authoritative servers still
    # answer with aa and without ra). This makes authoritative and recursive wire
    # responses comparable for the same question.
    norecurse = False
    # UDP probe without TCP fallback, to record truncation behaviour.
    probe_cmd, probe_out, probe_wall = run_dig(
        dig_args(server_ip, qname, qtype, tcp=False, ignore_udp=True, norecurse=norecurse)
    )
    probe_parsed = parse_dig(probe_out)
    raw_fh.write("===== t=%s zone=%s server=%s role=%s qname=%s qtype=%s PROBE_UDP cmd=%s\n%s\n" % (
        utcnow(), zone, server_label, role, qname, qtype, " ".join(probe_cmd), probe_out))

    truncated = ("tc" in probe_parsed["flags"]) or probe_parsed["failed"] or probe_parsed["status"] is None
    transport = "tcp" if truncated else "udp"
    use_tcp = (transport == "tcp")

    repeat_rows = []
    raw_first_saved = False
    for i in range(REPEATS):
        ts = utcnow()
        cmd, out, wall_ms = run_dig(dig_args(server_ip, qname, qtype, tcp=use_tcp, norecurse=norecurse))
        p = parse_dig(out)
        raw_fh.write("===== t=%s zone=%s server=%s role=%s qname=%s qtype=%s repeat=%d transport=%s cmd=%s\n%s\n" % (
            ts, zone, server_label, role, qname, qtype, i + 1, transport, " ".join(cmd), out))
        row = {
            "repeat": i + 1,
            "timestamp_utc": ts,
            "status": p["status"],
            "flags": p["flags"],
            "ad": "ad" in p["flags"],
            "aa": "aa" in p["flags"],
            "tc": "tc" in p["flags"],
            "msg_size": p["msg_size"],
            "query_time_ms": p["query_time_ms"],
            "wall_ms": round(wall_ms, 3),
            "answer_count": p["answer_count"],
            "authority_count": p["authority_count"],
            "additional_count": p["additional_count"],
            "rrsigs": p["rrsigs"],
            "failed": p["failed"],
        }
        repeat_rows.append(row)
        # tiny pause to avoid bursty public-resolver traffic
        if role != "authoritative":
            time.sleep(0.02)

    # Aggregate deterministic wire observations vs variable latency.
    variants = {}
    for r in repeat_rows:
        sig_key = tuple((x.get("section"), x.get("type_covered"), x.get("alg"), x.get("raw_bytes"),
                         x.get("keytag")) for x in r["rrsigs"])
        key = (r["status"], tuple(sorted(r["flags"])), r["msg_size"], sig_key)
        v = variants.setdefault(key, {
            "count": 0, "status": r["status"], "flags": r["flags"],
            "msg_size": r["msg_size"], "ad": r["ad"], "aa": r["aa"], "tc": r["tc"],
            "rrsig_count": len(r["rrsigs"]),
            "rrsigs": [{k: x.get(k) for k in ("section", "owner", "type_covered", "alg", "keytag", "raw_bytes")}
                       for x in r["rrsigs"]],
            "answer_count": r["answer_count"], "authority_count": r["authority_count"],
        })
        v["count"] += 1
    # Representative response = most common variant
    rep = max(variants.values(), key=lambda v: v["count"]) if variants else None
    lat = summarize_latency([r["query_time_ms"] for r in repeat_rows if r["query_time_ms"] is not None])
    wall = summarize_latency([r["wall_ms"] for r in repeat_rows if r["wall_ms"] is not None])
    msg_sizes = sorted(set(r["msg_size"] for r in repeat_rows if r["msg_size"] is not None))
    statuses = {}
    flags_counts = {}
    ad_count = 0
    for r in repeat_rows:
        statuses[r["status"]] = statuses.get(r["status"], 0) + 1
        fl = " ".join(sorted(r["flags"]))
        flags_counts[fl] = flags_counts.get(fl, 0) + 1
        if r["ad"]:
            ad_count += 1
    measurements = {
        "zone": zone,
        "server_label": server_label,
        "server_ip": server_ip,
        "role": role,
        "qname": qname,
        "qtype": qtype,
        "repeats": REPEATS,
        "first_utc": repeat_rows[0]["timestamp_utc"],
        "last_utc": repeat_rows[-1]["timestamp_utc"],
        "udp_probe": {
            "truncated": "tc" in probe_parsed["flags"],
            "tc_flag": "tc" in probe_parsed["flags"],
            "status": probe_parsed["status"],
            "flags": probe_parsed["flags"],
            "msg_size": probe_parsed["msg_size"],
            "query_time_ms": probe_parsed["query_time_ms"],
            "wall_ms": round(probe_wall, 3),
            "rrsig_count": len(probe_parsed["rrsigs"]),
            "rrsig_raw_bytes": [x.get("raw_bytes") for x in probe_parsed["rrsigs"]],
        },
        "full_response_transport": transport,
        "wire_observation": {
            "deterministic_in_repeats": len(variants) == 1,
            "msg_sizes_seen": msg_sizes,
            "representative_msg_size": rep["msg_size"] if rep else None,
            "representative_status": rep["status"] if rep else None,
            "representative_flags": rep["flags"] if rep else None,
            "representative_rrsig_count": len(rep["rrsigs"]) if rep else 0,
            "representative_rrsigs": rep["rrsigs"] if rep else [],
            "rrsig_raw_bytes_all": [x["raw_bytes"] for x in (rep["rrsigs"] if rep else [])],
            "variants": sorted(variants.values(), key=lambda v: -v["count"]),
        },
        "status_counts": statuses,
        "flags_counts": flags_counts,
        "ad_returns": ad_count,
        "latency_query_time_ms": lat,
        "latency_wall_ms_including_dig_startup": wall,
        "raw_repeats": repeat_rows,
    }
    return measurements


def main():
    started = utcnow()
    print("preflight start", started, flush=True)
    pf = preflight()
    print("preflight done", utcnow(), flush=True)

    servers_by_zone = {}
    ns_hosts = pf.get("ns_host_addresses", {})
    for z in ZONES:
        zone = z["zone"]
        primary_ip = z["primary_ip"]
        primary_name = None
        secondary_ip = "23.128.97.53"
        secondary_name = "ns-global.kjsl.com"
        for ns in pf["zones"][zone].get("ns_from_primary_auth", []):
            if ns.rstrip(".") in ("ns.postquantum.love", "eminem.outbackup.love"):
                primary_name = ns.rstrip(".")
        servers_by_zone[zone] = [
            ("auth-primary", primary_ip, "authoritative"),
            ("auth-secondary-ns-global", secondary_ip, "authoritative"),
        ] + RESOLVERS
        servers_by_zone[zone] = [
            {"label": s[0], "ip": s[1], "role": s[2] if len(s) > 2 else "recursive"}
            for s in servers_by_zone[zone]
        ]

    all_measurements = {}
    preflight_parity = {}
    for z in ZONES:
        zone = z["zone"]
        raw_path = os.path.join(RAW, "dig-%s.log" % zone)
        print("zone start", zone, flush=True)
        with open(raw_path, "w") as raw_fh:
            for srv in servers_by_zone[zone]:
                for qname, qtype in z["queries"]:
                    key = "%s|%s|%s" % (srv["label"], qname, qtype)
                    print("  measure", key, flush=True)
                    all_measurements[key] = measure_one(
                        z, srv["label"], srv["ip"], srv["role"], qname, qtype, raw_fh)
            # Extra one-shot parity check on NS-Global collector 204.87.183.53
            # (also-notify target on Love; not the NS A address).
            for qname, qtype in z["queries"]:
                key = "auth-secondary-collector-204.87.183.53|%s|%s" % (qname, qtype)
                p_args = dig_args("204.87.183.53", qname, qtype, tcp=False, ignore_udp=True, norecurse=False)
                pc, po, pw = run_dig(p_args)
                pp = parse_dig(po)
                if "tc" in pp["flags"]:
                    p_args2 = dig_args("204.87.183.53", qname, qtype, tcp=True, norecurse=False)
                    pc, po, pw = run_dig(p_args2)
                    pp = parse_dig(po)
                raw_fh.write("===== t=%s zone=%s server=204.87.183.53 parity qname=%s qtype=%s cmd=%s\n%s\n" % (
                    utcnow(), zone, qname, qtype, " ".join(pc), po))
                preflight_parity[key] = {
                    "status": pp["status"], "flags": pp["flags"], "msg_size": pp["msg_size"],
                    "rrsig_raw_bytes": [x.get("raw_bytes") for x in pp["rrsigs"]],
                    "rrsig_count": len(pp["rrsigs"]),
                }
        print("zone done", zone, utcnow(), flush=True)

    # Determine zone metadata and pass/fail summary hints.
    zones_meta = {}
    for z in ZONES:
        zone = z["zone"]
        zd = pf["zones"][zone]
        zmeta = dict(zd)
        zmeta["ns_resolved"] = {
            "ns.postquantum.love": {
                "A": ns_hosts.get("ns.postquantum.love|A", {}).get("answer", []),
                "AAAA": ns_hosts.get("ns.postquantum.love|AAAA", {}).get("answer", []),
            },
            "eminem.outbackup.love": {
                "A": ns_hosts.get("eminem.outbackup.love|A", {}).get("answer", []),
                "AAAA": ns_hosts.get("eminem.outbackup.love|AAAA", {}).get("answer", []),
            },
            "ns-global.kjsl.com": {
                "A": ns_hosts.get("ns-global.kjsl.com|A", {}).get("answer", []),
                "AAAA": ns_hosts.get("ns-global.kjsl.com|AAAA", {}).get("answer", []),
            },
        }
        zmeta["ipv6_note"] = "AAAA resolved; R710 has no IPv6 route, so live queries used IPv4 only"
        zones_meta[zone] = zmeta

    out = {
        "metadata": {
            "title": "Live DNS wire measurements: algorithm 18 vs 19 public zones",
            "started_utc": started,
            "finished_utc": utcnow(),
            "host": "R710",
            "dig_version": DIG_VERSION,
            "repeats_per_measurement": REPEATS,
            "dig_common_flags": "+dnssec +time=5 +tries=1 +bufsize=1232 +nocookie",
            "dig_udp_probe_flags": "+notcp +ignore (RD=1 default stub query for all servers)",
            "dig_repeat_flags": "+tcp when UDP probe truncated, else +notcp (RD=1 default stub query for all servers)",
            "wire_bytes_note": "MSG SIZE rcvd and RRSIG raw payload byte sizes are wire observations for the dig query flags shown; deterministic for a given response.",
            "latency_note": "Query time is dig integer msec from the network; variable. Wall time includes dig process startup. Public-resolver timings are affected by resolver cache state and anycast routing.",
            "ipv6_note": "All NS AAAA records were resolved. R710 has no IPv6 route (network unreachable), so measurements use IPv4 only.",
        },
        "zones": zones_meta,
        "measurements": all_measurements,
        "parity_ns_global_collector_204_87_183_53": preflight_parity,
    }
    with open(os.path.join(OUT, "live_measurements.json"), "w") as fh:
        json.dump(out, fh, indent=2)
    # Also write a JSONL of every repeat for easy streaming analysis.
    with open(os.path.join(OUT, "live_repeats.jsonl"), "w") as fh:
        for key, m in all_measurements.items():
            for r in m["raw_repeats"]:
                rec = {
                    "measurement": key,
                    "zone": m["zone"], "server_label": m["server_label"],
                    "server_ip": m["server_ip"], "role": m["role"],
                    "qname": m["qname"], "qtype": m["qtype"],
                    "transport": m["full_response_transport"],
                }
                rec.update({k: r[k] for k in ("repeat", "timestamp_utc", "status", "flags", "ad",
                                              "msg_size", "query_time_ms", "wall_ms",
                                              "answer_count", "authority_count")})
                rec["rrsig_count"] = len(r["rrsigs"])
                rec["rrsig_raw_bytes"] = [x.get("raw_bytes") for x in r["rrsigs"]]
                rec["rrsig_algs"] = [x.get("alg") for x in r["rrsigs"]]
                fh.write(json.dumps(rec) + "\n")
    print("wrote live_measurements.json; done", utcnow(), flush=True)


if __name__ == "__main__":
    main()
