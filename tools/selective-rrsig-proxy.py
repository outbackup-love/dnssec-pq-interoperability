#!/usr/bin/env python3
"""Selective RRSIG omission proxy — RFC 9364 authorative server front-end.

For UDP clients: fetches the full response from an upstream authoritative
server over TCP, selectively omits RRSIG records that cover RRSet data in
the answer/authority sections according to draft-jabley-dnsop-selective-rrsig,
and returns the reduced message.

For TCP clients: passes through the upstream response unchanged.

Usage examples
--------------
# Basic usage — listen on port 11053, forward to 10.0.0.53:53 over TCP
python3 tools/selective-rrsig-proxy.py \
    --upstream 10.0.0.53 --upstream-port 53 \
    --listen-port 11053

# With explicit validation-mandatory XML and reference-alg list
python3 tools/selective-rrsig-proxy.py \
    --alg-xml fixtures/gojoe/dns-sec-alg-numbers.xml \
    --reference-alg 13 19 \
    --listen-address 127.0.0.1 --listen-port 11053 \
    --upstream 10.0.0.53 --upstream-port 53 \
    --stats-json /tmp/selective-rrsig-stats.json

Rules implemented
-----------------
1. *Omission condition*: An RRSIG covering an RRSet in the answer or
   authority section MAY be omitted only when the response still includes
   at least one RRSIG covering that RRSet made by a DNSKEY whose algorithm
   is BOTH (a) a Validation-Mandatory Algorithm (IANA column 'Implement
   for DNSSEC Validation' == "MUST") AND (b) a member of the zone's
   Reference Algorithm Set (from parent DS or explicit
   ``--reference-alg`` list).

2. *No partial omission*: If no RRSIG covering an RRSet satisfies both
   conditions, **no** RRSIG covering that RRSet may be omitted.

3. *DNSKEY RRSet*: The DNSKEY RRSet itself is never modified; its
   covering RRSIGs are subject to the same rules (this tool keeps all of
   them as a conservative choice).

4. *Stream transports*: Responses sent over stream transports (TCP, DoT,
   DoH) carry every RRSIG — no omission occurs.

5. *TC bit*: TC is set only if the reduced response still exceeds the
   client's advertised EDNS payload size; never solely because signatures
   were omitted.

6. *EDE*: The "Signatures Omitted" EDE code is unassigned (TBD1). The
   option is off by default; ``--ede-enable --ede-code N`` appends EDNS
   option 15 with the supplied code and EXTRA-TEXT "Signatures Omitted".
"""

import argparse
import collections
import datetime
import importlib.machinery
import importlib.util
import io
import json
import os
import socket
import struct
import sys
import threading
import time
import xml.etree.ElementTree as ET

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.join(HERE, '..', '..') if HERE.endswith('scratch') else os.path.dirname(HERE)
DEFAULT_ALG_XML = os.path.join(REPO, 'fixtures', 'gojoe', 'dns-sec-alg-numbers.xml')

# ---------------------------------------------------------------------------
# IANA XML parser
# ---------------------------------------------------------------------------

IANA_NS = {'i': 'http://www.iana.org/assignments'}


def parse_validation_mandatory_algs(alg_xml_path):
    """Return a sorted list of algorithm numbers where impvalid=='MUST'.

    Parses the IANA dns-sec-alg-numbers XML registry and extracts every
    <record> whose <impvalid> element equals "MUST" (case-sensitive).
    Skips records without an <impvalid> element (ranges, reserved entries).
    """
    tree = ET.parse(alg_xml_path)
    root = tree.getroot()
    algs = []
    for reg in root.iter('{%(i)s}registry' % {'i': IANA_NS['i']}):
        rid = reg.get('id', '')
        if not rid.endswith('-1'):
            continue
        for rec in reg.iter('{%(i)s}record' % {'i': IANA_NS['i']}):
            num_elem = rec.find('{%(i)s}number' % {'i': IANA_NS['i']})
            imp_elem = rec.find('{%(i)s}impvalid' % {'i': IANA_NS['i']})
            if num_elem is None or imp_elem is None or imp_elem.text is None:
                continue
            text = num_elem.text.strip()
            if '-' in text and not text.endswith('+'):
                lo, hi = text.split('-', 1)
                try:
                    for n in range(int(lo), int(hi) + 1):
                        algs.append(n)
                except ValueError:
                    pass
                continue
            try:
                alg_num = int(text)
            except ValueError:
                continue
            if imp_elem.text.strip() == 'MUST':
                algs.append(alg_num)
    return sorted(set(algs))


# ---------------------------------------------------------------------------
# DNS wire protocol helpers
# ---------------------------------------------------------------------------

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_SOA = 6
TYPE_RRSIG = 46
TYPE_NSEC = 47
TYPE_DNSKEY = 48
TYPE_OPT = 41

# RDATA types that embed domain names subject to compression.
_NAME_RDATA = {2, 5, 12, 39}          # NS, CNAME, PTR, DNAME
_NAME_PREFIX_RDATA = {15: 2, 21: 2, 36: 2, 33: 6, 64: 2, 65: 2}  # MX, RT, KX, SRV, SVCB, HTTPS


def normalize_rdata(rtype, raw, rd_start, rdlength):
    """Decompress embedded names in RDATA so the record can be re-emitted."""
    rd_end = rd_start + rdlength
    data = raw[rd_start:rd_end]
    if rtype in _NAME_RDATA:
        name, end = read_name(raw, rd_start)
        if end == rd_end:
            return wire_name(name)
        return wire_name(name) + raw[end:rd_end]
    if rtype in _NAME_PREFIX_RDATA:
        p = _NAME_PREFIX_RDATA[rtype]
        if rdlength >= p:
            name, end = read_name(raw, rd_start + p)
            return data[:p] + wire_name(name) + raw[end:rd_end]
        return data
    if rtype == 6:  # SOA: mname, rname, 20 fixed octets
        mname, off = read_name(raw, rd_start)
        rname, off = read_name(raw, off)
        return wire_name(mname) + wire_name(rname) + raw[off:rd_end]
    if rtype == 47:  # NSEC: next domain name + bitmap
        nxt, off = read_name(raw, rd_start)
        return wire_name(nxt) + raw[off:rd_end]
    if rtype == 46:  # RRSIG: 18 fixed octets, signer name, signature
        if rdlength >= RRSIG_FIXED_LEN:
            signer, off = read_name(raw, rd_start + RRSIG_FIXED_LEN)
            return data[:RRSIG_FIXED_LEN] + wire_name(signer) + raw[off:rd_end]
        return data
    return data
TYPE_DS = 43
TYPE_TXT = 16

RRSIG_FIXED_LEN = 18


def wire_name(name_str):
    """Encode presentation-name into wire-format DNS name bytes."""
    if isinstance(name_str, bytes):
        name_str = name_str.decode('ascii', errors='replace')
    name_str = name_str.rstrip('.')
    out = b''
    for part in name_str.split('.'):
        if not part:
            continue
        encoded = part.lower().encode('ascii', errors='replace')
        out += bytes([len(encoded)]) + encoded
    out += b'\x00'
    return out


def read_name(data, offset):
    """Read a DNS wire name at *offset*, handling compression pointers."""
    labels = []
    jumped = False
    end = offset
    seen = 0
    while True:
        if offset >= len(data) or seen > 255:
            raise ValueError('read_name: bad offset')
        length = data[offset]
        if length & 0xC0 == 0xC0:
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end = offset + 2
                jumped = True
            offset = ptr
            seen += 1
            continue
        if length & 0xC0:
            raise ValueError('read_name: invalid label prefix')
        if length == 0:
            if not jumped:
                end = offset + 1
            break
        if offset + 1 + length > len(data):
            raise ValueError('read_name: truncated label')
        labels.append(data[offset + 1:offset + 1 + length])
        offset += 1 + length
        seen += 1
    name = b'.'.join(labels)
    return name.decode('ascii', errors='replace'), end


def extract_rrsig_info(rdata_bytes):
    """Extract fields from RRSIG RDATA.

    Returns dict with covered_type, algorithm, labels, original_ttl,
    signer_expires, signer_inception, key_tag — or None on bad length.
    """
    if len(rdata_bytes) < RRSIG_FIXED_LEN:
        return None
    (covered, algo, labels, ottl, exp, inc, tag) = struct.unpack(
        '>HBBIIIH', rdata_bytes[:RRSIG_FIXED_LEN]
    )
    return {
        'covered_type': covered,
        'algorithm': algo,
        'labels': labels,
        'original_ttl': ottl,
        'signer_expires': exp,
        'signer_inception': inc,
        'key_tag': tag,
    }


# ---------------------------------------------------------------------------
# DNS message parser
# ---------------------------------------------------------------------------

def unpack_dns_message(raw):
    """Parse a DNS message from wire bytes.

    Returns a dict with keys: id, flags, qdcount, ancount, nscount, arcount,
    questions, answers, authorities, additional.

    Each question is (name_str, qtype, qclass).
    Each rr (answer/authority/additional) is a dict with owner, rtype,
    rclass, ttl, rdlength, rdata, and _wire_owner (wire-encoded owner).
    """
    if len(raw) < 12:
        raise ValueError('truncated message header')
    (msg_id, flags, qdcount, ancount, nscount, arcount) = struct.unpack(
        '>HHHHHH', raw[:12]
    )

    off = 12

    def parse_question():
        nonlocal off
        name, off = read_name(raw, off)
        if off + 4 > len(raw):
            raise ValueError('truncated question')
        qtype, qclass = struct.unpack('>HH', raw[off:off + 4])
        off += 4
        return (name, qtype, qclass)

    questions = [parse_question() for _ in range(qdcount)]

    def parse_rr():
        nonlocal off
        name, off = read_name(raw, off)
        if off + 10 > len(raw):
            raise ValueError('truncated RR header')
        rtype, rclass, ttl, rdlength = struct.unpack('>HHIH', raw[off:off + 10])
        rr_off = off
        off += 10
        if off + rdlength > len(raw):
            raise ValueError('truncated RDATA')
        rdata = normalize_rdata(rtype, raw, off, rdlength)
        off += rdlength
        return {
            'owner': name,
            'rtype': rtype,
            'rclass': rclass,
            'ttl': ttl,
            'rdlength': len(rdata),
            'rdata': rdata,
        }

    answers = [parse_rr() for _ in range(ancount)]
    authorities = [parse_rr() for _ in range(nscount)]
    additional = [parse_rr() for _ in range(arcount)]

    return {
        'id': msg_id,
        'flags': flags,
        'qdcount': qdcount,
        'ancount': ancount,
        'nscount': nscount,
        'arcount': arcount,
        'questions': questions,
        'answers': answers,
        'authorities': authorities,
        'additional': additional,
        '_raw': raw,
    }


# ---------------------------------------------------------------------------
# Wire builder
# ---------------------------------------------------------------------------

def pack_question(name_bytes, qtype, qclass=1):
    """Pack a single question into wire format."""
    return name_bytes + struct.pack('>HH', qtype, qclass)


def build_response_wire(msg):
    """Rebuild complete DNS message wire from parsed structure."""
    header = struct.pack(
        '>HHHHHH',
        msg['id'],
        msg['flags'],
        msg['qdcount'],
        msg['ancount'],
        msg['nscount'],
        msg['arcount'],
    )
    body = b''
    for name, qtype, qclass in msg['questions']:
        body += pack_question(wire_name(name), qtype, qclass)
    for section_key in ('answers', 'authorities', 'additional'):
        for rr in msg.get(section_key, []):
            ow = wire_name(rr['owner'])
            body += ow + struct.pack(
                '>HHIH', rr['rtype'], rr['rclass'], rr['ttl'], rr['rdlength']
            ) + rr['rdata']
    return header + body


# ---------------------------------------------------------------------------
# Selective RRSIG omission logic
# ---------------------------------------------------------------------------

def classify_rrsets_by_covered(msg):
    """Classify answer/authority RRs and their covering RRSIGs.

    Returns a list of dicts:
      {
        'key': (canonical_owner_wire, covered_type_code),
        'rrs': [list of RR dicts],
        'rrsigs': [{'rr': RR_dict, 'info': info_dict}, ...],
        'is_dnskey': bool,
      }

    Grouping uses canonical wire owner + covered type so that an RRSIG can
    match its covering RRSet regardless of case differences in owner names.
    """
    # Collect all RRs from answer and authority sections
    data_rrs = []
    sig_rrs = []
    for rr in msg.get('answers', []) + msg.get('authorities', []):
        if rr['rtype'] == TYPE_RRSIG:
            sig_rrs.append(rr)
        else:
            data_rrs.append(rr)

    # Map canonical (wire_owner, type_code) -> list of data RRs
    rrset_map = {}
    for rr in data_rrs:
        ow = wire_name(rr['owner'])
        tc = rr['rtype']
        rrset_map.setdefault((ow, tc), []).append(rr)

    # Map each RRSIG to its covering RRSet
    rrsig_groups = []
    for rr in sig_rrs:
        info = extract_rrsig_info(rr['rdata'])
        if info is None:
            continue
        covered_type = info['covered_type']
        ow = wire_name(rr['owner'])
        key = (ow, covered_type)
        rrsig_groups.append({
            'rr': rr,
            'info': info,
            'key': key,
        })

    # Build grouped output
    seen_keys = set()
    groups = []

    # First: data RRSets (any that have no matching RRSIG at all go straight through)
    for key, rrs in rrset_map.items():
        key_ownersigs = [g for g in rrsig_groups if g['key'] == key]
        is_dnskey = (key[1] == TYPE_DNSKEY)
        groups.append({
            'key': key,
            'rrs': rrs,
            'rrsigs': key_ownersigs,
            'is_dnskey': is_dnskey,
        })
        seen_keys.add(key)

    # Second: RRSIGs whose RRSet was not in data_rrs (edge case — shouldn't happen
    # in well-formed zones, but handle gracefully)
    for g in rrsig_groups:
        if g['key'] in seen_keys:
            continue
        seen_keys.add(g['key'])
        groups.append({
            'key': g['key'],
            'rrs': [],
            'rrsigs': [g],
            'is_dnskey': False,
        })

    return groups


def safe_algos_for_group(group, mandatory_set, ref_set):
    """Return sorted unique algorithms that satisfy BOTH criteria."""
    result = set()
    for entry in group['rrsigs']:
        algo = entry['info']['algorithm']
        if algo in mandatory_set and algo in ref_set:
            result.add(algo)
    return sorted(result)


def reduce_message(msg, validation_mandatory_algs, reference_alg_set,
                   ede_enabled=False, ede_code=None, client_payload=None):
    """Apply selective RRSIG omission to a parsed DNS message.

    client_payload is the UDP payload size advertised by the client. When
    omitted, the OPT RR size in the message is used as a fallback.
    ede_code is the IANA EDE INFO-CODE to emit with EXTRA-TEXT
    "Signatures Omitted"; the draft asks for TBD1, so no code is emitted
    unless the caller supplies one.
    """
    mandatory_set = set(validation_mandatory_algs)
    stats = {
        'total_rrsigs': 0, 'kept_rrsigs': 0, 'omitted_rrsigs': 0,
        'rrsets_processed': 0, 'rrsets_with_omission': 0,
        'dnskey_rrsigs_kept': 0, 'ede_added': False, 'algo_details': {},
    }

    groups = classify_rrsets_by_covered(msg)

    # Per-group decisions: which rrsig indices to keep
    keep_decisions = []

    for idx, group in enumerate(groups):
        stats['rrsets_processed'] += 1
        is_dnskey = group['is_dnskey']
        rrsigs = group['rrsigs']

        if not rrsigs:
            keep_decisions.append([])
            continue

        stats['total_rrsigs'] += len(rrsigs)

        # DNSKEY RRSet: always keep ALL its RRSIGs
        if is_dnskey:
            keep_decisions.append(list(range(len(rrsigs))))
            stats['dnskey_rrsigs_kept'] += len(rrsigs)
            stats['kept_rrsigs'] += len(rrsigs)
            continue

        safe = safe_algos_for_group(group, mandatory_set, reference_alg_set)

        if not safe:
            # No safe algorithm found -- MUST NOT omit any
            keep_decisions.append(list(range(len(rrsigs))))
            continue

        # Safe algo exists: keep exactly one first-RRSIG per safe algorithm
        kept_indices = []
        algo_seen = set()
        for i, entry in enumerate(rrsigs):
            algo = entry['info']['algorithm']
            if algo in safe and algo not in algo_seen:
                kept_indices.append(i)
                algo_seen.add(algo)
        keep_decisions.append(kept_indices)

    # Rebuild sections walking wire order.
    # Data RRs emit themselves + un-emitted covered RRSIGs.
    # Standalone RRSIGs are applied group-filter independently.

    all_positions = []
    for rr in msg.get('answers', []):
        all_positions.append(('answer', rr))
    for rr in msg.get('authorities', []):
        all_positions.append(('authority', rr))

    # Build lookup: id(rr_of_sig_entry) -> (group_idx, sig_index_in_group)
    rr_to_sig_info = {}
    for gi, group in enumerate(groups):
        for ri, entry in enumerate(group['rrsigs']):
            rr_to_sig_info[id(entry['rr'])] = (gi, ri)

    filtered_answers = []
    filtered_authorities = []
    algo_detail = collections.defaultdict(lambda: {'kept': 0, 'omitted': 0})
    already_emitted_sigs = set()

    def emit(section_key, rr):
        target = filtered_answers if section_key == 'answer' else filtered_authorities
        target.append(rr)

    for section_key, rr in all_positions:
        if rr['rtype'] == TYPE_RRSIG:
            # Standalone RRSIG — apply group decision
            info = extract_rrsig_info(rr['rdata'])
            if info is None:
                emit(section_key, rr)
                continue

            si = rr_to_sig_info.get(id(rr))
            if si is None:
                # Not classified -- keep
                emit(section_key, rr)
                continue

            gi, ri = si
            kept = keep_decisions[gi]
            if ri in kept:
                sid = id(rr)
                if sid not in already_emitted_sigs:
                    emit(section_key, rr)
                    already_emitted_sigs.add(sid)
                    stats['kept_rrsigs'] += 1
                    algo_detail[str(info['algorithm'])]['kept'] += 1
            else:
                stats['omitted_rrsigs'] += 1
                algo_detail[str(info['algorithm'])]['omitted'] += 1
        else:
            # Data RR — emit it, then emit un-emitted covering RRSIGs
            emit(section_key, rr)

            ow = wire_name(rr['owner'])
            tc = rr['rtype']
            for gi, group in enumerate(groups):
                gow, gtc = group['key']
                if gow == ow and gtc == tc:
                    kept = keep_decisions[gi]
                    for kidx in kept:
                        entry = group['rrsigs'][kidx]
                        sid = id(entry['rr'])
                        if sid not in already_emitted_sigs:
                            emit(section_key, entry['rr'])
                            already_emitted_sigs.add(sid)
                            stats['kept_rrsigs'] += 1
                            algo_detail[str(entry['info']['algorithm'])]['kept'] += 1
                    break

    # Tally omitted from groups where some were skipped
    for gi, group in enumerate(groups):
        total_sigs = len(group['rrsigs'])
        kept = keep_decisions[gi]
        n_omitted = total_sigs - len(kept)
        if n_omitted > 0:
            stats['rrsets_with_omission'] += 1
            # Only add omitted counts for sigs not already emitted via data RR path
            # Those that weren't emitted should still be counted
            pass  # already counted above in standalone loop

    stats['algo_details'] = dict(algo_detail)
    stats['omitted_any'] = stats['omitted_rrsigs'] > 0

    # Rebuild message dict with filtered sections
    reduced = dict(msg)
    reduced['answers'] = filtered_answers
    reduced['authorities'] = filtered_authorities
    reduced['ancount'] = len(filtered_answers)
    reduced['nscount'] = len(filtered_authorities)

    # TC bit check (DNS header TC flag is 0x0200); a response that does not
    # fit the client-advertised payload gets TC whether or not RRSIGs were
    # omitted.
    client_advertised = client_payload
    if client_advertised is None:
        client_advertised = 4096
        for rr in msg.get('additional', []):
            if rr['rtype'] == TYPE_OPT:
                client_advertised = rr.get('rclass') or 4096
                break

    pre_tc = build_response_wire(reduced)
    if len(pre_tc) > client_advertised:
        reduced['flags'] |= 0x0200
        reduced['tc'] = True

    # EDE (EDNS option 15, RFC 8914). INFO-CODE is unassigned in the draft;
    # emitted only when the caller passes an explicit code.
    if stats['omitted_any'] and ede_enabled and ede_code is not None:
        stats['ede_added'] = True
        opt_rr = None
        for rr in reduced.get('additional', []):
            if rr['rtype'] == TYPE_OPT:
                opt_rr = rr
                break
        if opt_rr:
            old_rd = opt_rr.get('rdata', b'')
            ede_option_data = struct.pack('>H', int(ede_code)) + b'Signatures Omitted'
            option_payload = struct.pack('>H', len(ede_option_data)) + ede_option_data
            opt_rdata = old_rd + struct.pack('>H', 15) + option_payload
            opt_rr['rdata'] = opt_rdata
            opt_rr['rdlength'] = len(opt_rdata)

    final_wire = build_response_wire(reduced)
    return final_wire, stats




# ---------------------------------------------------------------------------
# TCP upstream fetcher
# ---------------------------------------------------------------------------

def fetch_over_tcp(upstream_host, upstream_port, query_wire):
    """Send query to upstream over TCP, return full response bytes."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(10)
    try:
        sock.connect((upstream_host, upstream_port))
        hdr = struct.pack('>H', len(query_wire))
        sock.sendall(hdr + query_wire)
        buf = b''
        while len(buf) < 2:
            chunk = sock.recv(2 - len(buf))
            if not chunk:
                raise ConnectionError('upstream closed before length')
            buf += chunk
        resp_len = struct.unpack('>H', buf)[0]
        while len(buf) < resp_len + 2:
            chunk = sock.recv(resp_len + 2 - len(buf))
            if not chunk:
                raise ConnectionError('upstream closed mid-response')
            buf += chunk
        return buf[2:]
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Stats tracker
# ---------------------------------------------------------------------------

class StatsTracker:
    """Thread-safe counters."""

    def __init__(self):
        self._lock = threading.Lock()
        self.counters = {
            'udp_queries': 0,
            'tcp_queries': 0,
            'forward_failures': 0,
            'udp_responses': 0,
            'tcp_responses': 0,
            'rrsig_omissions_total': 0,
        }

    def inc(self, key, amount=1):
        with self._lock:
            self.counters[key] = self.counters.get(key, 0) + amount

    def snapshot(self):
        with self._lock:
            return dict(self.counters)

    def dump_to_file(self, path):
        snap = self.snapshot()
        tmp = path + '.tmp'
        try:
            with open(tmp, 'w') as f:
                json.dump(snap, f, indent=2)
            os.replace(tmp, path)
        except OSError:
            if os.path.exists(tmp):
                os.unlink(tmp)


# ---------------------------------------------------------------------------
# Handler
# ---------------------------------------------------------------------------

class SelectiveRRSIGHandler:
    """Handle queries for UDP reduction or TCP passthrough."""

    def __init__(self, upstream_host, upstream_port, val_mand, ref_algs,
                 ede_enabled, stats, log_fn=None, ede_code=None):
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.val_mand = val_mand
        self.ref_algs = ref_algs
        self.ede_enabled = ede_enabled
        self.ede_code = ede_code
        self.stats = stats
        self.log = log_fn or (lambda *a, **k: None)

    def handle_udp(self, query_wire, client_addr):
        self.stats.inc('udp_queries')
        client_payload = None
        try:
            qmsg = unpack_dns_message(query_wire)
            for rr in qmsg.get('additional', []):
                if rr['rtype'] == TYPE_OPT:
                    client_payload = rr.get('rclass') or None
                    break
        except Exception:
            client_payload = None
        try:
            full_resp = fetch_over_tcp(self.upstream_host, self.upstream_port,
                                       query_wire)
        except Exception as exc:
            self.log(f'UPSTREAM_FAIL {client_addr}: {exc}')
            self.stats.inc('forward_failures')
            return b''

        try:
            msg = unpack_dns_message(full_resp)
        except ValueError as exc:
            self.log(f'BAD_UPSTREAM_RESP {client_addr}: {exc}')
            return full_resp

        reduced_wire, rstats = reduce_message(
            msg, self.val_mand, self.ref_algs, ede_enabled=self.ede_enabled,
            ede_code=self.ede_code, client_payload=client_payload,
        )

        self.log(
            f'UDP {client_addr} -> {self.upstream_host}:{self.upstream_port} '
            f'rrsig_kept={rstats["kept_rrsigs"]} '
            f'rrsig_omitted={rstats["omitted_rrsigs"]} '
            f'rrsets_proc={rstats["rrsets_processed"]} '
            f'rrsets_skip={rstats["rrsets_with_omission"]} '
            f'dnskey_kept={rstats["dnskey_rrsigs_kept"]} '
            f'size={len(reduced_wire)} tc_bit={rstats.get("tc",False)} '
            f'ede={rstats["ede_added"]}'
        )
        self.stats.inc('udp_responses')
        self.stats.inc('rrsig_omissions_total', rstats['omitted_rrsigs'])
        return reduced_wire

    def handle_tcp(self, query_wire):
        self.stats.inc('tcp_queries')
        try:
            resp = fetch_over_tcp(self.upstream_host, self.upstream_port,
                                  query_wire)
        except Exception as exc:
            self.log(f'TCP_FAIL: {exc}')
            self.stats.inc('forward_failures')
            return b''
        self.stats.inc('tcp_responses')
        return resp


# ---------------------------------------------------------------------------
# Server loops
# ---------------------------------------------------------------------------

def udp_loop(sock, handler):
    while True:
        try:
            data, addr = sock.recvfrom(65535)
            resp = handler.handle_udp(data, addr)
            if resp:
                sock.sendto(resp, addr)
        except Exception as exc:
            print(f'UDP_LOOP_ERR: {exc}', file=sys.stderr, flush=True)


def tcp_accept_loop(server_sock, handler):
    while True:
        try:
            conn, addr = server_sock.accept()
            threading.Thread(target=tcp_conn_handler, args=(conn, handler),
                             daemon=True).start()
        except Exception as exc:
            print(f'TCP_ACCEPT_ERR: {exc}', file=sys.stderr, flush=True)


def tcp_conn_handler(conn, handler):
    try:
        conn.settimeout(10)
        buf = b''
        while len(buf) < 2:
            c = conn.recv(2 - len(buf))
            if not c:
                return
            buf += c
        q_len = struct.unpack('>H', buf)[0]
        data = b''
        while len(data) < q_len:
            c = conn.recv(q_len - len(data))
            if not c:
                return
            data += c
        resp = handler.handle_tcp(data)
        if resp:
            conn.sendall(struct.pack('>H', len(resp)) + resp)
    except Exception as exc:
        print(f'TCP_CONN_ERR: {exc}', file=sys.stderr, flush=True)
    finally:
        try:
            conn.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def load_reference_algs(args):
    """Load reference algorithm set from --reference-alg or --ds-file."""
    if args.reference_alg:
        return set(args.reference_alg)
    if args.ds_file:
        algs = set()
        for line in open(args.ds_file):
            line = line.strip()
            if not line or line.startswith(';'):
                continue
            for p in line.split():
                try:
                    algs.add(int(p))
                except ValueError:
                    pass
        return algs
    return set()


def main(argv=None):
    ap = argparse.ArgumentParser(
        description='Selective RRSIG omission DNS proxy')
    ap.add_argument('--upstream', default='127.0.0.1',
                    help='Upstream authoritative server address')
    ap.add_argument('--upstream-port', type=int, default=53,
                    help='Upstream port')
    ap.add_argument('--listen-address', default='::',
                    help='Bind address (:: = dual-stack)')
    ap.add_argument('--listen-port', type=int, default=11053,
                    help='Listen port (UDP+TCP)')
    ap.add_argument('--ds-file',
                    help='DS records file for reference-alg derivation')
    ap.add_argument('--reference-alg', nargs='+', type=int, metavar='ALG',
                    help='Explicit reference algorithm set')
    ap.add_argument('--alg-xml', default=DEFAULT_ALG_XML,
                    help=f'IANA XML (default: {DEFAULT_ALG_XML})')
    ap.add_argument('--stats-json',
                    help='Stats JSON file path')
    ap.add_argument('--log', action='store_true',
                    help='Log detailed info to stderr')
    ap.add_argument('--ede-enable', action='store_true',
                    help='Emit EDE when RRSIGs dropped')
    ap.add_argument('--ede-code', type=int, default=None,
                    help='IANA EDE INFO-CODE for Signatures Omitted (unassigned; required with --ede-enable)')
    ap.add_argument('--val-mand', nargs='+', type=int,
                    help='Override validation-mandatory algorithm list')
    args = ap.parse_args(argv)

    # Resolve validation-mandatory algorithms
    if args.val_mand:
        val_mand = args.val_mand
    else:
        val_mand = parse_validation_mandatory_algs(args.alg_xml)
    if not val_mand:
        print('ERROR: No validation-mandatory algorithms found.',
              file=sys.stderr)
        sys.exit(1)

    ref_algs = load_reference_algs(args)
    if not ref_algs:
        # Experiment-friendly default: use val_mand as reference too.
        # In production, set --reference-alg or --ds-file.
        ref_algs = set(val_mand)

    stats = StatsTracker()
    log_fn = None
    if args.log:
        log_fn = lambda *a: print(*a, flush=True)

    handler = SelectiveRRSIGHandler(
        args.upstream, args.upstream_port,
        val_mand, ref_algs, args.ede_enable, stats, log_fn,
        ede_code=args.ede_code,
    )

    # Periodic stats writer
    if args.stats_json:
        def stats_writer():
            while True:
                time.sleep(10)
                stats.dump_to_file(args.stats_json)
        threading.Thread(target=stats_writer, daemon=True).start()

    af = socket.AF_INET if ':' not in args.listen_address else socket.AF_INET6
    family_opts = (socket.SO_REUSEADDR,)

    # UDP
    udp = socket.socket(af, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if af == socket.AF_INET6:
        udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    udp.bind((args.listen_address, args.listen_port))

    # TCP
    tcp = socket.socket(af, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if af == socket.AF_INET6:
        tcp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    tcp.bind((args.listen_address, args.listen_port))
    tcp.listen(128)

    print(
        f'selective-rrsig-proxy listening on [{args.listen_address}]:{args.listen_port} '
        f'-> {args.upstream}:{args.upstream_port} '
        f'val_mand={val_mand} ref_algs={sorted(ref_algs)}',
        file=sys.stderr, flush=True
    )

    threading.Thread(target=tcp_accept_loop, args=(tcp, handler), daemon=True).start()
    udp_loop(udp, handler)


if __name__ == '__main__':
    main()
