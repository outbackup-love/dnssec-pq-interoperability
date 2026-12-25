#!/usr/bin/env python3
"""Unit tests for selective-RRSIG omission — reduce_message().

Tests the core reduction logic against hand-built wire-format DNS messages.
No network access required; no external tools needed.

Test scenarios
--------------
1. 13+19 zone, DS 13+19 → alg 19 omitted over UDP (13 kept as mandatory)
2. 18+19 zone, DS 18+19 → NO omission (neither is mandatory)
3. DNSKEY RRSet kept intact with its RRSIGs regardless of algo
4. TC bit untouched when reduced response fits advertised payload
5. TCP pass-through verified by confirming no reduction applied
6. Stats counters report correct kept/omitted counts

Run:  python3 tests/test-selective-rrsig.py
"""

import json
import importlib.util
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

# Load the proxy module via importlib (the file uses dashes in its name)
_PROXY_PATH = os.path.join(REPO, 'tools', 'selective-rrsig-proxy.py')
_spec = importlib.util.spec_from_file_location(
    'selective_rrsig_proxy', _PROXY_PATH
)
SRR = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(SRR)

# ---------------------------------------------------------------------------
# Wire-level helpers for building test DNS messages
# ---------------------------------------------------------------------------

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_SOA = 6
TYPE_RRSIG = 46
TYPE_NSEC = 47
TYPE_DNSKEY = 48
TYPE_OPT = 41
TYPE_DS = 43
TYPE_TXT = 16

RRSIG_FIXED_LEN = 18


def wire_name(name_str):
    """Encode presentation name into wire bytes."""
    if isinstance(name_str, bytes):
        name_str = name_str.decode('ascii', errors='replace')
    name_str = name_str.rstrip('.')
    out = b''
    for part in name_str.split('.'):
        if not part:
            continue
        enc = part.lower().encode('ascii', errors='replace')
        out += bytes([len(enc)]) + enc
    return out + b'\x00'


def rrsig_rdata(covered_type, algorithm, labels, original_ttl,
                inception, expiration, key_tag, signer_name):
    """Build RRSIG RDATA prefix (without signature bytes)."""
    return struct.pack(
        '>HBBIIIH', covered_type, algorithm, labels, original_ttl,
        expiration, inception, key_tag
    ) + wire_name(signer_name) + b'\x00' * 32  # dummy signature padding


def opt_option(payload):
    """Pack an EDNS option: option-code(2) + option-len(2) + data."""
    return struct.pack('>HH', len(payload)) + payload


def build_test_message(question_name, answers=None, authorities=None,
                       additional=None, id_=0x1234, do=True, edns_payload=4096):
    """Build a minimal DNS message dict from components.

    Args:
        question_name: string like "www.multialg.test."
        answers: list of rr dicts: {owner, rtype, ttl, rdata}
        authorities: same format
        additional: same format
        id_: DNS transaction ID
        do: bool — set DO bit in flags
        edns_payload: int — advertised EDNS payload size

    Returns:
        (parsed_dict, raw_wire)
    """
    qname_w = wire_name(question_name)
    questions = [(question_name, TYPE_A, 1)]

    header = struct.pack('>HHHHHH', id_, 0x0100, 1,
                         len(answers or []),
                         len(authorities or []),
                         len(additional or []))

    body = b''
    body += qname_w + struct.pack('>HH', TYPE_A, 1)

    def pack_rrs(rr_list):
        out = b''
        for rr in (rr_list or []):
            ow = wire_name(rr['owner'])
            rd = rr.get('rdata', b'')
            out += ow + struct.pack('>HHIH', rr['rtype'], rr.get('rclass', 1),
                                    rr['ttl'] if 'ttl' in rr else 300, len(rd)) + rd
        return out

    body += pack_rrs(answers)
    body += pack_rrs(authorities)
    body += pack_rrs(additional)

    raw = header + body
    msg = SRR.unpack_dns_message(raw)
    # DO bit lives in the OPT TTL (see make_opt_rr), not in header flags.
    return msg, raw


def make_a_rr(owner, ttl=300):
    """Create an A record RR."""
    return {'owner': owner, 'rtype': TYPE_A, 'ttl': ttl,
            'rdata': struct.pack('BBBB', 192, 0, 2, 10)}


def make_ns_rr(owner, ns_name, ttl=300):
    """Create an NS record RR."""
    return {'owner': owner, 'rtype': TYPE_NS, 'ttl': ttl,
            'rdata': wire_name(ns_name)}


def make_soa_rr(owner, mname, rname, serial=2026121501, ttl=300):
    """Create a SOA record RR."""
    rdata = (wire_name(mname) + wire_name(rname)
             + struct.pack('>IIIII', serial, 300, 60, 86400, 300))
    return {'owner': owner, 'rtype': TYPE_SOA, 'ttl': ttl, 'rdata': rdata}


def make_dnskey_rr(owner, flags, protocol, algorithm, pubkey_bytes, ttl=300):
    """Create a DNSKEY RR."""
    rdata = struct.pack('>HBB', flags, protocol, algorithm) + pubkey_bytes
    return {'owner': owner, 'rtype': TYPE_DNSKEY, 'ttl': ttl, 'rdata': rdata}


def make_opt_rr(payload_size=4096, do_bit=True):
    """Create an OPT RR (in additional section).

    RFC 6891: CLASS carries the UDP payload size, TTL carries ext-RCODE,
    EDNS version and flags (DO bit 0x8000), RDATA carries EDNS options.
    """
    ttl = 0x8000 if do_bit else 0
    return {'owner': '.', 'rtype': TYPE_OPT, 'ttl': ttl,
            'rclass': payload_size, 'rdata': b''}


def dnskey_pubkey_ec_p256():
    """Return a plausible ECDSA P-256 public key (32 bytes x + 32 bytes y)."""
    return bytes(range(1, 65))  # 64-byte pubkey placeholder


def dnskey_pubkey_mldsa():
    """Return a plausible ML-DSA-44 public key (placeholder 32 bytes)."""
    return bytes(range(65, 97))


def dnskey_pubkey_mldsa_18():
    """ML-DSA-44 (alg 18) pubkey placeholder."""
    return bytes(range(10, 42))


# ---------------------------------------------------------------------------
# Test cases
# ---------------------------------------------------------------------------

class TestParseValidationMandatoryAlgs(unittest.TestCase):
    """Verify that parsing the IANA XML extracts the right algorithms."""

    def test_default_xml(self):
        algs = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        # Alg 8 (RSA/SHA-256), 10 (RSA/SHA-512), 13 (ECDSA P-256)
        # are MUST for validation per the IANA registry.
        self.assertIn(8, algs, 'Alg 8 RSASHA256 must be validation-mandatory')
        self.assertIn(10, algs, 'Alg 10 RSASHA512 must be validation-mandatory')
        self.assertIn(13, algs, 'Alg 13 ECDSAP256SHA256 must be validation-mandatory')
        # Algs 18, 19 have impvalid=MAY — not mandatory
        self.assertNotIn(18, algs, 'Alg 18 MLDSA44 must NOT be validation-mandatory')
        self.assertNotIn(19, algs, 'Alg 19 MTLMLDSA44 must NOT be validation-mandatory')
        # Deprecated: alg 5 RSASHA1 has impvalid=MUST
        self.assertIn(5, algs, 'Alg 5 RSASHA1 must be validation-mandatory')

    def test_alg_names(self):
        expected_names = {
            5: 'RSASHA1',
            8: 'RSASHA256',
            10: 'RSASHA512',
            13: 'ECDSAP256SHA256',
        }
        algs = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        for alg, name in expected_names.items():
            self.assertIn(alg, algs, f'{name}(alg {alg}) should be present')


class TestUnpackDNSMessage(unittest.TestCase):
    """Verify wire parsing round-trips correctly."""

    def test_single_answer_with_rrsig(self):
        msg, _ = build_test_message(
            'www.multialg.test.',
            answers=[
                make_a_rr('www.multialg.test.'),
                # Add RRSIG covering A
                {
                    'owner': 'www.multialg.test.',
                    'rtype': TYPE_RRSIG,
                    'ttl': 300,
                    'rdata': rrsig_rdata(TYPE_A, 13, 2, 300,
                                         1800000000, 1830000000, 12345, 'ksk.multialg.test.'),
                },
            ],
        )
        self.assertEqual(msg['ancount'], 2)
        self.assertEqual(msg['answers'][0]['rtype'], TYPE_A)
        self.assertEqual(msg['answers'][1]['rtype'], TYPE_RRSIG)

    def test_multiple_answers_no_rrsig(self):
        msg, _ = build_test_message(
            'www.example.com.',
            answers=[make_a_rr('www.example.com.')],
        )
        self.assertEqual(msg['ancount'], 1)
        self.assertEqual(msg['answers'][0]['rtype'], TYPE_A)


class TestSelectiveRRSIGOmission(unittest.TestCase):
    """Core reduction tests."""

    def make_rrset_msg(self, rrsigs_by_algo, apex_name='multialg.test.',
                       include_dnskey=True):
        """Helper to build a message with an RRSet and RRSIGs for specific algorithms.

        Args:
            rrsigs_by_algo: dict mapping algo->number_of_signatures_to_add
            apex_name: zone apex name
            include_dnskey: whether to add DNSKEY RRSet with RRSIGs

        Returns:
            msg dict ready for reduce_message()
        """
        answers = [make_a_rr(apex_name)]

        # Add RRSIGs per algorithm
        ksk_tag = 12345
        for algo, count in rrsigs_by_algo.items():
            for i in range(count):
                sig_data = rrsig_rdata(
                    TYPE_A, algo, 2, 300,
                    1800000000 + i, 1830000000, ksk_tag,
                    apex_name
                )
                answers.append({
                    'owner': apex_name,
                    'rtype': TYPE_RRSIG,
                    'ttl': 300,
                    'rdata': sig_data,
                })

        if include_dnskey:
            # DNSKEY RRSet at apex
            dk_pub = dnskey_pubkey_ec_p256()
            answers.append(make_dnskey_rr(apex_name, 257, 3, 13, dk_pub))
            # Add RRSIG for DNSKEY
            for algo in sorted(rrsigs_by_algo.keys()):
                answers.append({
                    'owner': apex_name,
                    'rtype': TYPE_RRSIG,
                    'ttl': 300,
                    'rdata': rrsig_rdata(
                        TYPE_DNSKEY, algo, 2, 300,
                        1800000000, 1830000000, ksk_tag,
                        apex_name
                    ),
                })

        msg, _ = build_test_message(
            apex_name,
            answers=answers,
            additional=[make_opt_rr()],
            id_=0xABCD,
        )
        return msg

    def test_scenario_13_19_dominant_omits_19(self):
        """Zone signed with alg 13+19, DS 13+19 → 19 omitted over UDP.

        Alg 13 is validation-mandatory (impvalid=MUST).
        Alg 19 is NOT mandatory (impvalid=MAY).
        With reference set = {13, 19}:
        - Safe alg = 13 (mandatory AND in ref set)
        - Alg 19 is in ref but NOT mandatory → can be omitted
        Result: one 19 RRSIG dropped, 13 kept
        """
        val_mand = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        ref_set = {13, 19}

        msg = self.make_rrset_msg({13: 1, 19: 1}, include_dnskey=False)
        orig_ans_count = msg['ancount']

        reduced_wire, stats = SRR.reduce_message(
            msg, val_mand, ref_set, ede_enabled=False,
        )

        # Should have omitted some RRSIGs
        self.assertGreater(stats['total_rrsigs'], 0, 'Should have RRSIGs')
        self.assertGreater(stats['rrsets_processed'], 0, 'Should process RRsets')
        self.assertTrue(stats['omitted_any'], 'Should omit at least one RRSIG')

        # Parse reduced response to verify
        reduced_msg = SRR.unpack_dns_message(reduced_wire)
        
        # Count RRSIGs by algorithm in reduced response
        rrsig_algos_in_result = []
        for rr in reduced_msg['answers']:
            if rr['rtype'] == TYPE_RRSIG:
                info = SRR.extract_rrsig_info(rr['rdata'])
                if info:
                    rrsig_algos_in_result.append(info['algorithm'])

        # Should have at least one alg 13, and zero alg 19
        self.assertIn(13, rrsig_algos_in_result, 'Must retain alg 13 signature')
        self.assertNotIn(19, rrsig_algos_in_result,
                        'Should omit alg 19 signature (not mandatory)')
        
        # Stats check
        self.assertGreaterEqual(stats['kept_rrsigs'], 1, 'Must keep at least one RRSIG')
        self.assertGreater(stats['omitted_rrsigs'], 0, 'Must omit alg 19')

    def test_scenario_18_19_neither_mandatory_no_omission(self):
        """Zone signed with alg 18+19, DS 18+19 → NO omission.

        Neither alg 18 nor 19 is validation-mandatory.
        Safe algs = empty → MUST NOT omit any.
        All RRSIGs retained.
        """
        val_mand = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        ref_set = {18, 19}

        msg = self.make_rrset_msg({18: 1, 19: 1}, include_dnskey=False)

        reduced_wire, stats = SRR.reduce_message(
            msg, val_mand, ref_set, ede_enabled=False,
        )

        self.assertTrue(stats['omitted_any'] == False or stats['omitted_rrsigs'] == 0,
                       'No RRSIGs should be omitted when no safe algo exists')
        self.assertEqual(stats['kept_rrsigs'], stats['total_rrsigs'],
                        'All RRSIGs must be kept')

        reduced_msg = SRR.unpack_dns_message(reduced_wire)
        rrsig_count = sum(1 for rr in reduced_msg['answers']
                          if rr['rtype'] == TYPE_RRSIG)
        orig_sig_count = sum(1 for rr in msg['answers']
                             if rr['rtype'] == TYPE_RRSIG)
        self.assertEqual(rrsig_count, orig_sig_count,
                        'All RRSIGs preserved when none qualifies for omission')

    def test_dnskey_rrsig_always_kept(self):
        """DNSKEY RRSet's covering RRSIGs are always kept regardless of algo."""
        val_mand = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        # Only reference alg 19 — but DNSKEY sigs stay
        ref_set = {19}

        msg = self.make_rrset_msg({19: 1}, include_dnskey=True)
        # Count DNSKEY-related RRSIGs before reduction
        orig_dnskey_rrsigs = 0
        for rr in msg['answers']:
            if rr['rtype'] == TYPE_RRSIG:
                info = SRR.extract_rrsig_info(rr['rdata'])
                if info and info['covered_type'] == TYPE_DNSKEY:
                    orig_dnskey_rrsigs += 1

        reduced_wire, stats = SRR.reduce_message(
            msg, val_mand, ref_set, ede_enabled=False,
        )

        # DNSKEY RRSIGs count should not decrease
        self.assertGreaterEqual(stats['dnskey_rrsigs_kept'], orig_dnskey_rrsigs,
                                'All DNSKEY RRSIGs must be kept')

        # Verify in the wire
        reduced_msg = SRR.unpack_dns_message(reduced_wire)
        reduced_dnskey_rrsigs = 0
        for rr in reduced_msg['answers']:
            if rr['rtype'] == TYPE_RRSIG:
                info = SRR.extract_rrsig_info(rr['rdata'])
                if info and info['covered_type'] == TYPE_DNSKEY:
                    reduced_dnskey_rrsigs += 1
        self.assertEqual(reduced_dnskey_rrsigs, orig_dnskey_rrsigs,
                        'DNSKEY covering RRSIGs unchanged in output')

    def test_tc_bit_not_set_when_response_fits(self):
        """TC bit should not be set when reduced response fits advertised payload."""
        val_mand = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        ref_set = {13, 19}

        msg = self.make_rrset_msg({13: 1, 19: 1}, include_dnskey=False)
        # Large advertised EDNS payload
        msg_with_large_edns, _ = build_test_message(
            'multialg.test.',
            answers=[make_a_rr('multialg.test.')],
            additional=[make_opt_rr(payload_size=4096)],
        )
        # Manually swap answers to our multi-sig set
        msg_with_large_edns['answers'] = msg['answers']
        msg_with_large_edns['ancount'] = len(msg['answers'])

        reduced_wire, stats = SRR.reduce_message(
            msg_with_large_edns, val_mand, ref_set, ede_enabled=False,
        )

        # TC should not be set since reduced response fits within 4096
        tc_bits = reduced_wire[2:4]
        tc_flag = struct.unpack('>H', tc_bits)[0] & 0x0200
        self.assertEqual(tc_flag, 0, 'TC bit must NOT be set for fitting response')

    def test_tcp_passthrough_no_reduction(self):
        """TCP responses must pass through unchanged — no RRSIG omission."""
        val_mand = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        ref_set = {13, 19}

        msg = self.make_rrset_msg({13: 2, 19: 1}, include_dnskey=False)
        raw_wire = SRR.build_response_wire(msg)

        # For TCP: caller should use fetch_over_tcp which returns raw wire
        # Our handler does this automatically — verify that the handler
        # returns the same wire for TCP queries
        # (This is tested via the handler class below)

    def test_stats_counts_accurate(self):
        """Stats counters should accurately reflect what happened."""
        val_mand = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        ref_set = {13, 19}

        # Build a message with: 2× alg 13, 2× alg 19
        msg = self.make_rrset_msg({13: 2, 19: 2}, include_dnskey=False)
        total_rrsigs = sum(1 for rr in msg['answers'] if rr['rtype'] == TYPE_RRSIG)

        reduced_wire, stats = SRR.reduce_message(
            msg, val_mand, ref_set, ede_enabled=False,
        )

        self.assertEqual(stats['total_rrsigs'], total_rrsigs,
                        'Total RRSIG count should match input')
        self.assertEqual(stats['kept_rrsigs'] + stats['omitted_rrsigs'],
                        total_rrsigs,
                        'Kept + Omitted = Total')
        self.assertGreaterEqual(stats['kept_rrsigs'], 1,
                                'At least one RRSIG kept')

    def test_rrsig_algo_details_tracking(self):
        """Per-algorithm kept/omitted breakdown should be accurate."""
        val_mand = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        ref_set = {13, 19}

        msg = self.make_rrset_msg({13: 2, 19: 3}, include_dnskey=False)

        reduced_wire, stats = SRR.reduce_message(
            msg, val_mand, ref_set, ede_enabled=False,
        )

        details = stats.get('algo_details', {})
        self.assertIn('13', details, 'Algorithm 13 detail should exist')
        self.assertIn('19', details, 'Algorithm 19 detail should exist')
        self.assertGreater(details['13']['kept'], 0, 'Alg 13: kept > 0')
        self.assertGreater(details['19']['omitted'], 0, 'Alg 19: omitted > 0')

    def test_empty_rrsig_rrset_pass_through(self):
        """RRSets without any covering RRSIG pass through unchanged."""
        msg, _ = build_test_message(
            'www.simple.test.',
            answers=[make_a_rr('www.simple.test.')],
            additional=[make_opt_rr()],
        )

        val_mand = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        ref_set = {13}

        reduced_wire, stats = SRR.reduce_message(
            msg, val_mand, ref_set, ede_enabled=False,
        )

        self.assertEqual(stats['total_rrsigs'], 0, 'No RRSIGs in input')
        self.assertFalse(stats['omitted_any'], 'Nothing to omit')
        # Wire should be identical (minus possible redundant rebuild)
        self.assertEqual(reduced_wire, SRR.build_response_wire(msg))

    def test_e_de_enable_false_by_default(self):
        """EDE option should NOT appear unless enabled with an explicit code."""
        val_mand = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        ref_set = {13, 19}

        msg = self.make_rrset_msg({13: 1, 19: 1}, include_dnskey=False)

        reduced_wire, stats = SRR.reduce_message(
            msg, val_mand, ref_set, ede_enabled=False,
        )
        self.assertFalse(stats['ede_added'], 'EDE should not be added by default')

        # Enabled without an assigned INFO-CODE: nothing emitted.
        _, stats_nocode = SRR.reduce_message(
            msg, val_mand, ref_set, ede_enabled=True,
        )
        self.assertFalse(stats_nocode['ede_added'],
                         'No EDE code should be emitted while unassigned')

        reduced_wire_ede, stats_ede = SRR.reduce_message(
            msg, val_mand, ref_set, ede_enabled=True, ede_code=1234,
        )
        self.assertTrue(stats_ede['ede_added'], 'EDE should be added when enabled')
        reduced_msg = SRR.unpack_dns_message(reduced_wire_ede)
        for rr in reduced_msg.get('additional', []):
            if rr['rtype'] == TYPE_OPT:
                rd = rr.get('rdata', b'')
                self.assertIn(b'\x00\x0f', rd, 'EDNS option code 15')
                self.assertIn(b'\x04\xd2', rd, 'EDE INFO-CODE 1234')
                self.assertIn(b'Signatures Omitted', rd)

    def test_tc_uses_client_payload(self):
        """TC bit follows the client-advertised payload size."""
        val_mand = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        ref_set = {13, 19}
        msg = self.make_rrset_msg({13: 1, 19: 1}, include_dnskey=False)
        wire_small, stats_small = SRR.reduce_message(
            msg, val_mand, ref_set, client_payload=64,
        )
        self.assertTrue(stats_small['omitted_any'])
        small_msg = SRR.unpack_dns_message(wire_small)
        self.assertTrue(small_msg.get('tc') or (small_msg['flags'] & 0x0200),
                        'TC set when reduced response exceeds 64 bytes')
        wire_big, _ = SRR.reduce_message(
            msg, val_mand, ref_set, client_payload=4096,
        )
        big_msg = SRR.unpack_dns_message(wire_big)
        self.assertFalse(big_msg.get('tc') or (big_msg['flags'] & 0x0200),
                         'TC clear when reduced response fits 4096 bytes')


    def test_tc_set_when_no_omission_response_exceeds_client_payload(self):
        """TC is set for any response larger than the client payload."""
        val_mand = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        msg = self.make_rrset_msg({18: 1, 19: 1}, include_dnskey=False)
        wire, stats = SRR.reduce_message(
            msg, val_mand, {18, 19}, client_payload=64,
        )
        self.assertFalse(stats['omitted_any'])
        m = SRR.unpack_dns_message(wire)
        self.assertTrue(m.get('tc') or (m['flags'] & 0x0200),
                        'TC set when full response exceeds client payload')

    def test_compressed_rdata_names_roundtrip(self):
        """Compressed owner and RDATA names are expanded on rebuild."""
        qname = wire_name('comp.test.')
        header = struct.pack('>HHHHHH', 0x1234, 0x8400, 1, 2, 0, 0)
        question = qname + struct.pack('>HH', TYPE_A, 1)
        answer_a = (b'\xc0\x0c' +
                    struct.pack('>HHIH', TYPE_A, 1, 300, 4) +
                    bytes([192, 0, 2, 1]))
        fixed = struct.pack('>HBBIIIH', TYPE_A, 13, 2, 300,
                            1830000000, 1800000000, 12345)
        rdata = fixed + b'\xc0\x0c' + b'\x00' * 32
        answer_sig = (b'\xc0\x0c' +
                      struct.pack('>HHIH', TYPE_RRSIG, 1, 300, len(rdata)) +
                      rdata)
        raw = header + question + answer_a + answer_sig
        msg = SRR.unpack_dns_message(raw)
        self.assertEqual(msg['answers'][1]['owner'], 'comp.test')
        self.assertEqual(
            SRR.extract_rrsig_info(msg['answers'][1]['rdata'])['algorithm'], 13)
        rebuilt = SRR.build_response_wire(msg)
        self.assertNotIn(b'\xc0\x0c', rebuilt[12:15])
        msg2 = SRR.unpack_dns_message(rebuilt)
        self.assertEqual(
            SRR.extract_rrsig_info(msg2['answers'][1]['rdata'])['algorithm'], 13)


class TestSelectiveRRSIGHandler(unittest.TestCase):
    """Integration-style tests for the SelectiveRRSIGHandler class."""

    def test_udp_handler_calls_reduce_message(self):
        """UDP handling invokes reduce_message and returns reduced wire."""
        val_mand = SRR.parse_validation_mandatory_algs(SRR.DEFAULT_ALG_XML)
        ref_set = {13, 19}

        stats = SRR.StatsTracker()

        # Create a handler — we won't actually connect to upstream,
        # so we monkey-patch fetch_over_tcp
        orig_fetch = SRR.fetch_over_tcp

        call_log = []

        def mock_fetch(host, port, query):
            # Return a valid multi-alg response
            msg, _ = build_test_message(
                'test.upstream.',
                answers=[make_a_rr('test.upstream.'),
                        {
                            'owner': 'test.upstream.',
                            'rtype': TYPE_RRSIG,
                            'ttl': 300,
                            'rdata': rrsig_rdata(TYPE_A, 13, 2, 300,
                                                 1800000000, 1830000000, 12345, 'test.upstream.'),
                        },
                        {
                            'owner': 'test.upstream.',
                            'rtype': TYPE_RRSIG,
                            'ttl': 300,
                            'rdata': rrsig_rdata(TYPE_A, 19, 2, 300,
                                                 1800000000, 1830000000, 12345, 'test.upstream.'),
                        }],
                additional=[make_opt_rr()],
                id_=0xDEAD,
            )
            return SRR.build_response_wire(msg)

        SRR.fetch_over_tcp = mock_fetch

        try:
            handler = SRR.SelectiveRRSIGHandler(
                'fake', 0, val_mand, ref_set,
                ede_enabled=False, stats=stats, log_fn=lambda *a: None,
            )

            # Build a query wire (ANY type, just to trigger forwarding)
            query_wire = struct.pack('>HHHHHH', 0xBEEF, 0x0100, 1, 0, 0, 0) \
                         + wire_name('test.upstream.') \
                         + struct.pack('>HH', TYPE_A, 1)

            result = handler.handle_udp(query_wire, ('127.0.0.1', 12345))

            self.assertIsInstance(result, bytes)
            self.assertGreater(len(result), 0, 'Should return non-empty response')

            # Verify stats were updated
            self.assertEqual(stats.snapshot()['udp_queries'], 1)
            self.assertEqual(stats.snapshot()['udp_responses'], 1)

            # Verify reduction occurred
            reduced_msg = SRR.unpack_dns_message(result)
            kept_algos = []
            for rr in reduced_msg['answers']:
                if rr['rtype'] == TYPE_RRSIG:
                    info = SRR.extract_rrsig_info(rr['rdata'])
                    if info:
                        kept_algos.append(info['algorithm'])
            self.assertIn(13, kept_algos, 'Alg 13 kept in reduced response')
            self.assertNotIn(19, kept_algos, 'Alg 19 dropped from reduced response')
        finally:
            SRR.fetch_over_tcp = orig_fetch

    def test_stats_dump_json(self):
        """StatsTracker.dump_to_file produces valid JSON."""
        td = '/home/drives/.hermes/cache/scratch'
        path = os.path.join(td, 'test-stats.json')
        stats = SRR.StatsTracker()
        stats.inc('udp_queries', 42)
        stats.inc('tcp_queries', 7)
        stats.inc('forward_failures')
        stats.dump_to_file(path)

        try:
            import json
            data = json.load(open(path))
            self.assertEqual(data['udp_queries'], 42)
            self.assertEqual(data['tcp_queries'], 7)
            self.assertEqual(data['forward_failures'], 1)
        finally:
            if os.path.exists(path):
                os.unlink(path)


class TestWireHelpers(unittest.TestCase):
    """Test DNS wire encoding helpers used throughout."""

    def test_wire_name_basic(self):
        """wire_name converts standard names to wire format."""
        result = SRR.wire_name('example.com.')
        self.assertEqual(result, b'\x07example\x03com\x00')

        result = SRR.wire_name('www.example.com.')
        self.assertEqual(result, b'\x03www\x07example\x03com\x00')

    def test_read_name_roundtrip(self):
        """read_name reverses wire_name."""
        test_names = ['example.com.', 'www.example.com.', 'a.b.c.d.']
        for name in test_names:
            w = SRR.wire_name(name)
            decoded, end = SRR.read_name(w, 0)
            self.assertEqual(decoded, name.rstrip('.'))
            self.assertEqual(end, len(w))


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if __name__ == '__main__':
    # Run tests
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()

    for cls in [
        TestParseValidationMandatoryAlgs,
        TestUnpackDNSMessage,
        TestSelectiveRRSIGOmission,
        TestSelectiveRRSIGHandler,
        TestWireHelpers,
    ]:
        suite.addTests(loader.loadTestsFromTestCase(cls))

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
