#!/usr/bin/env python3
"""Incremental MTL draft-07 node-set frontier (A5 reference implementation).

Separate experimental path for online signing.  It keeps a stable SID so
leaf/internal hashes survive appends, updates a binary-counter frontier of
canonical power-of-two rungs, seals historical signed ladders as generations,
and can regenerate current or historical proofs when the node pool is kept.

A3/A5 authentication and generation-state corrections:
  * ladder authentication cache keys are (exact public key bytes, SHA-256 of
    the actual signed tail bytes); generation IDs alone are never cache keys;
  * verification and proof generation use rung roots parsed from the actual
    signed-ladder bytes, never from persisted generation rung metadata;
  * full signatures are classified by the actual signed-tail digest against
    the authenticated current and recorded generations; a valid full signature
    whose tail is not the current generation is never reported as current;
  * proof regeneration accepts only recorded generations and authenticates
    their signed ladders under the node-set key when available;
  * persisted generation IDs, rung metadata, frontier structure, leaf hashes,
    append history and node-pool hashes are validated on load, including that
    retained signed-ladder inner signatures authenticate under the node-set
    key and that current_generation is a recorded, retained, authenticated
    generation at the maximum recorded leaf count (history sequence is
    first-creation order; deterministic resealing of an unchanged node set
    may reactivate a recorded generation without appending a duplicate id);
  * eviction drops the signed-tail bytes from memory and serialization while
    retaining generation/rung metadata for diagnostics only (STALE_LADDER);
  * save is atomic (temp file in the destination directory, fsync, replace,
    directory fsync) and failed writes leave the prior file unchanged.

This tool is an engineering prototype; it is not wired into Mint's normal
signing path and does not change draft-05 fixtures or the draft-07 wire
format.
"""
import base64
import hashlib
import json
import os
import struct
import tempfile

MTL_LEAF = b'MTLLEAF'
MTL_INT = b'MTLINT'
CONDENSED_BASE = 76
FLAGS = b'\x00\x00'
STATE_VERSION = 2

VALID_CURRENT = 'VALID_CURRENT_LADDER'
VALID_HISTORICAL = 'VALID_HISTORICAL_LADDER'
VALID_FULL_SIGNATURE = 'VALID_FULL_SIGNATURE'
STALE_LADDER = 'STALE_LADDER_REQUIRED'
INVALID = 'INVALID_SIGNATURE'


class IncrementalError(Exception):
    pass


def ladder_cache_key(pubkey, signed_ladder):
    """Identity for an authenticated signed ladder: public key + tail digest."""
    return (bytes(pubkey), hashlib.sha256(bytes(signed_ladder)).hexdigest())


class IncrementalNodeSet:
    """Incremental frontier with historical generations and strict validation."""

    def __init__(self, sid, hash_fn, key=None, workdir=None, deterministic=True,
                 retain_nodes=True):
        if len(sid) != 32:
            raise ValueError('SID must be 32 octets')
        self.sid = bytes(sid)
        self.hash_fn = hash_fn
        self.key = key
        self.workdir = workdir
        self.deterministic = deterministic
        self.retain_nodes = bool(retain_nodes)
        self.n = 0
        self.stack = []          # (l, r, hash16), canonical binary-counter rungs
        self.nodes = {}          # (l, r) -> hash16; proof-capable node pool
        self.randomizers = []
        self.leaf_hashes = []
        self.generation_history = []   # metadata; signed_ladder None when evicted
        self.retained_ladders = {}     # tailhash hex -> generation dict
        self.current_generation = None
        self.hash_calls_leaf = 0
        self.hash_calls_internal = 0
        self.append_counts = []        # per append merge counts
        self._ladder_auth_cache = {}   # (pubkey bytes, tail digest) -> bool

    # ---------- raw hashing ----------
    def _leaf(self, msg, rnd, idx):
        h = self.hash_fn(self.sid + rnd + struct.pack('>Q', idx) + b'\x00' + msg,
                         16, s=MTL_LEAF)
        self.hash_calls_leaf += 1
        return h

    def _internal_raw(self, left, right, lh, rh):
        return self.hash_fn(self.sid + struct.pack('>QQ', left, right) + lh + rh,
                            16, s=MTL_INT)

    def _internal(self, left, right, lh, rh):
        h = self._internal_raw(left, right, lh, rh)
        self.hash_calls_internal += 1
        return h

    # ---------- frontier ----------
    def append(self, msg, randomizer):
        if len(randomizer) != 16:
            raise ValueError('randomizer must be 16 octets')
        i = self.n
        h = self._leaf(msg, randomizer, i)
        self.leaf_hashes.append(h)
        self.randomizers.append(bytes(randomizer))
        if self.retain_nodes:
            self.nodes[(i, i)] = h
        cur = (i, i, h)
        merges = 0
        while self.stack and (self.stack[-1][1] - self.stack[-1][0] + 1) == (cur[1] - cur[0] + 1):
            left = self.stack.pop()
            h = self._internal(left[0], cur[1], left[2], cur[2])
            cur = (left[0], cur[1], h)
            if self.retain_nodes:
                self.nodes[(cur[0], cur[1])] = h
            merges += 1
        self.stack.append(cur)
        self.n += 1
        self.append_counts.append(merges)
        return {'leaf': i, 'leaf_hashes': 1, 'internal_hashes': merges,
                'rungs': len(self.stack), 'hash_calls_total': 1 + merges}

    def ladder_unsigned(self):
        out = struct.pack('>H', 0) + self.sid + struct.pack('>H', len(self.stack))
        for l, r, h in self.stack:
            out += struct.pack('>QQ', l, r) + h
        return out

    def seal(self, key=None, workdir=None, deterministic=None):
        """Sign the current canonical ladder and make it the current generation.

        Generation identity is the SHA-256 digest of the exact signed ladder.
        Repeated deterministic sealing of an unchanged node set returns the
        already-recorded generation without appending a duplicate history
        entry.  This also applies across deterministic/randomised transitions:
        after a randomised seal created a second generation for the same
        leaves, a deterministic seal reproduces the recorded deterministic
        generation, makes it current again and leaves creation sequence
        numbers unchanged.  history sequence is first-creation order;
        current_generation records the most recently sealed generation.
        """
        key = key or self.key
        workdir = workdir or self.workdir
        deterministic = self.deterministic if deterministic is None else deterministic
        if key is None:
            raise IncrementalError('seal requires a signer key')
        if self.n < 1:
            raise IncrementalError('seal requires at least one leaf')
        unsigned = self.ladder_unsigned()
        inner = key.sign(unsigned, workdir, deterministic=deterministic)
        if len(inner) != 2420:
            raise IncrementalError(f'inner signature length {len(inner)}')
        signed_ladder = unsigned + struct.pack('>I', len(inner)) + inner
        tailhash = hashlib.sha256(signed_ladder).hexdigest()
        rungs_now = [(int(l), int(r), h.hex()) for l, r, h in self.stack]
        # Repeated deterministic sealing of an unchanged node set reproduces
        # the exact deterministic inner ML-DSA signature and therefore the
        # exact signed-ladder tail digest.  Return the existing generation
        # instead of appending a duplicate generation_id (which would also
        # invalidate persisted history).  An evicted matching generation is
        # rehydrated with the same exact signed tail.
        existing = None
        for item in self.generation_history:
            if item.get('generation_id') == tailhash:
                if (item.get('leaf_count') != self.n
                        or item.get('sid') != self.sid.hex()):
                    raise IncrementalError(
                        'existing generation identity has mismatched leaf count or SID')
                try:
                    item_rungs = [(int(l), int(r), str(h))
                                  for l, r, h in item.get('rungs', [])]
                except Exception as exc:
                    raise IncrementalError('existing generation rungs are malformed') from exc
                if item_rungs != rungs_now:
                    raise IncrementalError(
                        'existing generation identity has mismatched rung metadata')
                hold = item.get('signed_ladder')
                if hold is not None and bytes(hold) != signed_ladder:
                    raise IncrementalError(
                        'existing generation identity has mismatched signed ladder bytes')
                existing = item
                break
        if existing is not None:
            if existing.get('signed_ladder') is None:
                existing['signed_ladder'] = signed_ladder
                existing['signed_ladder_bytes'] = len(signed_ladder)
                existing['inner_signature_sha256'] = hashlib.sha256(inner).hexdigest()
                self.retained_ladders[tailhash] = existing
            if self.retained_ladders.get(tailhash) is not existing:
                raise IncrementalError('existing generation is not consistently retained')
            self.current_generation = existing
            return existing
        if tailhash in self.retained_ladders:
            raise IncrementalError('retained ladder map contains unknown generation identity')
        seq = len(self.generation_history) + 1
        gen = {
            'sequence': seq,
            'generation_id': tailhash,
            'tailhash': tailhash,
            'leaf_count': self.n,
            'sid': self.sid.hex(),
            'rungs': [[l, r, h.hex()] for l, r, h in self.stack],
            'signed_ladder': signed_ladder,
            'signed_ladder_bytes': len(signed_ladder),
            'inner_signature_sha256': hashlib.sha256(inner).hexdigest(),
        }
        self.generation_history.append(gen)
        self.retained_ladders[tailhash] = gen
        self.current_generation = gen
        return gen

    def evict_ladder_keep_history(self, generation_id):
        """Release retained signed-tail bytes; keep diagnostic metadata only.

        The generation stays in generation_history with signed_ladder=None so
        historical rung metadata can still identify a proof as requiring an
        unavailable signed ladder (STALE_LADDER_REQUIRED).  It can never again
        produce VALID_CURRENT_LADDER or VALID_HISTORICAL_LADDER.
        """
        if generation_id not in self.retained_ladders:
            return False
        if self.current_generation and self.current_generation['generation_id'] == generation_id:
            raise IncrementalError('cannot evict current generation ladder')
        gen = self.retained_ladders.pop(generation_id)
        gen['signed_ladder'] = None
        return True

    # ---------- authenticated ladder parsing ----------
    @staticmethod
    def _parse_ladder_bytes(sid, tail):
        import mldsa44
        parsed, err = mldsa44._parse_signed_ladder(tail, sid)
        if err:
            return None, err
        return parsed, None

    def _generation_tail(self, gen):
        tail = gen.get('signed_ladder')
        if tail is None:
            return None, None, 'signed ladder not retained'
        if not isinstance(tail, (bytes, bytearray)):
            return None, None, 'signed ladder bytes missing or wrong type'
        tail = bytes(tail)
        digest = hashlib.sha256(tail).hexdigest()
        if gen.get('generation_id') != digest:
            return None, None, 'generation id does not match actual signed tail digest'
        if gen.get('sid') != self.sid.hex():
            return None, None, 'generation SID does not match node-set SID'
        return tail, digest, None

    def _verify_ladder_inner(self, gen, pubkey, workdir, ladder_cache=None):
        """Authenticate the signed ladder under exact public key + tail digest."""
        tail, digest, err = self._generation_tail(gen)
        if err:
            return False
        key = ladder_cache_key(pubkey, tail)
        if ladder_cache is not None and key in ladder_cache:
            return bool(ladder_cache[key])
        parsed, perr = self._parse_ladder_bytes(self.sid, tail)
        if perr:
            ok = False
        else:
            import mldsa44
            ok, _out = mldsa44.mldsa_verify(parsed['signed_ladder'], pubkey,
                                            parsed['inner_sig'], workdir)
            ok = bool(ok)
        if ladder_cache is not None:
            ladder_cache[key] = ok
        return ok

    def _authenticated_rungs(self, gen, pubkey, workdir, ladder_cache=None):
        """Return (rungs dict, tail digest, error) from actual signed bytes."""
        tail, digest, err = self._generation_tail(gen)
        if err:
            return None, None, err
        parsed, err = self._parse_ladder_bytes(self.sid, tail)
        if err:
            return None, None, err
        if not self._verify_ladder_inner(gen, pubkey, workdir, ladder_cache):
            return None, digest, 'signed ladder inner signature invalid for public key'
        return dict(parsed['rungs']), digest, None

    def _node_set_public_key(self):
        """Return the configured node-set public key bytes, if any."""
        key = self.key
        if key is None:
            return None
        pub = getattr(key, 'pub', None)
        if isinstance(pub, (bytes, bytearray)) and len(pub) == 1312:
            return bytes(pub)
        if isinstance(key, (bytes, bytearray)) and len(key) == 1312:
            return bytes(key)
        return None

    def _resolve_recorded_generation(self, generation):
        """Resolve a recorded generation; never generate proofs for a forged dict."""
        if generation is None:
            generation = self.current_generation
        if generation is None:
            raise IncrementalError('no sealed generation')
        if isinstance(generation, str):
            gid = generation
            for gen in self.generation_history:
                if gen.get('generation_id') == gid:
                    return gen
            raise IncrementalError(f'generation {gid} is not recorded in generation_history')
        if not isinstance(generation, dict):
            raise IncrementalError('generation must be a recorded generation dict')
        for gen in self.generation_history:
            if gen is generation:
                return gen
        gid = generation.get('generation_id')
        for gen in self.generation_history:
            if gen.get('generation_id') == gid:
                supplied = generation.get('signed_ladder')
                recorded = gen.get('signed_ladder')
                if (supplied is not None and recorded is not None
                        and bytes(supplied) != bytes(recorded)):
                    raise IncrementalError(
                        'supplied signed ladder does not match recorded generation')
                return gen
        raise IncrementalError(
            f'generation {gid!r} is not recorded in generation_history')

    # ---------- proofs ----------
    def _rung_for_generation(self, gen, leaf):
        tail, digest, err = self._generation_tail(gen)
        if err:
            raise IncrementalError(err)
        parsed, err = self._parse_ladder_bytes(self.sid, tail)
        if err:
            raise IncrementalError(err)
        for (l, r), root in parsed['rungs'].items():
            if l <= leaf <= r:
                if self.retain_nodes and self.nodes.get((l, r)) != root:
                    raise IncrementalError(
                        f'node-pool root mismatch for signed rung {(l, r)}')
                return l, r, root
        raise IncrementalError(
            f'leaf {leaf} not in signed ladder of generation {gen["generation_id"]}')

    def proof_for_leaf(self, leaf, generation=None, with_ladder=False,
                       ladder_only=False):
        """Regenerate condensed (and optionally full) signature for a leaf.

        The selected generation must still retain its authenticated signed
        ladder; rung bounds and roots come from those signed bytes.  The
        generated proof root is checked against the signed rung root.
        """
        if not self.retain_nodes:
            raise IncrementalError('proof regeneration requires retained node pool')
        generation = self._resolve_recorded_generation(generation)
        if leaf < 0 or leaf >= generation['leaf_count']:
            raise IncrementalError('leaf outside generation range')
        if leaf >= len(self.randomizers):
            raise IncrementalError('randomizer unavailable')
        if generation.get('signed_ladder') is None:
            raise IncrementalError('signed ladder not retained for generation')
        pub = self._node_set_public_key()
        if pub is not None and not self._verify_ladder_inner(
                generation, pub, self.workdir, self._ladder_auth_cache):
            raise IncrementalError(
                'signed ladder inner signature is not authenticated for node-set key')
        rl, rr, root = self._rung_for_generation(generation, leaf)
        size = rr - rl + 1
        if size & (size - 1):
            raise IncrementalError('rung is not a power of two')
        depth = size.bit_length() - 1
        sibs = []
        offset = leaf - rl
        for k in range(1, depth + 1):
            size_k = 1 << k
            start = rl + (offset & ~(size_k - 1))
            mid = start + (size_k >> 1)
            if leaf < mid:
                sib_range = (mid, start + size_k - 1)
            else:
                sib_range = (start, mid - 1)
            if sib_range not in self.nodes:
                raise IncrementalError(f'missing node {sib_range} for proof')
            sibs.append(self.nodes[sib_range])
        condensed = (FLAGS + self.sid + self.randomizers[leaf] +
                     struct.pack('>QQQH', leaf, rl, rr, depth) +
                     b''.join(sibs))
        # Verify the regenerated proof root against the signed-ladder rung root.
        h = self.nodes.get((leaf, leaf))
        if h is None:
            raise IncrementalError('missing leaf node for proof')
        li = ri = leaf
        for k, sib in enumerate(sibs, 1):
            if k == 64:
                li, ri = 0, (1 << 64) - 1
                mid = 1 << 63
            else:
                size_k = 1 << k
                start = rl + (offset & ~(size_k - 1))
                li, ri = start, start + size_k - 1
                mid = start + (size_k >> 1)
            if leaf < mid:
                h = self.hash_fn(self.sid + struct.pack('>QQ', li, ri) + h + sib,
                                 16, s=MTL_INT)
            else:
                h = self.hash_fn(self.sid + struct.pack('>QQ', li, ri) + sib + h,
                                 16, s=MTL_INT)
        if (li, ri) != (rl, rr) or h != root:
            raise IncrementalError('regenerated proof root does not match signed ladder')
        if ladder_only:
            return generation['signed_ladder']
        if with_ladder:
            return condensed + generation['signed_ladder']
        return condensed

    # ---------- verification / classification ----------
    def classify_condensed(self, msg, sig, pubkey, workdir, ladder_cache=None,
                           current_only=False):
        """Classify condensed/full signature against authenticated signed ladders.

        Cache keys include the exact public key and the SHA-256 of the actual
        signed tail bytes.  Rung roots always come from authenticated signed
        ladder bytes, never from generation metadata.
        """
        import mldsa44
        parsed, err = mldsa44._parse_signature(sig, '07')
        if err:
            return {'status': INVALID, 'reason': err,
                    'current_generation_id': self.current_generation['generation_id']
                    if self.current_generation else None,
                    'current_compatible': False}
        if parsed['tail']:
            tail = bytes(parsed['tail'])
            tailhash = hashlib.sha256(tail).hexdigest()
            ok, sig_ok, out = mldsa44.mtl_verify(msg, sig, pubkey, workdir,
                                                 draft='07', ladder_cache={})
            cur = self.current_generation
            cur_id = cur['generation_id'] if cur else None
            if not (ok and sig_ok):
                return {'status': INVALID, 'reason': out,
                        'generation_id': tailhash,
                        'current_generation_id': cur_id,
                        'current_compatible': False, 'full_signature': True,
                        'known_generation': any(g.get('generation_id') == tailhash
                                                for g in self.generation_history)}
            # A full signature carries and authenticates its own signed ladder.
            # Classify its generation state from the actual tail digest, never
            # by assuming it belongs to the current generation.
            cur_authenticated = (
                cur is not None and cur.get('signed_ladder') is not None
                and any(g is cur for g in self.generation_history)
                and cur.get('generation_id') == tailhash
                and bytes(cur['signed_ladder']) == tail)
            known = [g for g in self.generation_history
                     if g.get('generation_id') == tailhash]
            if cur_authenticated:
                return {'status': VALID_CURRENT,
                        'reason': 'full signature carrying the authenticated current generation ladder',
                        'generation_id': tailhash,
                        'current_generation_id': cur_id,
                        'current_compatible': True, 'full_signature': True,
                        'known_generation': True, 'generation_retained': True}
            if known:
                gen = known[-1]
                retained = gen.get('signed_ladder') is not None
                return {'status': VALID_HISTORICAL,
                        'reason': 'full signature carrying a recorded historical generation ladder',
                        'generation_id': tailhash,
                        'current_generation_id': cur_id,
                        'current_compatible': False, 'full_signature': True,
                        'known_generation': True, 'generation_retained': retained}
            return {'status': VALID_FULL_SIGNATURE,
                    'reason': 'full signature carrying a valid signed ladder outside recorded generations',
                    'generation_id': tailhash,
                    'current_generation_id': cur_id,
                    'current_compatible': False, 'full_signature': True,
                    'known_generation': False, 'generation_retained': False}
        rl, rr = parsed['rung_left'], parsed['rung_right']
        root = mldsa44._proof_root(parsed, msg, rl, rr)
        if root is None:
            return {'status': INVALID, 'reason': 'proof root could not be computed',
                    'current_generation_id': self.current_generation['generation_id']
                    if self.current_generation else None,
                    'current_compatible': False}
        cur = self.current_generation
        cur_id = cur['generation_id'] if cur else None
        current_auth_error = None
        if cur is not None:
            rungs, digest, aerr = self._authenticated_rungs(
                cur, pubkey, workdir, ladder_cache)
            if rungs is None:
                current_auth_error = aerr
            elif rungs.get((rl, rr)) == root:
                return {'status': VALID_CURRENT,
                        'reason': 'matches current authenticated ladder rung',
                        'generation_id': digest,
                        'current_generation_id': cur_id,
                        'current_compatible': True}
        matched_retained_auth_error = None
        if not current_only:
            for gen in reversed(self.generation_history):
                if gen is cur:
                    continue
                if gen.get('signed_ladder') is None:
                    continue
                rungs, digest, aerr = self._authenticated_rungs(
                    gen, pubkey, workdir, ladder_cache)
                if rungs is None:
                    if aerr == 'signed ladder inner signature invalid for public key':
                        # Only count this as a failure to authenticate if the
                        # proof would otherwise match this ladder's parsed rungs.
                        tail = gen.get('signed_ladder')
                        parsed_l, perr = self._parse_ladder_bytes(self.sid, tail) \
                            if isinstance(tail, (bytes, bytearray)) else (None, 'bad')
                        if parsed_l is not None and parsed_l['rungs'].get((rl, rr)) == root:
                            matched_retained_auth_error = (digest or gen.get('generation_id'), aerr)
                    continue
                if rungs.get((rl, rr)) == root:
                    return {'status': VALID_HISTORICAL,
                            'reason': 'matches retained authenticated historical ladder',
                            'generation_id': digest,
                            'current_generation_id': cur_id,
                            'current_compatible': False}
        # Diagnostic stale-ladder scan.  In default mode only evicted
        # generations (no signed tail) are diagnostic; current_only intentionally
        # ignores retained historical ladders and reports STALE for a recorded
        # historical rung.
        for gen in reversed(self.generation_history):
            if gen is cur:
                continue
            if not current_only and gen.get('signed_ladder') is not None:
                continue
            if any((l, r) == (rl, rr) and bytes.fromhex(h) == root
                   for l, r, h in gen['rungs']):
                return {'status': STALE_LADDER,
                        'reason': 'matches recorded historical rung; signed ladder not available',
                        'generation_id': gen['generation_id'],
                        'current_generation_id': cur_id,
                        'current_compatible': False}
        if current_auth_error:
            return {'status': INVALID, 'reason': current_auth_error,
                    'current_generation_id': cur_id, 'current_compatible': False}
        if matched_retained_auth_error:
            return {'status': INVALID,
                    'reason': 'signed ladder authentication failed for public key',
                    'generation_id': matched_retained_auth_error[0],
                    'current_generation_id': cur_id, 'current_compatible': False}
        return {'status': INVALID, 'reason': 'no matching ladder rung or Merkle path',
                'current_generation_id': cur_id, 'current_compatible': False}

    # ---------- validation ----------
    def _expected_nodes(self):
        """Recompute canonical frontier and node pool from stored leaf hashes."""
        stack = []
        nodes = {}
        for i, h in enumerate(self.leaf_hashes):
            if len(h) != 16:
                raise IncrementalError(f'leaf hash {i} is not 16 bytes')
            nodes[(i, i)] = h
            cur = (i, i, h)
            while stack and (stack[-1][1] - stack[-1][0] + 1) == (cur[1] - cur[0] + 1):
                left = stack.pop()
                nh = self._internal_raw(left[0], cur[1], left[2], cur[2])
                nodes[(left[0], cur[1])] = nh
                cur = (left[0], cur[1], nh)
            stack.append(cur)
        return stack, nodes

    def validate(self):
        """Validate frontier, leaf hashes, node pool and generation records."""
        import mldsa44
        if not isinstance(self.sid, (bytes, bytearray)) or len(self.sid) != 32:
            raise IncrementalError('invalid SID')
        if self.n < 0:
            raise IncrementalError('negative leaf count')
        if len(self.stack) != len(rungs_for(self.n)):
            raise IncrementalError('frontier rung count does not match canonical decomposition')
        expected_ranges = rungs_for(self.n)
        for idx, ((l, r, h), (el, er)) in enumerate(zip(self.stack, expected_ranges)):
            if (l, r) != (el, er) or not isinstance(h, (bytes, bytearray)) or len(h) != 16:
                raise IncrementalError(f'invalid frontier rung {idx}')
        if len(self.randomizers) != self.n:
            raise IncrementalError('randomizer count does not match leaf count')
        if any(len(x) != 16 for x in self.randomizers):
            raise IncrementalError('randomizer length is not 16')
        if len(self.leaf_hashes) != self.n:
            raise IncrementalError('leaf hash count does not match leaf count')
        if any(len(x) != 16 for x in self.leaf_hashes):
            raise IncrementalError('leaf hash length is not 16')
        if len(self.append_counts) != self.n:
            raise IncrementalError('append history length does not match leaf count')
        if any((not isinstance(x, int)) or x < 0 for x in self.append_counts):
            raise IncrementalError('invalid append merge count')
        if sum(self.append_counts) != self.n - self.n.bit_count():
            raise IncrementalError('append merge counts do not match canonical frontier')
        if self.hash_calls_leaf != self.n:
            raise IncrementalError('leaf hash counter does not match leaf count')
        if self.hash_calls_internal != sum(self.append_counts):
            raise IncrementalError('internal hash counter does not match append history')
        if self.retain_nodes:
            stack_expected, nodes_expected = self._expected_nodes()
            if list(self.stack) != stack_expected:
                raise IncrementalError('frontier hashes do not match leaf hashes')
            if self.nodes != nodes_expected:
                raise IncrementalError('node pool does not match canonical frontier')
        else:
            if self.nodes:
                raise IncrementalError('node pool present while retain_nodes is false')
        # generation history structure and authenticated rung metadata
        seen_ids = set()
        prev_leaf_count = 0
        for seq, gen in enumerate(self.generation_history, 1):
            if gen.get('sequence') != seq:
                raise IncrementalError(f'generation sequence mismatch at {seq}')
            gid = gen.get('generation_id')
            if (not isinstance(gid, str) or len(gid) != 64
                    or any(c not in '0123456789abcdef' for c in gid)):
                raise IncrementalError(f'invalid generation id at sequence {seq}')
            if gid in seen_ids:
                raise IncrementalError(f'duplicate generation id {gid}')
            seen_ids.add(gid)
            lc = gen.get('leaf_count')
            if not isinstance(lc, int) or lc < 1 or lc > self.n:
                raise IncrementalError(f'invalid generation leaf_count at sequence {seq}')
            if lc < prev_leaf_count:
                raise IncrementalError('generation leaf_count decreased')
            prev_leaf_count = lc
            if gen.get('sid') != self.sid.hex():
                raise IncrementalError(f'generation SID mismatch at sequence {seq}')
            mrungs = gen.get('rungs')
            if not isinstance(mrungs, list):
                raise IncrementalError(f'generation rungs missing at sequence {seq}')
            meta = {}
            canonical = rungs_for(lc)
            if len(mrungs) != len(canonical):
                raise IncrementalError(f'generation rung count mismatch at sequence {seq}')
            for item, (el, er) in zip(mrungs, canonical):
                if not isinstance(item, (list, tuple)) or len(item) != 3:
                    raise IncrementalError(f'malformed generation rung at sequence {seq}')
                l, r, h = item
                if not isinstance(l, int) or not isinstance(r, int) or (l, r) != (el, er):
                    raise IncrementalError(f'generation rung range mismatch at sequence {seq}')
                try:
                    hb = bytes.fromhex(h) if isinstance(h, str) else None
                except ValueError:
                    hb = None
                if hb is None or len(hb) != 16:
                    raise IncrementalError(f'generation rung root malformed at sequence {seq}')
                meta[(l, r)] = hb
                if self.retain_nodes and self.nodes.get((l, r)) != hb:
                    raise IncrementalError(f'generation rung root does not match node pool at sequence {seq}')
            tail = gen.get('signed_ladder')
            if tail is None:
                # Evicted generation: diagnostic metadata only; no signed bytes
                # may remain on the object.
                if gid in self.retained_ladders:
                    raise IncrementalError('evicted generation still in retained_ladders')
                if gen.get('signed_ladder_bytes') is not None:
                    if not isinstance(gen.get('signed_ladder_bytes'), int) or gen['signed_ladder_bytes'] < 1:
                        raise IncrementalError('invalid evicted ladder byte metadata')
                continue
            if not isinstance(tail, (bytes, bytearray)):
                raise IncrementalError(f'signed ladder missing or malformed at sequence {seq}')
            tail = bytes(tail)
            digest = hashlib.sha256(tail).hexdigest()
            if digest != gid:
                raise IncrementalError(f'generation id does not match signed tail at sequence {seq}')
            if gen.get('signed_ladder_bytes') != len(tail):
                raise IncrementalError(f'signed ladder length mismatch at sequence {seq}')
            parsed, perr = self._parse_ladder_bytes(self.sid, tail)
            if perr:
                raise IncrementalError(f'signed ladder parse error at sequence {seq}: {perr}')
            if parsed['rungs'] != meta:
                raise IncrementalError(f'signed ladder rungs do not match generation metadata at sequence {seq}')
            inner_sha = hashlib.sha256(parsed['inner_sig']).hexdigest()
            if gen.get('inner_signature_sha256') and gen.get('inner_signature_sha256') != inner_sha:
                raise IncrementalError(f'inner signature digest mismatch at sequence {seq}')
            if self.retained_ladders.get(gid) is not gen:
                raise IncrementalError(f'retained ladder map mismatch at sequence {seq}')
            pub = self._node_set_public_key()
            if pub is not None and not self._verify_ladder_inner(
                    gen, pub, self.workdir, self._ladder_auth_cache):
                raise IncrementalError(
                    f'signed ladder inner signature invalid for node-set key at sequence {seq}')
        if self.retained_ladders and not self.generation_history:
            raise IncrementalError('retained ladders present without generation history')
        for gid, gen in self.retained_ladders.items():
            if gen.get('generation_id') != gid or gen.get('signed_ladder') is None:
                raise IncrementalError('retained ladder map has invalid entry')
            if gen not in self.generation_history:
                raise IncrementalError('retained ladder not in generation history')
        for gen in self.generation_history:
            if gen.get('signed_ladder') is not None and gen['generation_id'] not in self.retained_ladders:
                raise IncrementalError('generation with signed ladder not in retained map')
        if self.generation_history:
            if self.current_generation is None:
                raise IncrementalError('generation history present without current generation')
            if self.current_generation not in self.generation_history:
                raise IncrementalError('current generation not in history')
            if self.current_generation.get('signed_ladder') is None:
                raise IncrementalError('current generation signed ladder is not retained')
            max_leaf_count = max(g.get('leaf_count', 0) for g in self.generation_history)
            if self.current_generation.get('leaf_count') != max_leaf_count:
                raise IncrementalError(
                    'current generation leaf_count is not the maximum recorded leaf count')
        elif self.current_generation is not None:
            raise IncrementalError('current generation set without history')
        return True

    # ---------- persistence ----------
    def _state_body(self, include_nodes=True):
        nodes_included = bool(include_nodes and self.retain_nodes)
        return {
            'version': STATE_VERSION,
            'sid': self.sid.hex(),
            'n': self.n,
            'nodes_included': nodes_included,
            'stack': [[l, r, h.hex()] for l, r, h in self.stack],
            'randomizers': [x.hex() for x in self.randomizers],
            'leaf_hashes': [x.hex() for x in self.leaf_hashes],
            'nodes': ([[l, r, h.hex()] for (l, r), h in sorted(self.nodes.items())]
                      if nodes_included else []),
            'hash_calls_leaf': self.hash_calls_leaf,
            'hash_calls_internal': self.hash_calls_internal,
            'append_counts': list(self.append_counts),
            'generations': [{
                'sequence': g['sequence'],
                'generation_id': g['generation_id'],
                'leaf_count': g['leaf_count'],
                'sid': g['sid'],
                'rungs': [[l, r, h] for l, r, h in g['rungs']],
                'signed_ladder': (base64.b64encode(g['signed_ladder']).decode()
                                  if g.get('signed_ladder') is not None else None),
                'signed_ladder_bytes': g.get('signed_ladder_bytes'),
                'inner_signature_sha256': g.get('inner_signature_sha256'),
            } for g in self.generation_history],
            'current_generation': self.current_generation['generation_id']
            if self.current_generation else None,
        }

    def state_digest(self, include_nodes=True):
        body = self._state_body(include_nodes=include_nodes)
        return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':')).encode()).hexdigest()

    def to_dict(self, include_nodes=True):
        self.validate()
        body = self._state_body(include_nodes=include_nodes)
        body['state_digest'] = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        return body

    @classmethod
    def from_dict(cls, data, hash_fn, key=None, workdir=None, deterministic=True,
                  retain_nodes=True):
        if not isinstance(data, dict):
            raise IncrementalError('persisted state is not a JSON object')
        if data.get('version') != STATE_VERSION:
            raise IncrementalError(f'unsupported persisted state version {data.get("version")!r}')
        if 'state_digest' not in data:
            raise IncrementalError('persisted state missing state_digest')
        raw_body = {k: v for k, v in data.items() if k != 'state_digest'}
        raw_digest = hashlib.sha256(
            json.dumps(raw_body, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        if raw_digest != data['state_digest']:
            raise IncrementalError('persisted state digest mismatch')
        try:
            obj = cls(bytes.fromhex(data['sid']), hash_fn, key=key, workdir=workdir,
                      deterministic=deterministic, retain_nodes=retain_nodes)
            obj.n = int(data['n'])
            obj.stack = [(int(l), int(r), bytes.fromhex(h)) for l, r, h in data['stack']]
            obj.randomizers = [bytes.fromhex(x) for x in data['randomizers']]
            obj.leaf_hashes = [bytes.fromhex(x) for x in data['leaf_hashes']]
            obj.hash_calls_leaf = int(data.get('hash_calls_leaf', 0))
            obj.hash_calls_internal = int(data.get('hash_calls_internal', 0))
            obj.append_counts = [int(x) for x in data.get('append_counts', [])]
            nodes_included = bool(data.get('nodes_included', bool(data.get('nodes'))))
            loaded_nodes = {}
            if nodes_included:
                if not isinstance(data.get('nodes'), list):
                    raise IncrementalError('nodes_included is true but nodes list is missing')
                for l, r, h in data['nodes']:
                    loaded_nodes[(int(l), int(r))] = bytes.fromhex(h)
            elif data.get('nodes'):
                raise IncrementalError('nodes present while nodes_included is false')
            if retain_nodes and obj.n > 0 and not nodes_included:
                raise IncrementalError('persisted state does not include the required node pool')
            # Temporarily validate with loaded nodes when present.
            obj.nodes = loaded_nodes
            obj.retain_nodes = bool(retain_nodes or loaded_nodes)
            obj.generation_history = []
            obj.retained_ladders = {}
            obj.current_generation = None
            for g in data.get('generations', []):
                if not isinstance(g, dict):
                    raise IncrementalError('malformed generation record')
                rungs_meta = []
                for item in g.get('rungs', []):
                    l, r, h = item
                    rungs_meta.append((int(l), int(r), str(h)))
                tail = g.get('signed_ladder')
                if tail is not None:
                    if not isinstance(tail, str):
                        raise IncrementalError('malformed signed_ladder encoding')
                    tail = base64.b64decode(tail, validate=True)
                gen = {
                    'sequence': g.get('sequence'),
                    'generation_id': g.get('generation_id'),
                    'tailhash': g.get('generation_id'),
                    'leaf_count': g.get('leaf_count'),
                    'sid': g.get('sid'),
                    'rungs': rungs_meta,
                    'signed_ladder': tail,
                    'signed_ladder_bytes': g.get('signed_ladder_bytes'),
                    'inner_signature_sha256': g.get('inner_signature_sha256'),
                }
                obj.generation_history.append(gen)
                if tail is not None:
                    obj.retained_ladders[gen['generation_id']] = gen
            cur_id = data.get('current_generation')
            if cur_id is not None:
                for gen in obj.generation_history:
                    if gen['generation_id'] == cur_id:
                        obj.current_generation = gen
                        break
                if obj.current_generation is None:
                    raise IncrementalError('current_generation does not identify a persisted generation')
            obj.validate()
            if not retain_nodes:
                obj.nodes = {}
                obj.retain_nodes = False
        except IncrementalError:
            raise
        except Exception as exc:
            raise IncrementalError(f'malformed persisted state: {exc}') from exc
        return obj

    def save(self, path, include_nodes=True):
        """Atomically persist state: temp file, fsync, replace, directory fsync."""
        text = json.dumps(self.to_dict(include_nodes=include_nodes), sort_keys=True) + '\n'
        directory = os.path.dirname(os.path.abspath(path)) or '.'
        os.makedirs(directory, exist_ok=True)
        prefix = '.' + os.path.basename(path) + '.tmp-'
        fd, tmp = tempfile.mkstemp(prefix=prefix, dir=directory)
        try:
            with os.fdopen(fd, 'w') as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            try:
                dfd = os.open(directory, getattr(os, 'O_DIRECTORY', 0))
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            except OSError:
                pass
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return path

    @classmethod
    def load(cls, path, hash_fn, key=None, workdir=None, deterministic=True,
             retain_nodes=True):
        try:
            with open(path) as f:
                data = json.load(f)
        except (OSError, ValueError) as exc:
            raise IncrementalError(f'failed to load persisted state: {exc}') from exc
        return cls.from_dict(data, hash_fn, key=key, workdir=workdir,
                             deterministic=deterministic, retain_nodes=retain_nodes)


def _compact_stats(n, leaf_calls, internal_calls, append_counts):
    merges = sum(append_counts)
    return {
        'leaves': n,
        'leaf_hashes': leaf_calls,
        'internal_hashes': internal_calls,
        'total_hash_calls': leaf_calls + internal_calls,
        'final_rungs': len(rungs_for(n)),
        'max_internal_merges_per_append': max(append_counts) if append_counts else 0,
        'avg_internal_merges_per_append':
            (sum(append_counts) / len(append_counts)) if append_counts else 0.0,
        'single_full_build_hash_calls': 2 * n - n.bit_count(),
        'incremental_equals_single_build': (leaf_calls + internal_calls) == 2 * n - n.bit_count(),
        'rebuild_each_append_hash_calls':
            sum(2 * k - k.bit_count() for k in range(1, n + 1)),
    }


def rungs_for(n):
    out = []
    left = 0
    for bit in range(n.bit_length() - 1, -1, -1):
        if n & (1 << bit):
            out.append((left, left + (1 << bit) - 1))
            left += 1 << bit
    return out
