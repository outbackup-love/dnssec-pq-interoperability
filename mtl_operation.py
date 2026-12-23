"""Operation-owned prepared verification records for algorithm 18/19 MTL.

B4 Assay integration.  One ``Operation`` is created per Assay run (or per
library caller) and owns every immutable prepared record used by the draft-07
preverify pass, the optional native batch proof-root pre-pass, the ordinary
per-RRSIG verification loop, the strict shared-tree engine and DNSKEY signer
tracking.

Design notes
------------
* Prepared signature records (``PreparedSignature``) are immutable frozen
  dataclasses: the exact signature bytes, the parsed structure as a
  ``MappingProxyType`` with a tuple of sibling bytes (no mutable dict/list
  escapes), the condensed bytes, the exact signed ladder tail bytes and its
  SHA-256 ``tailhash``, plus a reference to the immutable ``LadderParse`` for
  the tail.  Signature bytes are parsed at most once per distinct byte string.
* Prepared signed messages (``Operation.prepare_message``) are built exactly
  once per RRSIG through an operation-owned ``PreparedRRset`` cache; the
  module-global ``Assay._PREPARED_RRSETS`` dict is not used by the operation.
* Prepared candidate-key lists per key tag are immutable tuples of
  ``PreparedKey`` frozen dataclasses (raw key bytes, keyid, flags, rdata and,
  for the in-process ML-DSA backend, an operation-owned public-key handle).
* Authenticated ladders are memoised per exact ``(key_bytes, tailhash)`` so
  each distinct pair is ML-DSA authenticated at most once per operation.
  Results are immutable ``AuthResult`` records exposed read-only.
* The module-global signature parse LRU is bypassed by default (operation-local
  parsed entries replace it).  ``use_global_parse_cache=True`` or
  ``MTL_OPERATION_GLOBAL_PARSE_CACHE=1`` routes parsing through the global LRU
  for comparison measurements; the operation clears it on close.  The
  module-global proof-root preload map is cleared on open and close and is not
  used for operation-owned roots.
* Cache lifetime: ``with Operation(...) as op:`` or ``op.close()``.  close()
  is deterministic and idempotent: it computes final cache accounting, clears
  every operation-owned dict, releases operation-owned ML-DSA public-key
  handles and marks the operation closed.  stats() remains readable after
  close (with cache_bytes == 0 and historical counts preserved).
"""
import hashlib
import os
import time
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping, Optional

import mtl_counters as _mc


def _freeze_parsed(parsed):
    """Return an immutable Mapping view of a parsed signature dict."""
    if parsed is None:
        return None
    siblings = tuple(parsed['siblings'])
    data = {
        'flags': int(parsed['flags']),
        'sid': bytes(parsed['sid']),
        'randomizer': bytes(parsed['randomizer']),
        'leaf': int(parsed['leaf']),
        'rung_left': int(parsed['rung_left']),
        'rung_right': int(parsed['rung_right']),
        'sibs': int(parsed['sibs']),
        'siblings': siblings,
        'condensed': bytes(parsed['condensed']),
        'tail': bytes(parsed['tail']),
    }
    return MappingProxyType(data)


@dataclass(frozen=True)
class LadderParse:
    """Immutable ladder-parse record compatible with mtl_strict/mldsa44."""
    tail: bytes
    tailhash: bytes
    sid: bytes
    ladder: Optional[Mapping] = None
    error: Optional[str] = None

    def __getitem__(self, key):
        if key == 'ladder':
            return self.ladder
        if key == 'err':
            return self.error
        if key == 'sid':
            return self.sid
        raise KeyError(key)

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default


@dataclass(frozen=True)
class PreparedSignature:
    """One immutable prepared MTL signature record."""
    sig: bytes
    parsed: Optional[Mapping]
    error: Optional[str]
    condensed: Optional[bytes]
    tail: Optional[bytes]
    tailhash: Optional[bytes]
    is_condensed: bool
    ladder_parse: Optional[LadderParse] = None

    def __getitem__(self, key):
        return getattr(self, key)


@dataclass(frozen=True)
class PreparedKey:
    """Immutable prepared DNSKEY candidate record (key bytes are immutable)."""
    flags: int
    proto: int
    alg: int
    key: bytes
    rdata: bytes
    tag: int
    keyid: str
    usable: bool
    revoked: bool
    key_obj: Any = None

    def __getitem__(self, key):
        if key == 'key_id':
            return self.keyid
        if key in self.__dataclass_fields__:
            return getattr(self, key)
        raise KeyError(key)

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default


@dataclass(frozen=True)
class AuthResult:
    """Immutable result of one ladder inner-signature authentication."""
    ok: bool
    out: str

    def __getitem__(self, key):
        if key == 'ok':
            return self.ok
        if key == 'out':
            return self.out
        if key == 'error':
            return self.out
        raise KeyError(key)


class Operation:
    """Per-run owner of prepared MTL verification data and caches."""

    def __init__(self, workdir, draft='07', pq_module=None, prepared_module=None,
                 rdata_module=None, wire_name_fn=None, type_code_fn=None,
                 use_global_parse_cache=None):
        if pq_module is None:
            import mldsa44 as pq_module
        if prepared_module is None:
            import prepared_rrset as prepared_module
        self.workdir = workdir
        self.draft = draft
        self._pq = pq_module
        self._prepared = prepared_module
        self._rdata = rdata_module
        self._wire_name_fn = wire_name_fn
        self._type_code_fn = type_code_fn
        if use_global_parse_cache is None:
            use_global_parse_cache = os.environ.get(
                'MTL_OPERATION_GLOBAL_PARSE_CACHE', '') in ('1', 'true', 'on', 'yes')
        self.use_global_parse_cache = bool(use_global_parse_cache)
        self._closed = False
        self._started = time.perf_counter()

        # Operation-owned prepared records (all released by close()).
        self._prepared_sigs = {}          # handle -> PreparedSignature
        self._sig_by_bytes = {}           # sig bytes -> PreparedSignature
        self._messages = {}               # handle -> signed message bytes
        self._rrset_cache = {}            # id(rrset) -> (rrset, PreparedRRset)
        self._ladder_parses = {}          # tailhash -> LadderParse
        self._keys_by_tag = {}            # tag -> tuple[PreparedKey, ...]
        self._candidates = {}             # (tag, alg) -> tuple[PreparedKey, ...]
        self._auth = {}                   # (key_bytes, tailhash) -> AuthResult
        self.ladder_cache = {}            # (sid, key_bytes) -> {tailhash: LadderParse}
        self._proof_roots = {}            # proof_root_input_key -> 16-byte root
        self._proof_root_keys = {}        # handle -> proof_root_input_key
        self._keyobjs = {}                # key bytes -> operation-owned PublicKey
        self._keyobj_by_bytes = {}

        self._stats = {
            'prepare_signature_calls': 0,
            'prepared_signatures': 0,
            'unique_signatures': 0,
            'parse_calls': 0,
            'parse_reuses': 0,
            'prepared_messages': 0,
            'prepared_rrsets': 0,
            'ladder_parses': 0,
            'ladder_auth_calls': 0,
            'ladder_auth_reuses': 0,
            'preauthenticated_pairs': 0,
            'candidate_tags': 0,
            'candidate_keys': 0,
            'strict_entries': 0,
            'preverify_calls': 0,
            'verify_calls': 0,
            'strict_calls': 0,
            'proof_roots_precomputed': 0,
            'proof_root_hits': 0,
        }
        self._approx_bytes = 0
        self._peak_cache_bytes = 0
        self._released_cache_bytes = None
        # Scope the module-global proof-root preload map to this operation.
        try:
            self._pq.proof_roots_clear()
        except Exception:
            pass

    # -- lifecycle -----------------------------------------------------
    @property
    def closed(self):
        return self._closed

    def _check_open(self):
        if self._closed:
            raise RuntimeError('operation is closed')

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def _note_bytes(self, n):
        self._approx_bytes += int(n)
        if self._approx_bytes > self._peak_cache_bytes:
            self._peak_cache_bytes = self._approx_bytes

    def estimate_cache_bytes(self):
        """Estimated retained payload bytes (unique objects, no dict overhead)."""
        total = 0
        seen = set()
        for prep in self._sig_by_bytes.values():
            if id(prep) in seen:
                continue
            seen.add(id(prep))
            total += len(prep.sig)
            if prep.condensed is not None:
                total += len(prep.condensed)
            if prep.tail is not None:
                total += len(prep.tail)
            if prep.parsed is not None:
                total += prep.parsed['sibs'] * 16
        for msg in self._messages.values():
            total += len(msg)
        for lad in self._ladder_parses.values():
            total += len(lad.tail)
            if lad.ladder is not None:
                total += len(lad.ladder['signed_ladder']) + len(lad.ladder['inner_sig'])
                total += 32 * len(lad.ladder['rungs'])
        for _key, (rrset, prep) in self._rrset_cache.items():
            total += sum(len(p.rdata_wire) for p in prep.records)
        for keys in self._keys_by_tag.values():
            for k in keys:
                total += len(k.key) + len(k.rdata)
        return total

    def cache_bytes(self):
        """Current retained payload bytes (0 once closed)."""
        if self._closed:
            return 0
        return self.estimate_cache_bytes()

    def stats(self):
        """Return a JSON-serialisable snapshot of operation statistics."""
        out = dict(self._stats)
        out.update({
            'draft': self.draft,
            'closed': self._closed,
            'use_global_parse_cache': self.use_global_parse_cache,
            'cache_bytes': self.cache_bytes(),
            'peak_cache_bytes': self._peak_cache_bytes,
            'released_cache_bytes': self._released_cache_bytes,
            'elapsed_seconds': (time.perf_counter() - self._started),
        })
        return out

    def close(self):
        """Deterministically release every operation-owned record/cache."""
        if self._closed:
            return
        retained = self.estimate_cache_bytes()
        self._peak_cache_bytes = max(self._peak_cache_bytes, retained)
        self._released_cache_bytes = retained
        # Close operation-owned in-process public-key handles.
        seen = set()
        for ko in self._keyobjs.values():
            if id(ko) in seen:
                continue
            seen.add(id(ko))
            try:
                ko.close()
            except Exception:
                pass
        self._keyobjs.clear()
        self._keyobj_by_bytes.clear()
        # Scope/release module-global caches explicitly.
        if self.use_global_parse_cache:
            try:
                self._pq.clear_signature_parse_cache()
            except Exception:
                pass
        try:
            self._pq.proof_roots_clear()
        except Exception:
            pass
        # Clear every owned mapping.
        self._prepared_sigs.clear()
        self._sig_by_bytes.clear()
        self._messages.clear()
        self._rrset_cache.clear()
        self._ladder_parses.clear()
        self._keys_by_tag.clear()
        self._candidates.clear()
        self._auth.clear()
        self.ladder_cache.clear()
        self._proof_roots.clear()
        self._proof_root_keys.clear()
        self._approx_bytes = 0
        self._closed = True

    # -- prepared signature records ------------------------------------
    @staticmethod
    def _note_parse_outcome(prep):
        """Count outcome lookups compatible with mldsa44 parse counters."""
        if not _mc.ENABLED:
            return
        if prep.parsed is None:
            _mc.inc('parse_signature_error_calls')
        elif prep.parsed['tail']:
            _mc.inc('parse_signature_full_calls')
        else:
            _mc.inc('parse_signature_condensed_calls')

    def _freeze_ladder(self, tail, tailhash, sid):
        ladder, err = self._pq._parse_signed_ladder(tail, sid)
        if err or ladder is None:
            return LadderParse(tail=bytes(tail), tailhash=bytes(tailhash),
                               sid=bytes(sid), ladder=None, error=err or 'invalid signed ladder')
        rungs = MappingProxyType(dict(ladder['rungs']))
        ladder_m = MappingProxyType({
            'signed_ladder': bytes(ladder['signed_ladder']),
            'rungs': rungs,
            'inner_sig': bytes(ladder['inner_sig']),
            'tail': bytes(ladder['tail']),
            'tailhash': bytes(ladder['tailhash']),
        })
        return LadderParse(tail=bytes(tail), tailhash=bytes(tailhash),
                           sid=bytes(sid), ladder=ladder_m, error=None)

    def prepare_signature(self, handle, sig):
        """Parse (or reuse) one immutable prepared signature record."""
        self._check_open()
        self._stats['prepare_signature_calls'] += 1
        cached = self._prepared_sigs.get(handle)
        if cached is not None:
            self._stats['parse_reuses'] += 1
            if _mc.ENABLED:
                _mc.inc('operation_parse_reuses')
            self._note_parse_outcome(cached)
            return cached
        if isinstance(sig, bytearray):
            sig = bytes(sig)
        existing = self._sig_by_bytes.get(sig)
        if existing is not None:
            self._prepared_sigs[handle] = existing
            self._stats['prepared_signatures'] += 1
            self._stats['parse_reuses'] += 1
            if _mc.ENABLED:
                _mc.inc('operation_parse_reuses')
            self._note_parse_outcome(existing)
            return existing
        if self.use_global_parse_cache:
            try:
                parsed, err = self._pq._parse_signature(sig, self.draft)
            except Exception as exc:
                parsed, err = None, f'parse error: {exc}'
        else:
            try:
                parsed, err = self._pq._parse_signature_uncached(sig, self.draft)
            except Exception as exc:
                parsed, err = None, f'parse error: {exc}'
        self._stats['parse_calls'] += 1
        if _mc.ENABLED:
            _mc.inc('operation_parse_calls')
        if err or parsed is None:
            prep = PreparedSignature(sig=bytes(sig), parsed=None,
                                     error=err or 'parse error',
                                     condensed=None, tail=None, tailhash=None,
                                     is_condensed=False, ladder_parse=None)
            self._sig_by_bytes[sig] = prep
            self._prepared_sigs[handle] = prep
            self._stats['prepared_signatures'] += 1
            self._stats['unique_signatures'] += 1
            self._note_bytes(len(sig))
            return prep
        frozen = _freeze_parsed(parsed)
        tail = frozen['tail']
        tailhash = hashlib.sha256(tail).digest() if tail else None
        ladder_parse = None
        if tail:
            ladder_parse = self._ladder_parses.get(tailhash)
            if ladder_parse is None:
                embedded_sid = tail[2:34] if len(tail) >= 34 else b''
                ladder_parse = self._freeze_ladder(tail, tailhash, embedded_sid)
                self._ladder_parses[tailhash] = ladder_parse
                self._stats['ladder_parses'] += 1
        prep = PreparedSignature(sig=bytes(sig), parsed=frozen, error=None,
                                 condensed=frozen['condensed'],
                                 tail=tail if tail else None,
                                 tailhash=tailhash,
                                 is_condensed=not bool(tail),
                                 ladder_parse=ladder_parse)
        self._sig_by_bytes[sig] = prep
        self._prepared_sigs[handle] = prep
        self._stats['prepared_signatures'] += 1
        self._stats['unique_signatures'] += 1
        self._note_bytes(len(sig) + len(frozen['condensed']) + len(tail))
        return prep

    def prepared_signature(self, handle, sig=None):
        """Return an existing record; parse ``sig`` when supplied."""
        if sig is None:
            self._check_open()
            return self._prepared_sigs[handle]
        return self.prepare_signature(handle, sig)

    # -- prepared signed messages --------------------------------------
    def _prepared_rrset(self, rrset):
        key = id(rrset)
        hit = self._rrset_cache.get(key)
        if hit is not None and hit[0] is rrset:
            return hit[1]
        prep = self._prepared.PreparedRRset(
            rrset, self._rdata, wire_name_fn=self._wire_name_fn,
            type_code_fn=self._type_code_fn)
        self._rrset_cache[key] = (rrset, prep)
        self._stats['prepared_rrsets'] += 1
        self._note_bytes(sum(len(p.rdata_wire) for p in prep.records))
        return prep

    def prepare_message(self, handle, rrset, rrset_sig):
        """Build (or reuse) the exact signed message for one RRSIG handle."""
        self._check_open()
        msg = self._messages.get(handle)
        if msg is not None:
            return msg
        if _mc.ENABLED:
            _mc.inc('signed_message_calls')
            t0 = time.perf_counter()
        prep = self._prepared_rrset(rrset)
        msg = prep.signed_message(rrset_sig)
        if _mc.ENABLED:
            _mc.add_timer('signed_message_seconds', time.perf_counter() - t0)
        self._messages[handle] = msg
        self._stats['prepared_messages'] += 1
        self._note_bytes(len(msg))
        return msg

    # -- prepared candidate keys ---------------------------------------
    def prepare_dnskeys(self, dnskey_by_tag):
        """Freeze DNSKEY entries and per-(tag, alg) usable candidate lists."""
        self._check_open()
        if self._keys_by_tag:
            return self._keys_by_tag
        backend = None
        try:
            backend = self._pq._mldsa_backend_name()
        except Exception:
            backend = None
        inproc_mod = getattr(self._pq, '_MLDSA_INPROC', None)
        pubkey_cls = getattr(inproc_mod, 'PublicKey', None) if backend == 'inproc' else None
        for tag, entries in dnskey_by_tag.items():
            prepared_entries = []
            for e in entries:
                key = bytes(e['key'])
                rdata = bytes(e['rdata'])
                key_obj = self._keyobj_by_bytes.get(key)
                if key_obj is None and pubkey_cls is not None and e['alg'] in (18, 19) \
                        and len(key) == 1312:
                    try:
                        key_obj = pubkey_cls(key)
                        self._keyobjs[key] = key_obj
                        self._keyobj_by_bytes[key] = key_obj
                        self._note_bytes(len(key))
                    except Exception:
                        key_obj = None
                if key_obj is not None:
                    self._keyobj_by_bytes.setdefault(key, key_obj)
                pk = PreparedKey(flags=int(e['flags']), proto=int(e['proto']),
                                 alg=int(e['alg']), key=key, rdata=rdata,
                                 tag=int(e['tag']), keyid=str(e['keyid']),
                                 usable=bool(e['usable']),
                                 revoked=bool(e.get('revoked', False)),
                                 key_obj=key_obj)
                prepared_entries.append(pk)
            tup = tuple(prepared_entries)
            self._keys_by_tag[tag] = tup
            self._stats['candidate_tags'] += 1
            self._stats['candidate_keys'] += len(tup)
        # Precompute usable candidate tuple per (tag, alg).
        for tag, entries in self._keys_by_tag.items():
            algs = {k.alg for k in entries}
            for alg in algs:
                self._candidates[(tag, alg)] = tuple(
                    k for k in entries if k.alg == alg and k.usable)
        return self._keys_by_tag

    @property
    def keys_by_tag(self):
        return MappingProxyType(self._keys_by_tag)

    def candidates_for(self, tag, alg):
        """Return the prepared immutable usable candidate tuple for (tag, alg)."""
        self._check_open()
        return self._candidates.get((tag, alg), ())

    # -- ladder authentication (once per distinct key/tail) ------------
    def _authenticate(self, pubkey, ladder, tailhash):
        key_bytes = bytes(pubkey)
        cache_key = (key_bytes, bytes(tailhash))
        ar = self._auth.get(cache_key)
        if ar is not None:
            self._stats['ladder_auth_reuses'] += 1
            if _mc.ENABLED:
                _mc.inc('operation_auth_reuses')
            return ar.ok, ar.out
        key_obj = self._keyobj_by_bytes.get(key_bytes)
        try:
            ok, out = self._pq.mldsa_verify(
                ladder['signed_ladder'], key_bytes, ladder['inner_sig'],
                self.workdir, key_obj=key_obj)
        except Exception as exc:
            ok, out = False, f'ladder verification error: {exc}'
        ar = AuthResult(bool(ok), str(out))
        self._auth[cache_key] = ar
        self._stats['ladder_auth_calls'] += 1
        self._stats['preauthenticated_pairs'] = len(self._auth)
        if _mc.ENABLED:
            _mc.inc('operation_ladder_auth_calls')
        return ar.ok, ar.out

    @property
    def preauthenticated(self):
        """Read-only view of {(key_bytes, tailhash): AuthResult}."""
        return MappingProxyType(self._auth)

    @property
    def prepared_ladders(self):
        """Read-only view of {tailhash: LadderParse}."""
        return MappingProxyType(self._ladder_parses)

    @property
    def ladder_cache_view(self):
        return MappingProxyType(self.ladder_cache)

    def preverify(self, prep, key):
        """Draft-07 pre-scan ladder authentication for one prepared signature."""
        self._check_open()
        self._stats['preverify_calls'] += 1
        if prep.error:
            return False, prep.error
        if prep.parsed is None:
            return False, 'parse error'
        return self._pq.mtl_preverify_prepared(
            prep.parsed, bytes(key), self.workdir, draft=self.draft,
            ladder_cache=self.ladder_cache, ladder_parse=prep.ladder_parse,
            authenticate=self._authenticate, tailhash=prep.tailhash)

    def verify(self, prep, msg, key):
        """Ordinary per-proof MTL verification using the prepared record."""
        self._check_open()
        self._stats['verify_calls'] += 1
        if prep.error:
            if _mc.ENABLED:
                _mc.inc('mtl_verify_calls')
            return False, False, prep.error
        if prep.parsed is None:
            if _mc.ENABLED:
                _mc.inc('mtl_verify_calls')
            return False, False, 'parse error'
        roots = self._proof_roots if self._proof_roots else None
        return self._pq.mtl_verify_prepared(
            prep.parsed, msg, bytes(key), self.workdir, draft=self.draft,
            ladder_cache=self.ladder_cache, authenticate=self._authenticate,
            precomputed_roots=roots, ladder_parse=prep.ladder_parse,
            tailhash=prep.tailhash)

    # -- optional native batch proof roots -----------------------------
    def precompute_batch_roots(self, requests):
        """Compute proof roots for [(parsed, msg, rl, rr), ...] in one call."""
        self._check_open()
        roots = self._pq.proof_roots_batch(requests)
        ok = 0
        for (parsed, msg, _rl, _rr), root in zip(requests, roots):
            if root is not None:
                ikey = self._pq.proof_root_input_key(parsed, msg)
                self._proof_roots[ikey] = bytes(root)
                ok += 1
        self._stats['proof_roots_precomputed'] += ok
        self._note_bytes(ok * 24)
        return len(requests), ok

    def proof_root_hit(self):
        self._stats['proof_root_hits'] += 1

    @property
    def precomputed_roots(self):
        return MappingProxyType(self._proof_roots)

    # -- strict engine wiring ------------------------------------------
    def strict_entry(self, entry_id, prep, key, msg):
        """Build one strict-engine entry sharing the prepared records."""
        self._check_open()
        key_bytes = bytes(key)
        entry = {'sig': prep.sig, 'msg': msg, 'key': key_bytes, 'id': entry_id}
        if prep.parsed is None:
            entry['parsed'] = None
            entry['parse_error'] = prep.error or 'parse error'
            entry['tailhash'] = None
        else:
            entry['parsed'] = prep.parsed
            entry['tailhash'] = prep.tailhash
        self._stats['strict_entries'] += 1
        return entry

    def verify_strict(self, entries, strict_module, allow_sparse=True,
                      native_table=True, policy='strict', precompute_roots=True):
        """Run mtl_strict over operation-prepared entries and preauth maps."""
        self._check_open()
        self._stats['strict_calls'] += 1
        roots = self.precomputed_roots if self._proof_roots else None
        return strict_module.verify_entries_detailed(
            entries, self.workdir, draft=self.draft,
            ladder_cache=self.ladder_cache, allow_sparse=allow_sparse,
            native_table=native_table, policy=policy,
            preauthenticated=self.preauthenticated,
            prepared_ladders=self.prepared_ladders,
            precomputed_roots=roots)
