"""Shared prepared canonical RRset representation for Mint, Assay and ZonedUp.

This module centralises the repeated work done for every RRset that is signed
or verified:

* parsing/canonicalising the owner name once (canonical lowercase owner wire
  name AND the exact raw-text lowercase dedupe key used by Mint/Assay),
* mapping the RR type name to its numeric code once,
* encoding/validating/canonicalising the RDATA wire bytes once via
  Zone-Codecs (no canonicalisation is reimplemented here; escaped owner names,
  type-specific canonical folding, RFC 3597 generic RDATA and duplicate-RR
  handling all come from Zone-Codecs and the record's already-canonical wire),
* sorting the records by canonical RDATA wire (stable, exactly as
  ``sorted(rrset, key=rdata_wire)``),
* deduplicating the signed message input exactly as Mint/Assay do
  (key ``(owner.lower(), type_code, rdata_wire)`` after the stable sort), and
* assembling the signed message bytes for an RRSIG, caching the
  RRSIG-independent message body per original TTL so multiple signatures over
  the same RRset do not rebuild it.

Importing
---------
The toolkit entry points load siblings with importlib SourceFileLoader (Mint,
Assay, Zone-Codecs and ZonedUp have no .py suffix).  Do the same and bind the
already-loaded Zone-Codecs module so both sides share one module instance::

    _prep_spec = importlib.util.spec_from_loader(
        'prepared_rrset', importlib.machinery.SourceFileLoader(
            'prepared_rrset', os.path.join(_HERE, 'prepared_rrset.py')))
    _prepared = importlib.util.module_from_spec(_prep_spec)
    _prep_spec.loader.exec_module(_prepared)
    _prepared.bind(_rdata)

If the module is imported normally (``import prepared_rrset``), it lazily
loads the sibling ``Zone-Codecs`` file itself via importlib.  ``bind(rdata_mod)``
is optional and only overrides which Zone-Codecs module instance is used.

Wire bytes are fully determined by Zone-Codecs + the record's presentation
tokens (or its pre-validated ``wire``/``_prepared_wire`` bytes from a parser
pre-pass).  The message builder is byte-identical to the historical Mint and
Assay ``signed_message(rrset, rrsig)`` implementations.
"""
import collections
import functools
import importlib.machinery
import importlib.util
import os
import struct

_HERE = os.path.dirname(os.path.abspath(__file__))
_RDATA = None


def bind(rdata_module):
    """Bind the Zone-Codecs module instance used for canonical encoding."""
    global _RDATA
    _RDATA = rdata_module
    return _RDATA


def rdata_module():
    """Return the bound Zone-Codecs module, lazily loading the sibling file."""
    global _RDATA
    if _RDATA is None:
        spec = importlib.util.spec_from_loader(
            'prepared_zone_codecs',
            importlib.machinery.SourceFileLoader(
                'prepared_zone_codecs', os.path.join(_HERE, 'Zone-Codecs')))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _RDATA = mod
    return _RDATA


@functools.lru_cache(maxsize=16384)
def cached_wire_name(mod, name):
    """Bounded owner-name wire cache (Zone-Codecs.wire_name semantics)."""
    return mod.wire_name(name)


@functools.lru_cache(maxsize=16384)
def cached_owner_key(mod, name):
    """Bounded canonical owner key cache (Zone-Codecs.canonical_owner_key)."""
    return mod.canonical_owner_key(name)


@functools.lru_cache(maxsize=4096)
def cached_type_code(mod, type_name):
    """Bounded numeric type code cache (Zone-Codecs.type_code_from_name)."""
    return mod.type_code_from_name(type_name)


@functools.lru_cache(maxsize=16384)
def cached_name_labels(mod, name):
    """Bounded RRSIG label count cache (Zone-Codecs.name_labels_count)."""
    return mod.name_labels_count(name)


@functools.lru_cache(maxsize=16384)
def cached_canonical_name(mod, name):
    """Bounded canonical presentation-name cache (Zone-Codecs.canonical_name)."""
    return mod.canonical_name(name)


@functools.lru_cache(maxsize=16384)
def cached_abs_name(mod, name, origin):
    """Bounded absolute-name resolution cache (Zone-Codecs.abs_name)."""
    return mod.abs_name(name, origin)


@functools.lru_cache(maxsize=16384)
def cached_abs_name_preserve(mod, name, origin):
    """Bounded case-preserving resolution cache (Zone-Codecs.abs_name_preserve)."""
    return mod.abs_name_preserve(name, origin)


class PreparedRecord:
    """One RR with canonical owner/type/RDATA data computed exactly once.

    Attributes:
        rr            original record mapping (never modified)
        owner_wire    canonical lowercase owner wire name (Zone-Codecs.wire_name)
        owner_lower   raw-text lowercase owner used by the historical dedupe key
        owner_key     Zone-Codecs.canonical_owner_key tuple (DNS tree order)
        type_code     numeric RR type code
        type_name     presentation type name
        rdata_wire    canonical RDATA wire bytes
        rdata_len     len(rdata_wire)
    """
    __slots__ = ('rr', 'owner_wire', 'owner_lower', '_owner_key', '_mod',
                 'type_code', 'type_name', 'rdata_wire', 'rdata_len')

    def __init__(self, rr, owner_wire, owner_lower, mod, type_code,
                 type_name, rdata_wire):
        self.rr = rr
        self.owner_wire = owner_wire
        self.owner_lower = owner_lower
        self._owner_key = None
        self._mod = mod
        self.type_code = type_code
        self.type_name = type_name
        self.rdata_wire = rdata_wire
        self.rdata_len = len(rdata_wire)

    @property
    def owner_key(self):
        """Zone-Codecs canonical owner key tuple, computed lazily once."""
        key = self._owner_key
        if key is None:
            key = owner_key_from_wire(self.owner_wire)
            self._owner_key = key
        return key

    def canonical_rr_wire(self, ttl, original_ttl=None):
        """Return the canonical wire RR (RFC 4034 section 6.2 owner/type/class/TTL/RDLEN/RDATA).

        ``original_ttl`` selects the RRSIG original TTL field for signing input;
        when omitted the RR's own ``ttl`` is used (ZONEMD digest/zone wire).
        """
        t = ttl if original_ttl is None else original_ttl
        return (self.owner_wire +
                struct.pack('>HHIH', self.type_code, 1, t, self.rdata_len) +
                self.rdata_wire)


def prepare_record(rr, rdata_mod=None, origin=None, wire=None,
                   wire_name_fn=None, type_code_fn=None):
    """Compute a PreparedRecord using Zone-Codecs canonicalisation semantics.

    RDATA wire resolution preserves each caller's existing semantics:
      1. explicit ``wire`` argument (caller already validated/canonicalised),
      2. ``rr['wire']`` (Assay/ZonedUp generic RFC 3597 parser output, already
         validated and canonicalised),
      3. ``rr['_canon_wire']`` (Assay lazy cache),
      4. ``rr['_prepared_wire']`` (Mint parser validation pass result),
      5. otherwise ``Zone-Codecs.rdata_wire(type, rdata, origin)`` (native
         presentation encoding, validation and type-specific canonicalisation).

    ``origin`` is passed through for parsers that resolve relative RDATA names
    (ZonedUp).  Mint and Assay tokens are already absolute so origin is None.
    """
    mod = rdata_mod or rdata_module()
    owner = rr['owner']
    type_name = rr['type']
    type_code = (type_code_fn(type_name) if type_code_fn is not None
                 else cached_type_code(mod, type_name))
    owner_wire = (wire_name_fn(owner) if wire_name_fn is not None
                  else cached_wire_name(mod, owner))
    owner_lower = owner.lower()
    rd = wire
    if rd is None:
        rd = rr.get('wire')
    if rd is None:
        rd = rr.get('_canon_wire')
    if rd is None:
        rd = rr.get('_prepared_wire')
    if rd is None:
        rd = mod.rdata_wire(type_name, rr['rdata'], origin)
    if type(rd) is not bytes:
        if isinstance(rd, bytearray):
            rd = bytes(rd)
        else:
            raise TypeError('canonical RDATA must be bytes')
    return PreparedRecord(rr, owner_wire, owner_lower, mod, type_code,
                          type_name, rd)


def labels_from_wire(wire):
    """Decode uncompressed canonical wire DNS name labels (bytes) in order."""
    labels = []
    i = 0
    n = len(wire)
    while i < n:
        length = wire[i]
        if length == 0:
            break
        if length & 0xC0:
            raise ValueError('compressed wire name is not canonical')
        if i + 1 + length > n:
            raise ValueError('truncated wire name')
        labels.append(wire[i + 1:i + 1 + length])
        i += 1 + length
    return labels


def owner_key_from_wire(wire):
    """Zone-Codecs.canonical_owner_key result derived from canonical wire bytes."""
    return tuple(reversed(labels_from_wire(wire)))


def name_labels_from_wire(wire):
    """Zone-Codecs.name_labels_count result derived from canonical wire bytes."""
    labels = labels_from_wire(wire)
    if labels and labels[0] == b'*':
        return len(labels) - 1
    return len(labels)


def _rdata_wire_key(prep):
    return prep.rdata_wire


class PreparedRRset:
    """Prepared canonical RRset: records prepared, sorted and message body cached."""
    __slots__ = ('rdata_mod', 'origin', 'records', 'deduped', '_body_cache',
                 '_wire_name_fn', '_type_code_fn')

    def __init__(self, rrset, rdata_mod=None, origin=None,
                 wire_name_fn=None, type_code_fn=None):
        mod = rdata_mod or rdata_module()
        self.rdata_mod = mod
        self.origin = origin
        self._wire_name_fn = wire_name_fn
        self._type_code_fn = type_code_fn
        prepared = [prepare_record(rr, mod, origin=origin,
                                   wire_name_fn=wire_name_fn,
                                   type_code_fn=type_code_fn) for rr in rrset]
        if len(prepared) > 1:
            # Stable sort by canonical RDATA wire: identical to
            # sorted(rrset, key=rdata_wire) in Mint/Assay.
            prepared.sort(key=_rdata_wire_key)
            # Signed-message dedupe, exact historical key and order: skip
            # later duplicates after the stable RDATA-wire sort.
            seen = set()
            deduped = []
            for p in prepared:
                key = (p.owner_lower, p.type_code, p.rdata_wire)
                if key in seen:
                    continue
                seen.add(key)
                deduped.append(p)
        else:
            deduped = prepared
        self.records = prepared
        self.deduped = deduped
        self._body_cache = {}

    def ordered_rrs(self):
        """Original record mappings in stable canonical-RDATA-wire order."""
        return [p.rr for p in self.records]

    def message_body(self, ottl):
        """Return the RRset bytes that follow the RRSIG RDATA-without-signature.

        Exact bytes: for each deduped record in order,
        owner_wire + type/class/ottl/rdlen + rdata_wire.  Cached per original
        TTL; at most a few distinct TTLs per RRset.
        """
        body = self._body_cache.get(ottl)
        if body is not None:
            return body
        if len(self.deduped) == 1:
            p = self.deduped[0]
            body = (p.owner_wire +
                    struct.pack('>HHIH', p.type_code, 1, ottl, p.rdata_len) +
                    p.rdata_wire)
        else:
            parts = []
            for p in self.deduped:
                parts.append(p.owner_wire)
                parts.append(struct.pack('>HHIH', p.type_code, 1, ottl, p.rdata_len))
                parts.append(p.rdata_wire)
            body = b''.join(parts)
        self._body_cache[ottl] = body
        return body

    def _type_code_of(self, name):
        fn = self._type_code_fn
        if fn is not None:
            return fn(name)
        return cached_type_code(self.rdata_mod, name)

    def _wire_name_of(self, name):
        fn = self._wire_name_fn
        if fn is not None:
            return fn(name)
        return cached_wire_name(self.rdata_mod, name)

    def rrsig_rdata_wo_sig(self, rrsig):
        """RRSIG RDATA prefix (fields + canonical signer name) as Mint/Assay build it."""
        tc_fn = self._type_code_fn
        if tc_fn is None:
            covered = cached_type_code(self.rdata_mod, rrsig['covered'])
        else:
            covered = tc_fn(rrsig['covered'])
        wn_fn = self._wire_name_fn
        if wn_fn is None:
            signer = cached_wire_name(self.rdata_mod, rrsig['signer'])
        else:
            signer = wn_fn(rrsig['signer'])
        return (struct.pack('>HBBIIIH', covered,
                            rrsig['alg'], rrsig['labels'], rrsig['ottl'],
                            rrsig['exp'], rrsig['inc'], rrsig['tag']) +
                signer)

    def signed_message(self, rrsig):
        """Byte-identical replacement for Mint/Assay signed_message(rrset, rrsig)."""
        return self.rrsig_rdata_wo_sig(rrsig) + self.message_body(rrsig['ottl'])

    def signed_message_with_header(self, header, ottl):
        """Signed message for a pre-built RRSIG RDATA-without-signature prefix."""
        return header + self.message_body(ottl)


def prepare_rrset(rrset, rdata_mod=None, origin=None,
                  wire_name_fn=None, type_code_fn=None):
    """Convenience constructor mirroring PreparedRRset(rrset, ...)."""
    return PreparedRRset(rrset, rdata_mod=rdata_mod, origin=origin,
                         wire_name_fn=wire_name_fn,
                         type_code_fn=type_code_fn)


def signed_message(rrset, rrsig, rdata_mod=None, origin=None,
                   wire_name_fn=None, type_code_fn=None):
    """One-shot helper; prefer reusing a PreparedRRset when signing/verifying."""
    return PreparedRRset(rrset, rdata_mod=rdata_mod, origin=origin,
                         wire_name_fn=wire_name_fn,
                         type_code_fn=type_code_fn).signed_message(rrsig)
