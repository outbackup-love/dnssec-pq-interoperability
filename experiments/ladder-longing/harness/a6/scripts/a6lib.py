#!/usr/bin/env python3
"""A6 experimental node-set placement library.

Uses the frozen A5 r2 reference toolkit read-only (Mint parsing/signing
helpers, planner payload model, Assay verifier).  No frozen file is modified.
"""
import base64
import collections
import hashlib
import heapq
import importlib.machinery
import importlib.util
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
A5_DEFAULT = os.environ.get("MTL_A5_ROOT", os.path.join(ROOT, "..", "a5"))
APEX = 's3bench.mtl.lab.'
KSK_SEED = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
ZSK_SEED = '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f'
SIGN_SEED = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
INCEPTION = '20261215000000'
EXPIRATION = '20270114000000'
AT_TIME = '20261222000000'
A4_ZONE_SHA = 'e65ffd48d1c8b565d51e8788d530c98651c4c38e8c7962001ba2485511a86d0b'
SIZE_SWEEP = [31, 63, 64, 127, 128, 255, 256]
COMPLETE_SIZES = [256, 1024, 4096, 16384]
WORKLOAD_PROFILES = ['uniform_random', 'mixed_hot_cold',
                     'clustered_random', 'clustered_canonical']
WINDOW_SIZE = 8
TRAIN_WINDOWS = 2048
TEST_WINDOWS = 1024
WEIGHT_EPOCH = 10000.0


def load_module(name, path):
    spec = importlib.util.spec_from_loader(
        name, importlib.machinery.SourceFileLoader(name, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_toolkit(a5_root=A5_DEFAULT):
    tk = os.path.join(a5_root, 'toolkit')
    lib = os.path.join(tk, 'libmtlcshake.so')
    if not os.path.isdir(tk):
        raise RuntimeError(f'frozen A5 toolkit missing: {tk}')
    if tk not in sys.path:
        sys.path.insert(0, tk)
    mint = load_module('Mint_a6', os.path.join(tk, 'Mint'))
    pq = load_module('mldsa44_a6', os.path.join(tk, 'mldsa44.py'))
    planner = load_module('planner_a6', os.path.join(tk, 'tools', 'nodeset_planner.py'))
    if os.path.exists(lib):
        mint.configure_hash_backend('native', lib)
        pq.configure_hash_backend('native', lib)
    else:
        mint.configure_hash_backend('python')
        pq.configure_hash_backend('python')
    mint.configure_mldsa_backend('inproc')
    pq.configure_mldsa_backend('inproc')
    mode = os.environ.get('LADDER_TEST_TREE', 'packed')
    if mode not in ('packed', 'native-packed'):
        raise ValueError('invalid lab builder')
    builder = mint.full_mtl_signatures_packed if mode == 'packed' else mint._select_tree(mode)
    return {'tree': mode, 'builder': builder, 'a5_root': a5_root, 'toolkit': tk, 'lib': lib,
            'mint': mint, 'pq': pq, 'planner': planner}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def ensure_keys(fixtures_dir):
    keys_dir = os.path.join(fixtures_dir, 'keys')
    os.makedirs(keys_dir, exist_ok=True)
    ksk = os.path.join(keys_dir, 'ksk.pem')
    zsk = os.path.join(keys_dir, 'zsk.pem')
    for path, seed in ((ksk, KSK_SEED), (zsk, ZSK_SEED)):
        if not os.path.exists(path):
            subprocess.run(['openssl', 'genpkey', '-algorithm', 'ML-DSA-44',
                            '-pkeyopt', f'hexseed:{seed}', '-out', path],
                           check=True, capture_output=True)
    return ksk, zsk


def zone_params_for_data_messages(n):
    """Choose zone record counts so exactly n RRsets are ZSK-signed data."""
    if n < 12:
        raise ValueError('zone needs at least 12 data RRsets')
    if n % 2 == 0:
        m = (n - 8) // 2
        extra = False
    else:
        m = (n - 9) // 2
        extra = True
    if m < 0:
        raise ValueError(f'cannot build zone with {n} data RRsets')
    return m, extra


def build_zone_text(n):
    m, extra = zone_params_for_data_messages(n)
    lines = [
        f'$ORIGIN {APEX}', '$TTL 300',
        f'@ IN SOA ns1.{APEX} hostmaster.{APEX} 2026122201 300 60 86400 300',
        f'@ IN NS ns1.{APEX}', '@ IN A 192.0.2.10',
    ]
    if extra:
        lines.append('@ IN AAAA 2001:db8::a6')
    lines += ['ns1 IN A 192.0.2.53', 'www IN A 192.0.2.80']
    for i in range(m):
        lines.append(f'r{i:05d} IN A 192.0.2.{1 + (i % 254)}')
    return '\n'.join(lines) + '\n'


def write_zone_for_n(fixtures_dir, n):
    path = os.path.join(fixtures_dir, f'zone-{n}.zone')
    text = build_zone_text(n)
    with open(path, 'w') as f:
        f.write(text)
    return path, hashlib.sha256(text.encode()).hexdigest()


def rungs_for_batch(b):
    out = []
    left = 0
    for bit in range(b.bit_length() - 1, -1, -1):
        if b & (1 << bit):
            size = 1 << bit
            out.append((left, left + size - 1, bit))
            left += size
    return out


def batch_leaf_info(b, pos):
    """Return (depth, list of internal ancestor ranges) for leaf position pos."""
    left = 0
    for bit in range(b.bit_length() - 1, -1, -1):
        if b & (1 << bit):
            size = 1 << bit
            if left <= pos < left + size:
                rl = left
                depth = bit
                offset = pos - rl
                anns = []
                for k in range(1, depth + 1):
                    span = 1 << k
                    start = rl + (offset & ~(span - 1))
                    anns.append((start, start + span - 1))
                return depth, anns
            left += size
    raise ValueError(f'leaf position {pos} outside batch {b}')


# ---------------------------------------------------------------------------
# Workloads (synthetic validation-frequency / co-occurrence models)
# ---------------------------------------------------------------------------
def make_workload(n, profile, seed=20261222):
    if profile not in WORKLOAD_PROFILES:
        raise ValueError(f'unknown workload profile {profile!r}')
    weights = [0.0] * n
    hot = []
    if profile in ('uniform_random', 'clustered_random', 'clustered_canonical'):
        for i in range(n):
            weights[i] = 1.0 / n
    elif profile == 'mixed_hot_cold':
        hot_n = min(16, max(1, n // 8))
        hot = list(range(hot_n))
        hot_set = set(hot)
        for i in range(n):
            weights[i] = (0.75 / hot_n) if i in hot_set else (0.25 / (n - hot_n))
    else:
        raise ValueError(profile)
    clusters = []
    if profile == 'clustered_canonical':
        clusters = [list(range(i, min(i + WINDOW_SIZE, n)))
                    for i in range(0, n, WINDOW_SIZE)]
    elif profile == 'clustered_random':
        rng = random.Random(f'a6-clusters:{seed}:{n}')
        perm = list(range(n))
        rng.shuffle(perm)
        clusters = [perm[i:i + WINDOW_SIZE] for i in range(0, n, WINDOW_SIZE)]

    def draw_windows(count, tag):
        rng = random.Random(f'a6-windows:{seed}:{profile}:{n}:{tag}')
        out = []
        if profile == 'uniform_random':
            k = min(WINDOW_SIZE, n)
            for _ in range(count):
                out.append(sorted(rng.sample(range(n), k)))
        elif profile == 'mixed_hot_cold':
            cold = [i for i in range(n) if i not in set(hot)]
            for _ in range(count):
                hk = min(len(hot), int(round(WINDOW_SIZE * 0.75)))
                ck = min(len(cold), WINDOW_SIZE - hk)
                win = rng.sample(hot, hk) + rng.sample(cold, ck)
                if len(win) < min(WINDOW_SIZE, n):
                    rest = [i for i in range(n) if i not in set(win)]
                    win += rng.sample(rest, min(len(rest), WINDOW_SIZE - len(win)))
                out.append(sorted(set(win)))
        else:
            # persistent clusters; sample a subset of one cluster
            cl_weights = [sum(weights[i] for i in c) for c in clusters]
            for _ in range(count):
                c = rng.choices(clusters, weights=cl_weights, k=1)[0]
                k = min(len(c), rng.randint(max(1, min(4, len(c))), len(c)))
                out.append(sorted(rng.sample(c, k)))
        return out

    train = draw_windows(TRAIN_WINDOWS, 'train')
    test = draw_windows(TEST_WINDOWS, 'test')
    return {
        'profile': profile, 'n': n, 'seed': seed,
        'weights': weights, 'hot_indices': hot,
        'clusters': clusters,
        'train_windows': train, 'test_windows': test,
        'train_window_count': len(train), 'test_window_count': len(test),
        'window_size_cap': WINDOW_SIZE,
    }


def cooccurrence_adjacency(windows):
    adj = collections.defaultdict(dict)
    for win in windows:
        w = sorted(set(win))
        for a in range(len(w)):
            for b in range(a + 1, len(w)):
                i, j = w[a], w[b]
                adj[i][j] = adj[i].get(j, 0) + 1
                adj[j][i] = adj[j].get(i, 0) + 1
    return adj


def greedy_cooccurrence_order(messages, adj, history=WINDOW_SIZE):
    """Deterministic greedy order grouping co-occurring messages contiguously."""
    msg_set = set(messages)
    if not msg_set:
        return []
    deg = {m: sum(v for n, v in adj.get(m, {}).items() if n in msg_set)
           for m in messages}
    start = max(messages, key=lambda m: (deg[m], -m))
    order = [start]
    placed = {start}
    recent = [start]
    # scores of unplaced nodes adjacent to items in recent window
    score = {}
    heap = []

    def add_score(y, delta):
        if y in placed or y not in msg_set:
            return
        score[y] = score.get(y, 0) + delta
        heapq.heappush(heap, (-score[y], y))

    for y, w in adj.get(start, {}).items():
        if y in msg_set:
            add_score(y, w)
    next_canon = 0
    while len(order) < len(messages):
        chosen = None
        while heap:
            neg, y = heapq.heappop(heap)
            if y in placed:
                continue
            if -neg != score.get(y, 0):
                continue
            if -neg > 0:
                chosen = y
            break
        if chosen is None:
            # no positive co-occurrence with recent window: next canonical
            while next_canon < len(messages) and messages[next_canon] in placed:
                next_canon += 1
            chosen = messages[next_canon] if next_canon < len(messages) else None
            if chosen is None:
                for m in messages:
                    if m not in placed:
                        chosen = m
                        break
        order.append(chosen)
        placed.add(chosen)
        recent.append(chosen)
        if len(recent) > history:
            old = recent.pop(0)
            for y, w in adj.get(old, {}).items():
                if y in msg_set and y not in placed:
                    add_score(y, -w)
        for y, w in adj.get(chosen, {}).items():
            if y in msg_set and y not in placed:
                add_score(y, w)
    return order


# ---------------------------------------------------------------------------
# Placement policies for a fixed batch-size plan (or single node set)
# ---------------------------------------------------------------------------
def all_slots(plan_sizes):
    slots = []
    for bi, b in enumerate(plan_sizes):
        for pos in range(b):
            depth, anns = batch_leaf_info(b, pos)
            # rung start/size from deepest ancestor (last ann) or singleton leaf
            if anns:
                rl, rr = anns[-1]
            else:
                rl = rr = pos
            rung_size = rr - rl + 1
            slots.append({'batch': bi, 'pos': pos, 'depth': depth,
                          'rung_l': rl, 'rung_r': rr, 'rung_size': rung_size})
    return slots


def _batches_from_slot_map(plan_sizes, mapping):
    batches = [[None] * b for b in plan_sizes]
    for slot, msg in mapping:
        batches[slot['batch']][slot['pos']] = msg
    return batches


def assignment_canonical(plan_sizes):
    msgs = list(range(sum(plan_sizes)))
    batches = []
    pos = 0
    for b in plan_sizes:
        batches.append(msgs[pos:pos + b])
        pos += b
    return batches


def assignment_random(plan_sizes, seed=20261222, tag=''):
    n = sum(plan_sizes)
    rng = random.Random(f'a6-random:{seed}:{n}:{tag}')
    msgs = list(range(n))
    rng.shuffle(msgs)
    batches = []
    pos = 0
    for b in plan_sizes:
        batches.append(msgs[pos:pos + b])
        pos += b
    return batches


def assign_frequency(plan_sizes, weights, messages=None):
    n = sum(plan_sizes)
    if messages is None:
        messages = list(range(n))
        slots = all_slots(plan_sizes)
    else:
        if len(messages) != n:
            raise ValueError('message count does not match plan sum')
        slots = all_slots(plan_sizes)
    slots_sorted = sorted(slots, key=lambda s: (s['depth'], s['batch'], s['pos']))
    msgs_sorted = sorted(messages, key=lambda i: (-weights[i], i))
    return _batches_from_slot_map(plan_sizes, zip(slots_sorted, msgs_sorted))


def assign_cooccurrence(plan_sizes, train_windows, messages=None):
    n = sum(plan_sizes)
    if messages is None:
        messages = list(range(n))
    order = greedy_cooccurrence_order(messages, cooccurrence_adjacency(train_windows))
    slots = all_slots(plan_sizes)
    # Large rungs first, so contiguous clusters align with aligned subtrees.
    slots_sorted = sorted(slots, key=lambda s: (-s['rung_size'], s['batch'],
                                                s['rung_l'], s['pos']))
    return _batches_from_slot_map(plan_sizes, zip(slots_sorted, order))


def assign_frequency_cooccurrence(plan_sizes, weights, train_windows,
                                  messages=None):
    n = sum(plan_sizes)
    if messages is None:
        messages = list(range(n))
    if len(messages) != n:
        raise ValueError('message count does not match plan sum')
    adj = cooccurrence_adjacency(train_windows)
    slots = all_slots(plan_sizes)
    by_depth = collections.defaultdict(list)
    for s in slots:
        by_depth[s['depth']].append(s)
    msgs_sorted = sorted(messages, key=lambda i: (-weights[i], i))
    mapping = []
    cursor = 0
    for depth in sorted(by_depth):
        dslots = sorted(by_depth[depth], key=lambda s: (s['batch'], s['pos']))
        take = len(dslots)
        group = msgs_sorted[cursor:cursor + take]
        cursor += take
        order = greedy_cooccurrence_order(group, adj)
        mapping.extend(zip(dslots, order))
    return _batches_from_slot_map(plan_sizes, mapping)


def assignment_policy(plan_sizes, weights, train_windows, policy,
                      seed=20261222, tag=''):
    if policy == 'canonical':
        return assignment_canonical(plan_sizes)
    if policy == 'random':
        return assignment_random(plan_sizes, seed=seed, tag=tag)
    if policy == 'frequency':
        return assign_frequency(plan_sizes, weights)
    if policy == 'cooccurrence':
        return assign_cooccurrence(plan_sizes, train_windows)
    if policy == 'frequency_cooccurrence':
        return assign_frequency_cooccurrence(plan_sizes, weights, train_windows)
    raise ValueError(policy)


def hot_isolated_assignment(n, weights, train_windows, split_plan, h=31):
    if h >= n:
        raise ValueError('hot size must be below n')
    hot_items = sorted(range(n), key=lambda i: (-weights[i], i))[:h]
    rest_items = sorted(i for i in range(n) if i not in set(hot_items))
    hot_batches = assign_frequency_cooccurrence([h], weights, train_windows,
                                                messages=hot_items)
    rest_batches = assign_frequency_cooccurrence(
        split_plan, weights, train_windows, messages=rest_items)
    return hot_batches + rest_batches, {'hot_items': hot_items, 'rest_items': rest_items}


def volatile_set_for(n, seed=20261222, v=31):
    rng = random.Random(f'a6-volatile:{seed}:{n}')
    v = min(v, n)
    return sorted(rng.sample(range(n), v))


def static_separated_assignment(n, weights, train_windows, split_plan,
                                volatile_items, v=31):
    if len(volatile_items) != v:
        raise ValueError('volatile count mismatch')
    volatile = set(volatile_items)
    rest_items = sorted(i for i in range(n) if i not in volatile)
    vol_batches = assign_frequency_cooccurrence([v], weights, train_windows,
                                                messages=sorted(volatile_items))
    rest_batches = assign_frequency_cooccurrence(
        split_plan, weights, train_windows, messages=rest_items)
    return vol_batches + rest_batches


# ---------------------------------------------------------------------------
# Structural metrics
# ---------------------------------------------------------------------------
def item_leaf_map(batches):
    out = {}
    for bi, batch in enumerate(batches):
        b = len(batch)
        for pos, idx in enumerate(batch):
            depth, anns = batch_leaf_info(b, pos)
            out[idx] = (bi, depth, anns)
    return out


def metrics_for_assignment(batches, weights, test_windows, T=WEIGHT_EPOCH):
    leaf_map = item_leaf_map(batches)
    n = len(leaf_map)
    total_w = sum(weights) or 1.0
    mean_depth = sum(weights[i] * leaf_map[i][1] for i in range(n)) / total_w
    weighted_work = T * mean_depth
    total_req = 0
    total_indep_int = 0
    total_reuse_int = 0
    trace_nodes = set()
    per_window_reuse = []
    per_window_indep = []
    for win in test_windows:
        nodes = set()
        indep = 0
        req = 0
        for i in win:
            req += 1
            bi, depth, anns = leaf_map[i]
            indep += depth
            for a in anns:
                nodes.add((bi,) + a)
        total_req += req
        total_indep_int += indep
        total_reuse_int += len(nodes)
        per_window_reuse.append(len(nodes))
        per_window_indep.append(indep)
        trace_nodes.update(nodes)
    nw = len(test_windows) or 1
    trace_indep = 0
    trace_req = 0
    seen_req = collections.Counter()
    for win in test_windows:
        for i in win:
            trace_req += 1
            trace_indep += leaf_map[i][1]
            seen_req[i] += 1
    return {
        'messages': n,
        'batch_sizes': [len(b) for b in batches],
        'node_sets': len(batches),
        'weighted_depth_mean': round(mean_depth, 6),
        'weighted_proof_work_10k': round(weighted_work, 6),
        'window_count': len(test_windows),
        'window_requests_total': total_req,
        'window_mean_requests': round(total_req / nw, 6),
        'window_independent_internal_hashes_mean': round(total_indep_int / nw, 6),
        'window_reuse_internal_hashes_mean': round(total_reuse_int / nw, 6),
        'window_internal_hash_reduction_fraction':
            round(1.0 - (total_reuse_int / total_indep_int), 6)
            if total_indep_int else 0.0,
        'window_independent_total_hashes_mean':
            round((total_req + total_indep_int) / nw, 6),
        'window_reuse_total_hashes_mean':
            round((total_req + total_reuse_int) / nw, 6),
        'trace_total_requests': trace_req,
        'trace_independent_internal_calls': trace_indep,
        'trace_distinct_internal_nodes': len(trace_nodes),
        'trace_reuse_total_hash_calls': trace_req + len(trace_nodes),
        'trace_independent_total_hash_calls': trace_req + trace_indep,
        'trace_internal_hash_reduction_fraction':
            round(1.0 - (len(trace_nodes) / trace_indep), 6) if trace_indep else 0.0,
    }


def update_cost_for_batches(batches, volatile_items):
    volatile = set(volatile_items)
    touched = []
    for bi, batch in enumerate(batches):
        if any(i in volatile for i in batch):
            touched.append(bi)
    sizes = [len(batches[bi]) for bi in touched]
    hash_calls = sum(2 * b - b.bit_count() for b in sizes)
    return {
        'touched_node_sets': len(touched),
        'touched_batch_indices': touched,
        'touched_batch_sizes': sizes,
        'update_hash_calls_full_rebuild': hash_calls,
        'update_inner_ml_dsa_signs': len(sizes),
        'update_leaf_hashes': sum(sizes),
    }


# ---------------------------------------------------------------------------
# Custom signed-zone construction using frozen A5 r2 Mint helpers
# ---------------------------------------------------------------------------
def skeleton_for_zone(tk, zone_path, ksk_path, zsk_path, workdir, seed_hex=SIGN_SEED):
    """Generate one canonical Mint signed zone to reuse DNSKEY/zone framing."""
    os.makedirs(workdir, exist_ok=True)
    packed = os.path.join(workdir, 'skeleton.signed')
    ds = os.path.join(workdir, 'skeleton.ds')
    mint = tk['mint']
    if not os.path.exists(packed) or not os.path.exists(ds):
        env = dict(os.environ)
        env['MTL_CSHAKE_LIB'] = tk['lib']
        env['TMPDIR'] = workdir
        cmd = [sys.executable, os.path.join(tk['toolkit'], 'Mint'), zone_path,
               '--algorithm', '19', '--mtl-draft', '07',
               '--ksk', ksk_path, '--zsk', zsk_path,
               '--inception', INCEPTION, '--expiration', EXPIRATION,
               '--deterministic', '--seed-hex', seed_hex,
               '--hash-backend', 'native' if os.path.exists(tk['lib']) else 'python',
               '--mldsa-backend', 'inproc', '--mtl-tree', tk['tree'],
               '--out', packed, '--ds-out', ds, '--work-dir', workdir, '--quiet']
        p = subprocess.run(cmd, capture_output=True, text=True, env=env)
        if p.returncode != 0:
            raise RuntimeError(f'Mint skeleton failed: {p.stderr[-1000:]}')
    records, apex, default_ttl = mint.parse_zone(zone_path)
    ksk = mint.SignerKey(ksk_path, 257, 19)
    zsk = mint.SignerKey(zsk_path, 256, 19)
    for k in (ksk, zsk):
        k.dnskey['owner'] = apex
        k.dnskey['ttl'] = default_ttl
        records.append(dict(k.dnskey))
    records.extend(mint.build_nsec(records, apex, default_ttl))
    groups = collections.OrderedDict()
    for r in records:
        if r['type'] == 'RRSIG':
            continue
        groups.setdefault((r['owner'], r['type']), []).append(r)
    ordered_groups = sorted(groups.items(),
                            key=lambda kv: (mint.canonical_owner_key(kv[0][0]),
                                            mint.type_code_for(kv[0][1])))
    fields = {}
    lines = open(packed).read().splitlines()
    for line in lines:
        parts = line.split('\t')
        if len(parts) < 5 or parts[3] != 'RRSIG':
            continue
        f = parts[4].split()
        if int(f[1]) != 19:
            continue
        owner = parts[0]
        covered = f[0]
        tag = int(f[6])
        if tag == zsk.tag:
            fields[(owner, covered)] = {
                'owner': owner, 'ttl': int(parts[1]), 'type': 'RRSIG',
                'covered': covered, 'alg': int(f[1]), 'labels': int(f[2]),
                'ottl': int(f[3]), 'exp': mint.parse_time(f[4]),
                'inc': mint.parse_time(f[5]), 'tag': tag, 'signer': f[7],
            }
    items = []
    for (owner, rtype), rrset in ordered_groups:
        if rtype == 'DNSKEY':
            continue
        key = (owner, rtype)
        if key not in fields:
            raise RuntimeError(f'missing skeleton RRSIG fields for {key}')
        rr = dict(fields[key])
        prep = mint._prepared.PreparedRRset(rrset)
        msg = prep.signed_message(rr)
        items.append({
            'index': len(items), 'owner': owner, 'type': rtype,
            'key': f'{owner}|{rtype}', 'msg': msg,
            'rrset_fields': fields[key],
        })
    templates = []
    item_by_rsig_key = {((it['owner'], it['type']), zsk.tag): it['index']
                        for it in items}
    for line in lines:
        parts = line.split('\t')
        idx = None
        prefix = None
        if len(parts) >= 5 and parts[3] == 'RRSIG':
            f = parts[4].split()
            if int(f[1]) == 19 and int(f[6]) == zsk.tag:
                key = ((parts[0], f[0]), int(f[6]))
                idx = item_by_rsig_key.get(key)
                if idx is None:
                    raise RuntimeError(f'unmatched data RRSIG line {key}')
                prefix = '\t'.join(parts[:4]) + '\t' + ' '.join(f[:8]) + ' '
        templates.append((idx, prefix, line))
    return {
        'zone': zone_path, 'zone_sha256': sha256_file(zone_path),
        'skeleton': packed, 'skeleton_sha256': sha256_file(packed),
        'ds': ds, 'ds_sha256': sha256_file(ds),
        'items': items, 'item_count': len(items),
        'templates': templates, 'zsk': zsk, 'ksk': ksk,
        'apex': apex, 'default_ttl': default_ttl,
    }


def sign_assignment(tk, skeleton, batches, dedup, out_signed, workdir,
                    seed_hex=SIGN_SEED, measure_update_volatile=None):
    mint = tk['mint']
    planner = tk['planner']
    zsk = skeleton['zsk']
    items = skeleton['items']
    n = len(items)
    if sum(len(b) for b in batches) != n:
        raise ValueError('assignment does not cover all items')
    if sorted(i for b in batches for i in b) != list(range(n)):
        raise ValueError('assignment is not a permutation')
    plan_sizes = [len(b) for b in batches]
    seed_b = bytes.fromhex(seed_hex)
    key_id = hashlib.sha256(zsk.rdata).digest()
    sigs = {}
    batch_summaries = []
    t0 = time.perf_counter()
    cpu0 = time.process_time()
    batch_messages = []
    batch_meta = []
    for bi, batch in enumerate(batches):
        bmsgs = [items[idx]['msg'] for idx in batch]
        bsid = hashlib.shake_128(
            seed_b + b'SID-A6' + key_id + struct.pack('>I', bi)).digest(32)
        brnds = [hashlib.shake_128(
            seed_b + b'RND-A6' + key_id + struct.pack('>Q', idx)).digest(16)
            for idx in batch]
        batch_messages.append(bmsgs)
        batch_meta.append((bsid, brnds))
        res, rungs, ladder_len = tk['builder'](
            bmsgs, zsk, workdir, sid=bsid, randomizers=brnds,
            deterministic=True, draft='07', dedup=dedup)
        for idx, r in zip(batch, res):
            sigs[idx] = r['sig']
        batch_summaries.append({
            'batch_index': bi, 'batch_size': len(batch),
            'sid': bsid.hex(), 'rungs': len(rungs), 'ladder_len': ladder_len,
            'signature_bytes_total': sum(len(r['sig']) for r in res),
        })
    sign_wall = time.perf_counter() - t0
    sign_cpu = time.process_time() - cpu0
    payload_bytes = sum(len(x) for x in sigs.values())
    model = planner.plan_metrics(plan_sizes)
    batch_models = [planner.payload_model(b) for b in plan_sizes]
    if batch_models:
        model['proof_depth_min'] = min(m['proof_depth_min'] for m in batch_models)
        model['proof_depth_max'] = max(m['proof_depth_max'] for m in batch_models)
    expected_payload = model['dedup_payload_bytes'] if dedup else model['full_payload_bytes']
    if payload_bytes != expected_payload:
        raise AssertionError(f'actual payload {payload_bytes} != model {expected_payload}')
    # write custom signed zone by replacing data RRSIG lines
    out_lines = []
    for idx, prefix, line in skeleton['templates']:
        if idx is not None:
            out_lines.append(prefix + base64.b64encode(sigs[idx]).decode())
        else:
            out_lines.append(line)
    os.makedirs(os.path.dirname(os.path.abspath(out_signed)), exist_ok=True)
    with open(out_signed, 'w') as f:
        f.write('\n'.join(out_lines) + '\n')
    update_measure = None
    if measure_update_volatile is not None:
        touched = [bi for bi, b in enumerate(batches)
                   if any(i in set(measure_update_volatile) for i in b)]
        repeats = 3
        walls = []
        for _ in range(repeats):
            tu = time.perf_counter()
            for bi in touched:
                bsid, brnds = batch_meta[bi]
                # re-sign touched batch from its exact messages
                tk['builder'](
                    batch_messages[bi], zsk, workdir, sid=bsid,
                    randomizers=brnds, deterministic=True, draft='07',
                    dedup=dedup)
            walls.append(time.perf_counter() - tu)
        walls.sort()
        touched_sizes = [len(batches[i]) for i in touched]
        touched_model = planner.plan_metrics(touched_sizes) if touched_sizes else {
            'full_payload_bytes': 0, 'dedup_payload_bytes': 0}
        update_measure = {
            'repeats': repeats,
            'update_build_wall_seconds_runs': [round(x, 6) for x in walls],
            'update_build_wall_seconds_median': round(walls[len(walls) // 2], 6),
            'touched_node_sets': len(touched),
            'touched_batch_indices': touched,
            'touched_batch_sizes': touched_sizes,
            'update_hash_calls_full_rebuild':
                sum(2 * b - b.bit_count() for b in touched_sizes),
            'update_inner_ml_dsa_signs': len(touched),
            'update_full_payload_bytes_touched': touched_model['full_payload_bytes'],
            'update_dedup_payload_bytes_touched': touched_model['dedup_payload_bytes'],
        }
    return {
        'signed_path': out_signed,
        'signed_sha256': sha256_file(out_signed),
        'signed_bytes': os.path.getsize(out_signed),
        'planner_model_payload_bytes': expected_payload,
        'actual_signature_payload_bytes': payload_bytes,
        'payload_model_matches': True,
        'sign_wall_seconds': round(sign_wall, 6),
        'sign_cpu_seconds': round(sign_cpu, 6),
        'signature_count': n,
        'full_count': n if not dedup else len(batches),
        'condensed_count': (n - len(batches)) if dedup else 0,
        'node_sets': len(batches),
        'batch_sizes': plan_sizes,
        'batch_summaries': batch_summaries,
        'planner_metrics': {
            k: model[k] for k in ('messages', 'node_sets', 'hash_calls_leaf',
                                  'hash_calls_internal', 'hash_calls_total',
                                  'proof_depth_sum', 'proof_depth_min',
                                  'proof_depth_max', 'full_payload_bytes',
                                  'dedup_payload_bytes',
                                  'estimated_compute_seconds',
                                  'estimated_single_message_update_seconds')
        },
        'update_measurement': update_measure,
    }


def assay_verify(tk, signed_path, workdir, backend='inproc', engine=None):
    env = dict(os.environ)
    env['ASSAY_WORK'] = workdir
    env['TMPDIR'] = workdir
    if tk.get('lib') and os.path.exists(tk['lib']):
        env['MTL_CSHAKE_LIB'] = tk['lib']
    cmd = [sys.executable, os.path.join(tk['toolkit'], 'Assay'),
           signed_path, '--profile', 'complete', '--require-algorithms', '19',
           '--at-time', AT_TIME, '--mtl-draft', '07',
           '--hash-backend', 'native' if os.path.exists(tk['lib']) else 'python',
           '--mldsa-backend', backend, '--json']
    if engine:
        cmd += ['--mtl-engine', engine]
    t0 = time.perf_counter()
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    wall = time.perf_counter() - t0
    obj = None
    for line in reversed(p.stdout.strip().splitlines()):
        try:
            o = json.loads(line)
            if isinstance(o, dict) and 'ok' in o:
                obj = o
                break
        except ValueError:
            pass
    return {
        'returncode': p.returncode,
        'ok': bool(p.returncode == 0 and obj and obj.get('ok')),
        'wall_seconds': round(wall, 4),
        'assay_json': obj,
        'stderr_tail': p.stderr.strip().splitlines()[-3:],
    }
