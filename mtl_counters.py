"""Lightweight counter/timer collection for the instrumented toolkit copy.

Disabled unless MTL_COUNTERS_OUT names an output path.  When enabled, a JSON
document is written once at process exit via atexit.  Counters are plain
integers; timers use time.perf_counter().
"""
import atexit
import json
import os
import time

ENABLED = bool(os.environ.get('MTL_COUNTERS_OUT'))
PROCESS = os.environ.get('MTL_PROCESS_TAG', 'unknown')
counters = {}
timers = {}
meta = {}


def set_process(name):
    global PROCESS
    PROCESS = name


def inc(name, n=1):
    if ENABLED:
        counters[name] = counters.get(name, 0) + n


def add_timer(name, seconds):
    if ENABLED:
        timers[name] = timers.get(name, 0.0) + seconds


def set_meta(key, value):
    if ENABLED:
        meta[key] = value


def _write():
    if not ENABLED:
        return
    out = os.environ.get('MTL_COUNTERS_OUT')
    if not out:
        return
    doc = {
        'process': PROCESS,
        'pid': os.getpid(),
        'counters': dict(counters),
        'timers_seconds': dict(timers),
        'meta': dict(meta),
    }
    with open(out, 'w') as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write('\n')


if ENABLED:
    atexit.register(_write)
