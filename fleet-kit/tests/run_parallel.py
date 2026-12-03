#!/usr/bin/env python3
"""Run every Python test in fleet-kit/tests, split across processes.

`python3 -m unittest discover` runs one test at a time, and most of the
suite's time is spent waiting on the runners, fake boxes and Go helpers the
tests start: 539 tests took about five minutes in a row and under one across
eight processes. Each test makes its own temporary directories, so they are
safe to run side by side.

Discovery is the same as `unittest discover -s fleet-kit/tests`: a new test
file joins without being listed. The tests are dealt round-robin, so a class
of slow tests is spread across the workers instead of landing on one.

Fails loud: a worker that fails prints all of its output, a file that cannot
be imported fails the run, and the run fails if the workers ran a different
number of tests from what discovery found, so a test cannot be dropped quietly.

  python3 fleet-kit/tests/run_parallel.py            # workers: cores, at most 8
  TEST_WORKERS=1 python3 fleet-kit/tests/run_parallel.py   # one process, in order
"""

import os
import re
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def test_ids(suite):
    for t in suite:
        if isinstance(t, unittest.TestSuite):
            yield from test_ids(t)
        else:
            yield t.id()


def workers():
    raw = os.environ.get("TEST_WORKERS", "")
    if raw:
        if not raw.isdigit() or int(raw) < 1:
            sys.exit(f"run_parallel: TEST_WORKERS={raw!r} is not a positive number")
        return int(raw)
    return max(1, min(os.cpu_count() or 1, 8))


def main():
    ids = list(test_ids(unittest.defaultTestLoader.discover(HERE)))
    broken = [i for i in ids if i.startswith("unittest.loader.")]
    if broken:
        # A file that failed to import: run that module alone so its
        # traceback shows. The loader names the stand-in test after it.
        mods = sorted({i.rsplit(".", 1)[1] for i in broken})
        r = subprocess.run([sys.executable, "-m", "unittest", *mods], check=False, cwd=HERE)
        sys.exit(r.returncode or 1)
    n = min(workers(), len(ids)) or 1
    shards = [ids[k::n] for k in range(n)]
    t0 = time.monotonic()
    procs = [subprocess.Popen([sys.executable, "-m", "unittest", *s], cwd=HERE,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
             for s in shards]
    ran, failed = 0, 0
    for k, p in enumerate(procs):
        out, _ = p.communicate()
        m = re.search(r"^Ran (\d+) tests? in", out, re.M)
        ran += int(m.group(1)) if m else 0
        if p.returncode != 0 or not m:
            failed += 1
            print(f"--- worker {k + 1} of {n} failed (exit {p.returncode}) ---")
            print(out)
    took = time.monotonic() - t0
    if failed:
        print(f"run_parallel: {failed} of {n} workers failed ({took:.0f}s)")
        return 1
    if ran != len(ids):
        print(f"run_parallel: discovery found {len(ids)} tests but the workers ran {ran}")
        return 1
    print(f"run_parallel: {ran} tests OK in {took:.0f}s across {n} workers")
    return 0


if __name__ == "__main__":
    sys.exit(main())
