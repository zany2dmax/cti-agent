"""run-digest and a PARTIAL WINDOW mailbox read (Prime threat 14508218).

A flood of newer mail stops the digest's newest-first read at its limit, so
older mail in the window - a trusted feed's advisory included - is not read.
The brief still goes out and says so; what must not happen is the daily's read
start moving past the unread mail, or the next daily would never read it.
"""

import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
RUN_DIGEST = REPO / "fleet-kit" / "fleet" / "bin" / "run-digest"


def read_start_block():
    src = RUN_DIGEST.read_text(encoding="utf-8")
    start = src.index('NEW_START="${READ_START:-}"')
    end = src.index('"$BOARD" post @brief @you INFO "$KIND digest sent')
    return src[start:end]


class ThePartialWindowKeepsTheReadStart(unittest.TestCase):

    def run_block(self, partial, win_start, current):
        """Runs run-digest's read-start step with this run's facts and
        returns what the read-start file holds afterwards."""
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "daily-read-start"
            if current is not None:
                f.write_text(current + "\n", encoding="utf-8")
            script = (
                "set -euo pipefail\n"
                "say() { :; }\n"
                f'KIND=daily READ_START=2000 READ_START_FILE="{f}"\n'
                f'PARTIAL="{partial}" WIN_START="{win_start}"\n'
                + read_start_block()
            )
            r = subprocess.run(["bash", "-c", script], check=False, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            return f.read_text(encoding="utf-8").strip() if f.exists() else None

    def test_a_whole_read_moves_the_start_to_this_run(self):
        self.assertEqual(self.run_block("", "", "1000"), "2000")

    def test_a_partial_read_leaves_the_start_where_it_was(self):
        self.assertEqual(self.run_block("5000", "1500", "1000"), "1000")

    def test_a_partial_read_goes_back_to_its_window_start_when_that_is_earlier(self):
        self.assertEqual(self.run_block("5000", "900", "1000"), "900")

    def test_a_partial_read_with_nothing_recorded_records_its_window_start(self):
        self.assertEqual(self.run_block("5000", "1500", None), "1500")

    def test_a_partial_read_never_records_this_runs_start(self):
        for current in ("1000", None, "junk"):
            self.assertNotEqual(self.run_block("5000", "1500", current), "2000")


class ThePartialWindowIsReported(unittest.TestCase):

    def test_run_digest_reads_the_marker_and_tells_the_board(self):
        src = RUN_DIGEST.read_text(encoding="utf-8")
        block = src[src.index('[ -s "$RAW" ] || fail "no report written'):src.index("# ── 2. enrich")]
        self.assertIn("- Partial window: `", block)
        self.assertIn("- Window start (epoch): `", block)
        # The board line is skipped for a test send and labelled for a dry run,
        # as run-digest's other board lines are; it never fails the run.
        self.assertIn('[ -n "$TODEV" ] || "$BOARD" post @brief @you ERROR "${DRY:+DRY RUN }', block)
        self.assertIn("|| true", block)
        self.assertNotIn("fail ", block.split("PARTIAL=")[1])


if __name__ == "__main__":
    unittest.main()
