"""run-digest --no-ai: a rehearsal without the model.

Skips the advisory triage (reader, Falcon, judge) on the daily. Rehearsals
only: with --for-real it is refused before anything runs, because a real brief
without FLEET ADVISORIES would read as a day with nothing to report.
"""

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
RUN_DIGEST = REPO / "fleet-kit" / "fleet" / "bin" / "run-digest"


def triage_switch_block():
    """The lines that decide whether triage runs, as run-digest has them."""
    src = RUN_DIGEST.read_text(encoding="utf-8")
    start = src.index('TRIAGE_ON=""')
    end = src.index('ADV_IN="${ENRICHED%.json}-advisory-input.json"')
    return src[start:end]


class NoAI(unittest.TestCase):

    def test_it_is_refused_for_a_real_send(self):
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ, FLEET_HOME=d, FLEET_CODE=d)
            r = subprocess.run(["bash", str(RUN_DIGEST), "daily", "--for-real", "--no-ai"],
                               check=False, capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("--no-ai is for rehearsals", r.stderr)

    def switch(self, kind, noai):
        script = ("set -euo pipefail\n"
                  f'KIND={kind} NOAI="{noai}" TRIAGE_ENABLED=1\n'
                  + triage_switch_block()
                  + 'echo "on=${TRIAGE_ON} enabled=${TRIAGE_ENABLED}"\n')
        r = subprocess.run(["bash", "-c", script], check=False, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def test_a_daily_rehearsal_turns_triage_off_and_tells_the_brief(self):
        self.assertEqual(self.switch("daily", "1"), "on= enabled=0")

    def test_without_it_triage_runs_as_configured(self):
        self.assertEqual(self.switch("daily", ""), "on=1 enabled=1")

    def test_the_weekly_is_unchanged(self):
        # The weekly calls no model; its advisories roll up saved reports.
        self.assertEqual(self.switch("weekly", "1"), "on= enabled=1")


if __name__ == "__main__":
    unittest.main()
