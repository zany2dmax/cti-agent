"""The report run-digest mails has host COUNTS, never host names.

The raw report is attached to the daily and the weekly email, and emails are
forwarded. run-digest sets REPORT_HOSTNAMES=count on every cti-agent call that
writes it, so no setting in the env can put names back in a mailed report.
"""

import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
RUN_DIGEST = REPO / "fleet-kit" / "fleet" / "bin" / "run-digest"


class TheMailedReportNamesNoHost(unittest.TestCase):

    def test_every_report_writing_call_forces_counts(self):
        src = RUN_DIGEST.read_text(encoding="utf-8")
        calls = [ln for ln in src.splitlines()
                 if 'REPORT_PATH="$RAW"' in ln and not ln.lstrip().startswith("#")]
        self.assertGreaterEqual(len(calls), 2, "expected the binary and the go run call")
        for ln in calls:
            self.assertRegex(ln, r"REPORT_HOSTNAMES=count\s+REPORT_PATH=\"\$RAW\"",
                             "a report-writing call does not force REPORT_HOSTNAMES=count: " + ln)

    def test_the_raw_report_is_what_gets_attached(self):
        # If the attachment ever changes to another file, the test above is
        # guarding the wrong one.
        src = RUN_DIGEST.read_text(encoding="utf-8")
        self.assertTrue(re.search(r'--attach "\$RAW"', src))


if __name__ == "__main__":
    unittest.main()
