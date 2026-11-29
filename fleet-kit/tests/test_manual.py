#!/usr/bin/env python3
"""The manual (MANUAL.md, scripts/build-manual): every document is in it or
deliberately left out, and it assembles with every internal link resolved.

    python3 -m unittest discover -s fleet-kit/tests
"""
import importlib.machinery
import importlib.util
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
TOOL = REPO / "scripts" / "build-manual"


class Manual(unittest.TestCase):
    def test_every_document_is_in_it_or_left_out_on_purpose(self):
        r = subprocess.run([sys.executable, str(TOOL), "--check"], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_it_assembles_with_every_internal_link_resolved(self):
        # The diagrams are left as they are here (no converter in a test run):
        # only the Markdown is checked.
        loader = importlib.machinery.SourceFileLoader("build_manual", str(TOOL))
        spec = importlib.util.spec_from_loader("build_manual", loader)
        bm = importlib.util.module_from_spec(spec)
        loader.exec_module(bm)
        bm.Builder.svg = lambda self, p: p
        with tempfile.TemporaryDirectory() as d:
            out = bm.build(pathlib.Path(d))
            text = out.read_text(encoding="utf-8")
        ids = set(re.findall(r"\{#([^}\s]+)\}", text))
        links = re.findall(r"\]\(#([^)\s]+)\)", text)
        self.assertGreater(len(links), 100)
        self.assertEqual(sorted({x for x in links if x not in ids}), [], "links to ids no heading has")
        for diagram in ("architecture", "guardrails", "secrets", "trust", "delivery-and-judgment", "how-it-is-built"):
            self.assertIn(f"docs/diagrams/{diagram}.svg", text)
        self.assertIn("# Part III. Security", text)
        self.assertNotIn("<!-- include:", text)
        self.assertNotIn("```mermaid", text)

    def test_a_marked_mermaid_block_becomes_its_drawing_and_an_unmarked_one_is_caught(self):
        loader = importlib.machinery.SourceFileLoader("build_manual", str(TOOL))
        spec = importlib.util.spec_from_loader("build_manual", loader)
        bm = importlib.util.module_from_spec(spec)
        loader.exec_module(bm)
        doc = "intro\n\n<!-- manual-image: d.svg | A drawing -->\n```mermaid\nflowchart LR\n  A --> B\n```\n\nafter\n"
        self.assertEqual(bm.mermaid_to_images(doc), "intro\n\n![A drawing](d.svg)\n\nafter\n")
        self.assertEqual(bm.unmarked_mermaid(doc), [])
        self.assertEqual(bm.unmarked_mermaid("text\n\n```mermaid\nflowchart LR\n```\n"), [3])


if __name__ == "__main__":
    unittest.main()
