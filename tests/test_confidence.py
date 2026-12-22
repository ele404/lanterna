"""P4: stato di conferma dei finding (unknown|possible|verified|not_affected):
default dai parser, modifica da CLI, e resa nel report."""

import io
import os
import pathlib
import tempfile
import unittest

from lanterna.cli import main
from lanterna.ingest import feroxbuster, nuclei
from lanterna.report import generator
from lanterna.state import State

DATA = pathlib.Path(__file__).parent / "data"


class ParserConfidenceTests(unittest.TestCase):
    def test_nuclei_is_possible(self):
        res = nuclei.parse((DATA / "sample_nuclei.jsonl").read_text())
        self.assertTrue(res.findings)
        self.assertTrue(all(f.confidence == "possible" for f in res.findings))

    def test_feroxbuster_is_verified(self):
        res = feroxbuster.parse((DATA / "sample_ferox.json").read_text())
        self.assertTrue(all(f.confidence == "verified" for f in res.findings))


class StateConfidenceTests(unittest.TestCase):
    def test_set_and_missing(self):
        st = State(":memory:")
        from lanterna.models import Finding, Host
        hid = st.upsert_host(Host(ip="10.0.0.1"))
        st.add_finding(Finding(severity="high", title="X"), host_id=hid)
        fid = st.findings_with_host()[0]["id"]
        self.assertTrue(st.set_finding_confidence(fid, "verified"))
        self.assertEqual(st.findings_with_host()[0]["confidence"], "verified")
        self.assertFalse(st.set_finding_confidence(9999, "verified"))
        st.close()


class FindingCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "e.db")
        self._run(["import", "--tool", "nuclei", str(DATA / "sample_nuclei.jsonl")])

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        rc = main(["--db", self.db] + argv, out=out, err=err)
        return rc, out.getvalue(), err.getvalue()

    def test_list_shows_confidence(self):
        rc, out, _ = self._run(["finding", "list"])
        self.assertEqual(rc, 0)
        self.assertIn("(possible)", out)   # i finding nuclei nascono 'possible'

    def test_set_updates_confidence(self):
        # trovo un id dalla lista
        st = State(self.db)
        fid = st.findings_with_host()[0]["id"]
        st.close()
        rc, out, _ = self._run(["finding", "set", str(fid), "verified"])
        self.assertEqual(rc, 0)
        st = State(self.db)
        self.assertEqual(st.findings_with_host()[0]["confidence"], "verified")
        st.close()

    def test_set_missing_args_fails(self):
        self.assertEqual(self._run(["finding", "set"])[0], 2)

    def test_report_shows_confidence(self):
        st = State(self.db)
        md = generator.generate(st)
        st.close()
        self.assertIn("confidence:", md)


if __name__ == "__main__":
    unittest.main()
