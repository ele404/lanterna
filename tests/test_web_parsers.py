"""P2: parser feroxbuster (JSON-lines) e nuclei (JSON-lines), piu' il rilevamento
automatico del watch tra i vari JSON."""

import io
import os
import pathlib
import tempfile
import unittest

from lanterna import watch
from lanterna.cli import main
from lanterna.ingest import feroxbuster, nuclei
from lanterna.state import State

DATA = pathlib.Path(__file__).parent / "data"


class FeroxbusterTests(unittest.TestCase):
    def test_interesting_only_and_host(self):
        res = feroxbuster.parse((DATA / "sample_ferox.json").read_text())
        self.assertEqual(len(res.hosts), 1)
        self.assertEqual(res.hosts[0][0].ip, "10.10.10.9")
        titles = [f.title for f in res.findings]
        self.assertTrue(any("/admin" in t for t in titles))
        self.assertTrue(any("/login" in t for t in titles))
        self.assertFalse(any("/nope" in t for t in titles))   # 404 scartato

    def test_bad_lines_do_not_crash(self):
        res = feroxbuster.parse('not json\n{"type":"response","url":"http://x/a","status":200}\n')
        self.assertTrue(any(f.host_ip == "x" for f in res.findings))


class NucleiTests(unittest.TestCase):
    def test_severity_and_host(self):
        res = nuclei.parse((DATA / "sample_nuclei.jsonl").read_text())
        self.assertEqual(len(res.findings), 2)
        sevs = {f.severity for f in res.findings}
        self.assertIn("high", sevs)
        self.assertIn("info", sevs)
        self.assertTrue(all(f.host_ip == "10.10.10.9" for f in res.findings))  # da URL e da ip:port

    def test_unknown_severity_falls_back_to_info(self):
        res = nuclei.parse('{"template-id":"x","info":{"name":"X","severity":"weird"},"host":"10.0.0.1"}')
        self.assertEqual(res.findings[0].severity, "info")


class DetectJsonTests(unittest.TestCase):
    def test_distinguishes_json_tools(self):
        self.assertEqual(watch.detect_tool("x.json", '{"results":[{"status":200}]}'), "ffuf")
        self.assertEqual(
            watch.detect_tool("x.jsonl", '{"type":"response","url":"http://a/","status":200}'),
            "feroxbuster")
        self.assertEqual(
            watch.detect_tool("x.jsonl", '{"template-id":"t","info":{"severity":"high"}}'),
            "nuclei")


class WebParsersCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "e.db")

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        rc = main(["--db", self.db] + argv, out=out, err=err)
        return rc, out.getvalue(), err.getvalue()

    def test_import_feroxbuster(self):
        rc, out, err = self._run(["import", "--tool", "feroxbuster", str(DATA / "sample_ferox.json")])
        self.assertEqual(rc, 0, err)
        st = State(self.db)
        self.assertEqual(len(st.hosts()), 1)
        st.close()

    def test_import_nuclei_keeps_severity(self):
        rc, out, err = self._run(["import", "--tool", "nuclei", str(DATA / "sample_nuclei.jsonl")])
        self.assertEqual(rc, 0, err)
        st = State(self.db)
        sevs = {f["severity"] for f in st.findings()}
        st.close()
        self.assertIn("high", sevs)


if __name__ == "__main__":
    unittest.main()
