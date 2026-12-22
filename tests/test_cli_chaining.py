import io
import os
import pathlib
import tempfile
import unittest

from lanterna.cli import main

DATA = pathlib.Path(__file__).parent / "data"


class CliChainingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "e.db")

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = main(["--db", self.db] + argv, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    def test_full_chaining_flow(self):
        # importo due host: uno con SSH, uno con SMB
        self.run_cli(["import", "--tool", "nmap", str(DATA / "sample_nmap.xml")])
        # registro una credenziale trovata sul primo host
        code, _, err = self.run_cli(["cred", "--user", "svc_backup", "--host", "10.10.10.5"])
        self.assertEqual(code, 0, err)
        # segno il secondo host come in mano e gli do una sottorete interna
        self.run_cli(["own", "10.10.10.9", "--root"])
        self.run_cli(["net", "10.10.10.9", "10.10.20.0/24"])

        code, out, _ = self.run_cli(["suggest"])
        self.assertEqual(code, 0)
        self.assertIn("Chaining", out)
        self.assertIn("svc_backup", out)              # riuso credenziali
        self.assertIn("10.10.20.0/24", out)           # pivot sulla sottorete
        self.assertIn("CORR-REUSE-001", out)
        self.assertIn("CORR-PIVOT-001", out)

    def test_own_creates_host_if_missing(self):
        code, out, _ = self.run_cli(["own", "10.1.1.1"])
        self.assertEqual(code, 0)
        self.assertIn("foothold", out)
        _, show, _ = self.run_cli(["show"])
        self.assertIn("10.1.1.1", show)


if __name__ == "__main__":
    unittest.main()
