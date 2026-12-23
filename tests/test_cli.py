import io
import os
import pathlib
import tempfile
import unittest

from lanterna.cli import main

DATA = pathlib.Path(__file__).parent / "data"


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "e.db")

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = main(["--db", self.db] + argv, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    def test_full_flow_import_show_suggest_report(self):
        # import nmap
        code, out, err = self.run_cli(["import", "--tool", "nmap", str(DATA / "sample_nmap.xml")])
        self.assertEqual(code, 0, err)
        self.assertIn("2 host", out)

        # show
        code, out, _ = self.run_cli(["show"])
        self.assertEqual(code, 0)
        self.assertIn("10.10.10.5", out)
        self.assertIn("445/tcp", out)

        # suggest: deve far scattare SMB, FTP, WEB, SSH, e la regola host Linux
        code, out, _ = self.run_cli(["suggest"])
        self.assertEqual(code, 0)
        self.assertIn("enum4linux", out)
        self.assertIn("SMB-ENUM-001", out)
        self.assertIn("why:", out)

        # report
        report = os.path.join(self.tmp, "r.md")
        code, out, _ = self.run_cli(["report", "-o", report])
        self.assertEqual(code, 0)
        text = pathlib.Path(report).read_text(encoding="utf-8")
        self.assertIn("10.10.10.5", text)
        self.assertIn("enum4linux", text)

    def test_import_ffuf(self):
        code, out, err = self.run_cli(["import", "--tool", "ffuf", str(DATA / "sample_ffuf.json")])
        self.assertEqual(code, 0, err)
        code, out, _ = self.run_cli(["show"])
        self.assertIn("10.10.10.9", out)
        self.assertIn("admin", out)

    def test_import_stdin_paste(self):
        import sys
        text = ("Nmap scan report for 10.1.1.1\n"
                "22/tcp open ssh OpenSSH 8.2\n")
        old = sys.stdin
        sys.stdin = io.StringIO(text)
        try:
            code, out, err = self.run_cli(["import", "--tool", "paste", "--stdin"])
        finally:
            sys.stdin = old
        self.assertEqual(code, 0, err)
        code, out, _ = self.run_cli(["show"])
        self.assertIn("10.1.1.1", out)

    def test_suggest_is_identical_with_llm_off(self):
        # il backend di default e' 'none': nessuna nota AI nei suggerimenti
        self.run_cli(["import", "--tool", "nmap", str(DATA / "sample_nmap.xml")])
        code, out, _ = self.run_cli(["suggest"])
        self.assertNotIn("AI (verify)", out)

    def test_model_off_suggest_drops_stale_ai_notes(self):
        # una run precedente col modello ha lasciato una nota AI nel DB; ora il modello e'
        # spento (backend 'none' di default): la sezione AI non deve ricomparire vecchia
        from lanterna.models import Suggestion
        from lanterna.state import State
        self.run_cli(["import", "--tool", "nmap", str(DATA / "sample_nmap.xml")])
        st = State(self.db)
        st.replace_ai_notes([Suggestion(rule_id="AI", text="10.10.10.5: stale AI note",
                                        why="from an earlier run", origin="ai")])
        st.close()
        code, out, _ = self.run_cli(["suggest"])
        self.assertEqual(code, 0)
        self.assertNotIn("AI (verify)", out)
        self.assertNotIn("stale AI note", out)

    def test_host_level_rule_not_duplicated_across_ports(self):
        # un DC ha 88 e 389: una regola che vale per l'host (stesso testo) va mostrata UNA volta
        xml = ('<?xml version="1.0"?><nmaprun><host>'
               '<address addr="10.10.10.10" addrtype="ipv4"/>'
               '<os><osmatch name="Windows Server 2019"/></os><ports>'
               '<port portid="88" protocol="tcp"><state state="open"/><service name="kerberos-sec"/></port>'
               '<port portid="389" protocol="tcp"><state state="open"/><service name="ldap"/></port>'
               '</ports></host></nmaprun>')
        f = os.path.join(self.tmp, "dc.xml")
        with open(f, "w") as fh:
            fh.write(xml)
        self.run_cli(["import", "--tool", "nmap", f])
        _, out, _ = self.run_cli(["suggest"])
        self.assertEqual(out.count("[AD-ENUM-001]"), 1)

    def test_suggest_on_empty_state(self):
        code, out, _ = self.run_cli(["suggest"])
        self.assertEqual(code, 0)
        self.assertIn("import", out.lower())


if __name__ == "__main__":
    unittest.main()
