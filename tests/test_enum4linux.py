"""P2: parser enum4linux (output testuale SMB/AD), piu' import via CLI."""

import io
import pathlib
import tempfile
import unittest

from lanterna.cli import main
from lanterna.ingest import enum4linux, get_parser
from lanterna.state import State

DATA = pathlib.Path(__file__).parent / "data"


class Enum4linuxTests(unittest.TestCase):
    def setUp(self):
        self.res = enum4linux.parse((DATA / "sample_enum4linux.txt").read_text())

    def test_host_os_and_smb_service(self):
        self.assertEqual(len(self.res.hosts), 1)
        host, svcs = self.res.hosts[0]
        self.assertEqual(host.ip, "10.10.10.5")
        self.assertIn("Windows Server 2016", host.os or "")
        self.assertTrue(any(s.port == 445 and s.name == "smb" for s in svcs))

    def test_null_session_finding(self):
        nulls = [f for f in self.res.findings if "null" in f.title.lower()]
        self.assertEqual(len(nulls), 1)
        self.assertEqual(nulls[0].severity, "medium")
        self.assertEqual(nulls[0].host_ip, "10.10.10.5")

    def test_domain_finding(self):
        dom = [f for f in self.res.findings if f.title.startswith("SMB domain/workgroup")]
        self.assertEqual(len(dom), 1)
        self.assertIn("ACME", dom[0].title)

    def test_users_deduped_and_counted(self):
        users = [f for f in self.res.findings if "user enumeration" in f.title]
        self.assertEqual(len(users), 1)
        # svc_backup compare due volte nell'output: deve contare una volta sola
        self.assertIn("4 account", users[0].title)
        self.assertIn("svc_backup", users[0].description)
        self.assertIn("j.doe", users[0].description)
        self.assertEqual(users[0].description.count("svc_backup"), 1)

    def test_shares_only_mapping_ok(self):
        shares = [f for f in self.res.findings if f.title.startswith("SMB shares visible")]
        self.assertEqual(len(shares), 1)
        self.assertIn("backups", shares[0].description)
        self.assertIn("IPC$", shares[0].description)
        # ADMIN$ era Mapping: DENIED -> non deve comparire
        self.assertNotIn("ADMIN$", shares[0].description)

    def test_registered_in_parsers(self):
        self.assertIs(get_parser("enum4linux"), enum4linux.parse)

    # --- input ostile / casi limite ---

    def test_empty_input_warns(self):
        res = enum4linux.parse("")
        self.assertEqual(res.hosts, [])
        self.assertTrue(res.warnings)

    def test_no_ip_warns_and_imports_nothing(self):
        res = enum4linux.parse("some unrelated text\nwith no target at all\n")
        self.assertEqual(res.hosts, [])
        self.assertTrue(any("no target IP" in w for w in res.warnings))

    def test_nothing_recognized_warns(self):
        # c'e' un IP ma nessun fatto utile
        res = enum4linux.parse("Target ........... 10.0.0.9\n(nothing else useful)\n")
        self.assertEqual(res.hosts, [])
        self.assertTrue(any("nothing recognized" in w for w in res.warnings))

    def test_import_via_cli(self):
        db = tempfile.mktemp(suffix=".db")
        out, err = io.StringIO(), io.StringIO()
        rc = main(["--db", db, "import", "--tool", "enum4linux",
                   str(DATA / "sample_enum4linux.txt")], out=out, err=err)
        self.assertEqual(rc, 0)
        st = State(db)
        hosts = st.hosts()
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]["ip"], "10.10.10.5")
        self.assertTrue(len(st.findings()) >= 3)
        st.close()


if __name__ == "__main__":
    unittest.main()
