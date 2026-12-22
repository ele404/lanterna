import os
import tempfile
import unittest

from lanterna.models import Credential, Finding, Host, Service, Suggestion
from lanterna.state import State


class StateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "t.db")
        self.state = State(self.db)

    def tearDown(self):
        self.state.close()

    def test_roundtrip_host_and_service(self):
        hid = self.state.upsert_host(Host(ip="10.10.10.5", hostname="dc01"))
        sid = self.state.upsert_service(hid, Service(port=445, name="smb", product="Samba"))
        hosts = self.state.hosts()
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]["ip"], "10.10.10.5")
        self.assertEqual(hosts[0]["hostname"], "dc01")
        svcs = self.state.services(hid)
        self.assertEqual(len(svcs), 1)
        self.assertEqual(svcs[0]["port"], 445)
        self.assertEqual(svcs[0]["id"], sid)

    def test_host_upsert_is_idempotent_and_merges(self):
        hid1 = self.state.upsert_host(Host(ip="10.0.0.1"))
        hid2 = self.state.upsert_host(Host(ip="10.0.0.1", os="Linux"))
        self.assertEqual(hid1, hid2)
        self.assertEqual(len(self.state.hosts()), 1)
        self.assertEqual(self.state.hosts()[0]["os"], "Linux")

    def test_service_upsert_does_not_wipe_existing_fields(self):
        hid = self.state.upsert_host(Host(ip="10.0.0.1"))
        self.state.upsert_service(hid, Service(port=22, name="ssh", version="OpenSSH 8.2"))
        # un secondo import senza version non deve cancellare la version nota
        self.state.upsert_service(hid, Service(port=22, name="ssh"))
        svc = self.state.services(hid)[0]
        self.assertEqual(svc["version"], "OpenSSH 8.2")

    def test_findings_dedupe_by_title(self):
        hid = self.state.upsert_host(Host(ip="10.0.0.1"))
        f = Finding(severity="medium", title="SMBv1 enabled")
        self.state.add_finding(f, host_id=hid)
        self.state.add_finding(f, host_id=hid)
        self.assertEqual(len(self.state.findings(hid)), 1)

    def test_suggestions_dedupe_and_report_new(self):
        hid = self.state.upsert_host(Host(ip="10.0.0.1"))
        s = Suggestion(rule_id="R1", text="do x", why="because", host_id=hid)
        self.assertTrue(self.state.add_suggestion(s))
        self.assertFalse(self.state.add_suggestion(s))
        self.assertEqual(len(self.state.suggestions()), 1)

    def test_credentials_store_and_read(self):
        hid = self.state.upsert_host(Host(ip="10.0.0.1"))
        self.state.add_credential(Credential(username="admin", kind="password",
                                             note="found in config"), host_id=hid)
        creds = self.state.credentials()
        self.assertEqual(len(creds), 1)
        self.assertEqual(creds[0]["username"], "admin")

    def test_schema_survives_reopen(self):
        hid = self.state.upsert_host(Host(ip="10.0.0.9"))
        self.state.close()
        again = State(self.db)
        self.assertEqual(again.hosts()[0]["id"], hid)
        again.close()


if __name__ == "__main__":
    unittest.main()
