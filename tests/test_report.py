import os
import tempfile
import unittest

from lanterna.models import Finding, Host, Service, Suggestion
from lanterna.report import generator
from lanterna.state import State


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state = State(os.path.join(self.tmp, "t.db"))
        hid = self.state.upsert_host(Host(ip="10.10.10.5", hostname="dc01", os="Linux 4.x"))
        self.state.upsert_service(hid, Service(port=445, name="smb", version="Samba 4.6.2"))
        self.state.add_finding(Finding(severity="high", title="SMBv1 enabled",
                                       description="legacy protocol"), host_id=hid)
        self.state.add_suggestion(Suggestion(rule_id="SMB-ENUM-001", text="enum4linux -a 10.10.10.5",
                                             why="broad enum", host_id=hid))

    def tearDown(self):
        self.state.close()

    def test_report_has_key_content(self):
        md = generator.generate(self.state)
        self.assertIn("# Engagement report (DRAFT)", md)
        self.assertIn("10.10.10.5", md)
        self.assertIn("dc01", md)
        self.assertIn("445", md)
        self.assertIn("SMBv1 enabled", md)
        self.assertIn("enum4linux", md)
        self.assertIn("Authorized engagements only", md)

    def test_table_pipes_are_escaped(self):
        hid = self.state.upsert_host(Host(ip="10.0.0.2"))
        self.state.upsert_service(hid, Service(port=80, name="http", version="a|b weird"))
        md = generator.generate(self.state)
        self.assertIn("a\\|b weird", md)  # la pipe non rompe la tabella

    def test_can_exclude_suggestions(self):
        md = generator.generate(self.state, include_suggestions=False)
        self.assertNotIn("Suggested next steps", md)


if __name__ == "__main__":
    unittest.main()
