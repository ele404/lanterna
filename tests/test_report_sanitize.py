"""P8: export sanitizzato del report. I casi _leaks_ sono quelli che la 0.13 sbagliava."""

import os
import tempfile
import unittest

from lanterna.models import Credential, Finding, Host, Service, Suggestion
from lanterna.report import generator
from lanterna.state import State


class SanitizedReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.st = State(os.path.join(self.tmp.name, "t.db"))
        self.h1 = self.st.upsert_host(Host(ip="10.10.10.5", hostname="dc01.acme.local"))
        self.h2 = self.st.upsert_host(Host(ip="10.10.10.40", hostname="WEB2.acme.local"))
        self.st.upsert_service(self.h1, Service(port=445, name="smb", version="Samba 4.10.2.1"))
        self.st.add_scope("allow", "10.10.10.0/24")
        self.st.add_scope("deny", "10.10.10.1/32")

    def tearDown(self):
        self.st.close()
        self.tmp.cleanup()

    def finding(self, description, title="Weak password"):
        self.st.add_finding(Finding(severity="high", title=title, description=description,
                                    confidence="verified"), host_id=self.h1)

    def report(self, sanitize=True):
        return generator.generate(self.st, sanitize=sanitize)

    def test_hosts_become_labels_everywhere(self):
        self.finding("seen on DC01.ACME.LOCAL, dc01, 10.10.10.40 and web2.acme.local",
                     title="SMB signing off on 10.10.10.5")
        md = self.report()
        self.assertIn("seen on host-1, host-1, host-2 and host-2", md)
        self.assertIn("SMB signing off on host-1", md)
        self.assertNotIn("10.10.10.", md)
        self.assertNotIn("acme", md.lower())

    def test_leaks_stored_password_and_account(self):
        self.st.add_credential(Credential(username="m.rossi", secret="Estate2026!",
                                          kind="password"), host_id=self.h1)
        self.finding("ACME\\m.rossi logs in with Estate2026! (mail m.rossi@acme.local)")
        md = self.report()
        for leaked in ("rossi", "Estate2026", "ACME"):
            self.assertNotIn(leaked, md)
        self.assertIn("domain-1\\user-1 logs in with *** (mail [email])", md)

    def test_leaks_address_that_contains_a_known_one(self):
        self.finding("also 10.10.10.50, 172.16.5.9, 172.16.5.0/24, fe80::1 and 00:0c:29:aa:bb:cc")
        self.assertIn("also [ip], [ip], [subnet], [ip] and [mac]", self.report())

    def test_leaks_domain_in_suggestions(self):
        self.st.add_suggestion(Suggestion(rule_id="CORR-X", why="same domain",
                                          text="Hosts share the domain 'acme.local'; see mail.acme.local"))
        md = self.report()
        self.assertIn("share the domain 'domain-1'; see [host].domain-1", md)

    def test_leaks_enumerated_names(self):
        self.finding("NetBIOS domain/workgroup reported as CONTOSO.", title="SMB domain/workgroup: CONTOSO")
        self.finding("Accounts visible via SMB: g.verdi, guest (+3 more).", title="SMB user enumeration")
        self.finding("Accessible shares: Paghe-Rossi.", title="SMB shares visible: 1")
        self.finding("then g.verdi opened a session", title="Session")
        md = self.report()
        for leaked in ("CONTOSO", "verdi", "Paghe"):
            self.assertNotIn(leaked, md)

    def test_inline_secrets(self):
        self.finding("token=hunter2SECRET and AKIA" + "IOSFODNN7EXAMPLE")
        md = self.report()
        self.assertNotIn("hunter2SECRET", md)
        self.assertNotIn("AKIA", md)

    def test_versions_and_generic_accounts_stay_readable(self):
        self.st.add_credential(Credential(username="admin", kind="password"), host_id=self.h1)
        self.finding("local admin on Apache 2.4.49, see https://nvd.nist.gov/vuln/detail/CVE-2021-41773")
        md = self.report()
        self.assertIn("Samba 4.10.2.1", md)
        self.assertIn("local admin on Apache 2.4.49, see https://nvd.nist.gov/vuln", md)

    def test_scope_shows_counts_only(self):
        self.assertIn("1 allow rule(s), 1 deny rule(s) (ranges redacted)", self.report())

    def test_labels_follow_numeric_ip_order(self):
        self.assertLess(self.report().index("## host-1"), self.report().index("## host-2"))
        self.st.upsert_host(Host(ip="10.10.10.200"))
        self.assertIn("## host-3", self.report())   # .200 dopo .40, non prima

    def test_normal_report_is_untouched(self):
        self.finding("seen on dc01.acme.local")
        md = self.report(sanitize=False)
        for kept in ("10.10.10.5", "seen on dc01.acme.local", "10.10.10.0/24"):
            self.assertIn(kept, md)
        self.assertNotIn("SANITIZED", md)

    def test_no_scope_and_no_data(self):
        with tempfile.TemporaryDirectory() as d:
            st = State(os.path.join(d, "e.db"))
            self.assertIn("No scope recorded", generator.generate(st, sanitize=True))
            st.close()


if __name__ == "__main__":
    unittest.main()
