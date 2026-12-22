import unittest

from lanterna.knowledge import correlate


def host(ip, hid, access="none"):
    return {"id": hid, "ip": ip, "access": access}


def svc(port, sid):
    return {"id": sid, "port": port}


class CorrelateTests(unittest.TestCase):
    def test_credential_reuse_suggested_on_other_hosts(self):
        hosts = [host("10.0.0.1", 1), host("10.0.0.2", 2)]
        svcs = {1: [svc(22, 1)], 2: [svc(445, 2)]}
        creds = [{"username": "admin", "kind": "password", "host_id": 1}]
        out = correlate.run(hosts, svcs, creds, [])
        reuse = [s for s in out if s.rule_id == "CORR-REUSE-001"]
        # non va suggerito sull'host di origine (1), ma sull'altro (2)
        self.assertTrue(any(s.host_id == 2 for s in reuse))
        self.assertFalse(any(s.host_id == 1 for s in reuse))
        self.assertIn("admin", reuse[0].text)

    def test_no_reuse_without_credentials(self):
        hosts = [host("10.0.0.1", 1)]
        out = correlate.run(hosts, {1: [svc(22, 1)]}, [], [])
        self.assertEqual([s for s in out if s.rule_id == "CORR-REUSE-001"], [])

    def test_pass_the_hash_on_smb_or_winrm(self):
        hosts = [host("10.0.0.1", 1), host("10.0.0.2", 2)]
        svcs = {1: [svc(80, 1)], 2: [svc(445, 2)]}
        creds = [{"username": "u", "kind": "hash", "host_id": 9}]
        out = correlate.run(hosts, svcs, creds, [])
        pth = [s for s in out if s.rule_id == "CORR-PTH-001"]
        self.assertTrue(any(s.host_id == 2 for s in pth))      # ha SMB
        self.assertFalse(any(s.host_id == 1 for s in pth))     # solo http
        self.assertIn("pass-the-hash", pth[0].text)

    def test_pivot_on_recorded_network(self):
        hosts = [host("10.0.0.1", 1, access="foothold")]
        nets = [{"id": 1, "host_id": 1, "cidr": "10.10.20.0/24", "host_ip": "10.0.0.1"}]
        out = correlate.run(hosts, {1: []}, [], nets)
        pivot = [s for s in out if s.rule_id == "CORR-PIVOT-001"]
        self.assertTrue(pivot)
        self.assertIn("10.10.20.0/24", pivot[0].text)

    def test_pivot_reminder_on_owned_host_without_network(self):
        hosts = [host("10.0.0.1", 1, access="foothold"), host("10.0.0.2", 2, access="none")]
        out = correlate.run(hosts, {1: [], 2: []}, [], [])
        rem = [s for s in out if s.rule_id == "CORR-PIVOT-002"]
        self.assertTrue(any(s.host_id == 1 for s in rem))   # posseduto, nessuna rete nota
        self.assertFalse(any(s.host_id == 2 for s in rem))  # non posseduto

    def test_same_build_across_distant_hosts(self):
        # due host che "sembrano slegati" ma hanno lo stesso identico build
        hosts = [host("10.10.1.5", 1), host("10.20.9.9", 2)]
        svcs = {
            1: [{"id": 1, "port": 445, "product": "Samba smbd", "version": "3.0.25"}],
            2: [{"id": 2, "port": 445, "product": "Samba smbd", "version": "3.0.25"}],
        }
        out = correlate.run(hosts, svcs, [], [])
        same = [s for s in out if s.rule_id == "CORR-SAMEBUILD-001"]
        self.assertTrue(same)
        self.assertIn("10.10.1.5", same[0].text)
        self.assertIn("10.20.9.9", same[0].text)

    def test_same_build_needs_two_hosts(self):
        hosts = [host("10.10.1.5", 1)]
        svcs = {1: [{"id": 1, "port": 445, "product": "Samba", "version": "3.0.25"}]}
        out = correlate.run(hosts, svcs, [], [])
        self.assertFalse([s for s in out if s.rule_id == "CORR-SAMEBUILD-001"])

    def test_every_correlation_has_why(self):
        hosts = [host("10.0.0.1", 1, access="root")]
        creds = [{"username": "a", "kind": "hash", "host_id": 2}]
        out = correlate.run(hosts, {1: [svc(445, 1)]}, creds, [])
        self.assertTrue(out)
        self.assertTrue(all(s.why for s in out))


if __name__ == "__main__":
    unittest.main()
