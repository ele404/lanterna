"""Catene AD avanzate (0.18.0): Kerberoasting/AS-REP concreti, delega, ACL, relay NTLM.
Sempre metodologia su lab autorizzati: cosa enumerare o controllare e perche', mai un exploit
o un payload. Il relay, come EternalBlue, vale su Windows, non su Samba o Linux.
"""

import unittest

from lanterna.knowledge import engine


def host(ip="10.10.10.10", hid=1, os_=None):
    return {"id": hid, "ip": ip, "hostname": None, "os": os_}


def svc(port, product=None):
    return {"id": 1, "port": port, "proto": "tcp", "name": None, "product": product, "version": None}


class AdAdvancedRuleTests(unittest.TestCase):
    def setUp(self):
        self.rules = engine.load_rules()

    def fired(self, port, os_=None, product=None):
        out = engine.run(self.rules, [(host(os_=os_), [svc(port, product=product)])])
        return {s.rule_id for s in out}

    def test_delegation_and_acl_fire_on_dc_ports(self):
        for port in (88, 389):
            with self.subTest(port=port):
                ids = self.fired(port)
                self.assertIn("AD-DELEGATION-001", ids)
                self.assertIn("AD-ACL-001", ids)

    def test_relay_is_windows_smb_only(self):
        self.assertIn("AD-RELAY-001", self.fired(445, os_="Windows Server 2019"))
        self.assertIn("AD-RELAY-001", self.fired(445, os_=None))                  # os ignoto: candidato
        self.assertNotIn("AD-RELAY-001", self.fired(445, os_="Linux 5.4"))
        self.assertNotIn("AD-RELAY-001", self.fired(445, product="Samba smbd"))

    def test_kerberoasting_names_concrete_tools(self):
        out = engine.run(self.rules, [(host(), [svc(389)])])
        acct = next(s for s in out if s.rule_id == "AD-ACCOUNTS-001")
        self.assertTrue(any(t in acct.text for t in ("GetUserSPNs", "GetNPUsers", "Rubeus")))

    def test_new_rules_methodology_only(self):
        ids = {"AD-DELEGATION-001", "AD-ACL-001", "AD-RELAY-001"}
        out = engine.run(self.rules, [(host(os_="Windows"), [svc(p) for p in (88, 389, 445)])])
        new = [s for s in out if s.rule_id in ids]
        self.assertEqual({s.rule_id for s in new}, ids)
        for s in new:
            low = s.text.lower()
            self.assertTrue(any(w in low for w in ("enumerate", "map", "check")))
            for bad in ("msfvenom", "reverse shell", "payload"):
                self.assertNotIn(bad, low)

    def test_adcs_fires_on_dc_ports(self):
        for port in (88, 389):
            with self.subTest(port=port):
                self.assertIn("ADCS-ESC-001", self.fired(port))

    def test_zerologon_is_a_windows_dc_only(self):
        self.assertIn("AD-ZEROLOGON-001", self.fired(88, os_="Windows Server 2019"))
        self.assertIn("AD-ZEROLOGON-001", self.fired(88, os_=None))          # os ignoto: candidato
        self.assertNotIn("AD-ZEROLOGON-001", self.fired(88, os_="Linux 5.4"))
        self.assertNotIn("AD-ZEROLOGON-001", self.fired(445, os_="Windows Server 2019"))  # non un DC

    def test_zerologon_warns_and_points_only_to_a_checker(self):
        out = engine.run(self.rules, [(host(os_="Windows"), [svc(88)])])
        z = next(s for s in out if s.rule_id == "AD-ZEROLOGON-001")
        low = z.text.lower()
        self.assertIn("checker", low)              # indica lo strumento di verifica
        self.assertIn("destructive", low)          # avvisa che l'exploit e' distruttivo
        for bad in ("msfvenom", "reverse shell", "payload"):
            self.assertNotIn(bad, low)

    def test_new_rules_methodology_and_refs(self):
        ids = {"ADCS-ESC-001", "AD-ZEROLOGON-001"}
        out = engine.run(self.rules, [(host(os_="Windows"), [svc(88), svc(389)])])
        by_id = {s.rule_id: s for s in out}
        rules_by_id = {r.id: r for r in self.rules}
        for rid in ids:
            with self.subTest(rule=rid):
                self.assertIn(rid, by_id)
                self.assertTrue(by_id[rid].why.strip())
                self.assertTrue(rules_by_id[rid].references)

    def test_quiet_on_an_unrelated_port(self):
        self.assertEqual(self.fired(80) & {"AD-DELEGATION-001", "AD-ACL-001", "AD-RELAY-001", "ADCS-ESC-001", "AD-ZEROLOGON-001"}, set())


if __name__ == "__main__":
    unittest.main()
