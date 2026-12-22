"""Regole Active Directory (metodologia OSCP): scattano sulle porte LDAP/Kerberos,
portano un 'why' e un riferimento, e restano suggerimenti (nessun payload)."""

import unittest

from lanterna.knowledge import engine


def host(ip="10.10.10.10", hid=1):
    return {"id": hid, "ip": ip, "hostname": None, "os": None}


def svc(port, sid=1):
    return {"id": sid, "port": port, "proto": "tcp", "name": None,
            "product": None, "version": None}


class ActiveDirectoryRuleTests(unittest.TestCase):
    def setUp(self):
        self.rules = engine.load_rules()

    def test_ldap_triggers_ad_enum(self):
        out = engine.run(self.rules, [(host(), [svc(389)])])
        ids = {s.rule_id for s in out}
        self.assertIn("AD-ENUM-001", ids)
        self.assertIn("AD-ACCOUNTS-001", ids)

    def test_kerberos_port_triggers(self):
        out = engine.run(self.rules, [(host(), [svc(88)])])
        self.assertTrue(any(s.rule_id == "AD-ENUM-001" for s in out))

    def test_non_ad_port_does_not_trigger(self):
        out = engine.run(self.rules, [(host(), [svc(80)])])
        self.assertFalse(any(s.rule_id.startswith("AD-") for s in out))

    def test_ad_rules_have_why_and_reference(self):
        ad = [r for r in self.rules if r.id.startswith("AD-")]
        self.assertTrue(ad)
        for r in ad:
            for entry in r.suggest:
                self.assertTrue(entry["why"])
            self.assertTrue(r.references)

    def test_ad_rules_are_methodology_not_payloads(self):
        # i suggerimenti devono parlare di enumerare/mappare/controllare, non lanciare
        out = engine.run(self.rules, [(host(), [svc(389)])])
        for s in [x for x in out if x.rule_id.startswith("AD-")]:
            low = s.text.lower()
            self.assertTrue(any(w in low for w in ("enumerate", "map", "check")))


if __name__ == "__main__":
    unittest.main()
