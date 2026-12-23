"""Regole OSCP per servizi finora scoperti (0.17.0). Metodologia e cosa cercare, mai
exploit o payload: ogni regola scatta sulla sua porta, porta un 'why' e delle references,
e resta zitta sulle porte che non la riguardano. BlueKeep, come EternalBlue, solo su Windows.
"""

import unittest

from lanterna.knowledge import engine


def host(ip="10.0.0.1", hid=1, os_=None):
    return {"id": hid, "ip": ip, "hostname": None, "os": os_}


def svc(port, name=None, product=None, version=None):
    return {"id": 1, "port": port, "proto": "tcp", "name": name,
            "product": product, "version": version}


class OscpServiceRuleTests(unittest.TestCase):
    def setUp(self):
        self.rules = engine.load_rules()

    def fired(self, port, os_=None, product=None, name=None):
        out = engine.run(self.rules, [(host(os_=os_), [svc(port, name=name, product=product)])])
        return {s.rule_id for s in out}

    def test_each_service_rule_fires_on_its_port(self):
        cases = {
            53: "DNS-ENUM-001", 161: "SNMP-ENUM-001", 25: "SMTP-ENUM-001",
            2049: "NFS-ENUM-001", 389: "LDAP-ANON-001", 3389: "RDP-ENUM-001",
            1433: "MSSQL-ENUM-001", 5985: "WINRM-ENUM-001",
        }
        for port, rule in cases.items():
            with self.subTest(port=port):
                self.assertIn(rule, self.fired(port))

    def test_bluekeep_is_windows_only(self):
        self.assertIn("RDP-BLUEKEEP-001", self.fired(3389, os_="Windows Server 2008 R2"))
        self.assertIn("RDP-BLUEKEEP-001", self.fired(3389, os_=None))          # os ignoto: resta candidato
        self.assertNotIn("RDP-BLUEKEEP-001", self.fired(3389, os_="Linux 5.4"))  # xrdp su Linux: no
        self.assertIn("RDP-ENUM-001", self.fired(3389, os_="Linux 5.4"))         # l'enum generico resta

    def test_new_rules_carry_why_and_references(self):
        new = {"DNS-ENUM-001", "SNMP-ENUM-001", "SMTP-ENUM-001", "NFS-ENUM-001",
               "LDAP-ANON-001", "RDP-ENUM-001", "RDP-BLUEKEEP-001", "MSSQL-ENUM-001",
               "WINRM-ENUM-001"}
        ports = [25, 53, 161, 389, 1433, 2049, 3389, 5985]
        out = engine.run(self.rules, [(host(os_="Windows"), [svc(p) for p in ports])])
        by_id = {s.rule_id: s for s in out}       # il 'why' sta sul suggerimento emesso
        rules_by_id = {r.id: r for r in self.rules}  # le references stanno sulla regola
        for rid in new:
            with self.subTest(rule=rid):
                self.assertIn(rid, by_id)
                self.assertTrue(by_id[rid].why.strip())
                self.assertTrue(rules_by_id[rid].references)

    def test_no_exploit_or_payload_wording(self):
        # i suggerimenti indicano cosa cercare/verificare, non eseguono exploit
        ports = [25, 53, 161, 389, 636, 1433, 2049, 3389, 5985, 5986]
        out = engine.run(self.rules, [(host(os_="Windows"), [svc(p) for p in ports])])
        new = [s for s in out if s.rule_id in {
            "DNS-ENUM-001", "SNMP-ENUM-001", "SMTP-ENUM-001", "NFS-ENUM-001", "LDAP-ANON-001",
            "RDP-ENUM-001", "RDP-BLUEKEEP-001", "MSSQL-ENUM-001", "WINRM-ENUM-001"}]
        self.assertTrue(new)
        for s in new:
            low = s.text.lower()
            self.assertNotIn("msfvenom", low)
            self.assertNotIn("reverse shell", low)
            self.assertNotIn("payload", low)

    def test_quiet_on_an_unrelated_port(self):
        new = {"DNS-ENUM-001", "SNMP-ENUM-001", "SMTP-ENUM-001", "NFS-ENUM-001",
               "LDAP-ANON-001", "RDP-ENUM-001", "RDP-BLUEKEEP-001", "MSSQL-ENUM-001",
               "WINRM-ENUM-001"}
        self.assertEqual(self.fired(22) & new, set())


if __name__ == "__main__":
    unittest.main()
