import unittest

from lanterna.knowledge import engine


def host(ip="10.0.0.1", hid=1):
    return {"id": hid, "ip": ip, "hostname": None, "os": None}


def svc(port, name=None, product=None, version=None, sid=1):
    return {"id": sid, "port": port, "proto": "tcp", "name": name,
            "product": product, "version": version}


class MetasploitRuleTests(unittest.TestCase):
    def setUp(self):
        self.rules = engine.load_rules()

    def test_eternalblue_candidate_on_smb(self):
        out = engine.run(self.rules, [(host(), [svc(445, "microsoft-ds")])])
        msf = [s for s in out if s.rule_id == "MSF-SMB-ETERNALBLUE"]
        self.assertTrue(msf)
        self.assertIn("ms17_010", msf[0].text)
        self.assertTrue(msf[0].why)

    def test_eternalblue_is_a_windows_problem(self):
        # sul sample nmap usciva per dc01: Linux con Samba, dove MS17-010 non c'entra
        def fired(product, os_):
            h = dict(host(), os=os_)
            return {s.rule_id for s in engine.run(self.rules, [(h, [svc(445, "microsoft-ds", product)])])}
        for product, os_ in (("Samba smbd", None), ("Samba smbd", "Linux 4.x"), (None, "Linux 4.x")):
            with self.subTest(product=product, os=os_):
                self.assertFalse(fired(product, os_) & {"MSF-SMB-ETERNALBLUE", "SMB-V1-001"})
                self.assertIn("SMB-ENUM-001", fired(product, os_))
        for product, os_ in (("Microsoft Windows 7 - 10 microsoft-ds", "Windows 7"), (None, None)):
            with self.subTest(product=product, os=os_):
                self.assertLessEqual({"MSF-SMB-ETERNALBLUE", "SMB-V1-001"}, fired(product, os_))

    def test_vsftpd_234_matches_exact_version(self):
        out = engine.run(self.rules, [(host(), [svc(21, "ftp", "vsftpd", "2.3.4")])])
        self.assertTrue(any(s.rule_id == "MSF-VSFTPD-234" for s in out))

    def test_vsftpd_303_does_not_match_234(self):
        out = engine.run(self.rules, [(host(), [svc(21, "ftp", "vsftpd", "3.0.3")])])
        self.assertFalse(any(s.rule_id == "MSF-VSFTPD-234" for s in out))

    def test_samba_30_usermap_candidate(self):
        out = engine.run(self.rules, [(host(), [svc(445, "netbios-ssn", "Samba smbd", "3.0.25")])])
        self.assertTrue(any(s.rule_id == "MSF-SAMBA-USERMAP" for s in out))

    def test_msf_suggestions_are_search_not_run(self):
        out = engine.run(self.rules, [(host(), [svc(445, "microsoft-ds")])])
        for s in [x for x in out if x.rule_id.startswith("MSF")]:
            # suggeriamo cosa cercare, non eseguiamo: deve riferirsi a msfconsole/search/use
            self.assertRegex(s.text.lower(), r"msfconsole|search|scanner")


if __name__ == "__main__":
    unittest.main()
