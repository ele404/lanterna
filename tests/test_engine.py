import pathlib
import tempfile
import unittest

from lanterna.knowledge import engine


def host(ip, os=None, hid=1):
    return {"id": hid, "ip": ip, "hostname": None, "os": os}


def svc(port, name=None, version=None, sid=1):
    return {"id": sid, "port": port, "proto": "tcp", "name": name, "version": version}


class EngineLoadTests(unittest.TestCase):
    def test_builtin_rules_load_and_are_unique(self):
        rules = engine.load_rules()
        self.assertTrue(len(rules) >= 5)
        ids = [r.id for r in rules]
        self.assertEqual(len(ids), len(set(ids)))

    def test_malformed_rule_raises(self):
        d = tempfile.mkdtemp()
        pathlib.Path(d, "bad.yaml").write_text("- id: X\n  when: {}\n  suggest: []\n")
        with self.assertRaises(engine.RuleError):
            engine.load_rules(d)

    def test_duplicate_id_raises(self):
        d = tempfile.mkdtemp()
        pathlib.Path(d, "a.yaml").write_text(
            "- id: DUP\n  when: {service.port: 1}\n  suggest: [{text: t, why: w}]\n"
            "- id: DUP\n  when: {service.port: 2}\n  suggest: [{text: t, why: w}]\n"
        )
        with self.assertRaises(engine.RuleError):
            engine.load_rules(d)


class EngineMatchTests(unittest.TestCase):
    def setUp(self):
        self.rules = engine.load_rules()

    def test_smb_rule_fires_on_445_and_139(self):
        for port in (445, 139):
            out = engine.run(self.rules, [(host("10.0.0.1"), [svc(port, "microsoft-ds")])])
            self.assertTrue(any(s.rule_id == "SMB-ENUM-001" for s in out),
                            f"SMB rule should fire on {port}")

    def test_no_rule_on_random_port(self):
        out = engine.run(self.rules, [(host("10.0.0.1"), [svc(12345, "weird")])])
        self.assertEqual([s for s in out if s.service_id], [])

    def test_placeholder_is_rendered(self):
        out = engine.run(self.rules, [(host("10.9.9.9"), [svc(21, "ftp")])])
        ftp = [s for s in out if s.rule_id == "FTP-ANON-001"]
        self.assertTrue(ftp)
        self.assertTrue(any("10.9.9.9" in s.text for s in ftp))
        self.assertFalse(any("{host.ip}" in s.text for s in ftp))

    def test_host_scope_rule_fires_once_per_host(self):
        out = engine.run(self.rules, [(host("10.0.0.1", os="Linux 4.x"),
                                       [svc(22, "ssh", sid=1), svc(80, "http", sid=2)])])
        linux = [s for s in out if s.rule_id == "HOST-LINUX-001"]
        self.assertEqual(len(linux), 1)  # una volta, non una per servizio
        self.assertIsNone(linux[0].service_id)

    def test_every_suggestion_has_why(self):
        out = engine.run(self.rules, [(host("10.0.0.1", os="Linux"),
                                       [svc(445), svc(80), svc(21), svc(22)])])
        self.assertTrue(out)
        self.assertTrue(all(s.why for s in out))
        self.assertTrue(all(s.origin == "rule" for s in out))


if __name__ == "__main__":
    unittest.main()
