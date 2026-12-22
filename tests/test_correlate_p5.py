"""P5: dominio condiviso e account ricorrente."""

import unittest

from lanterna.knowledge import correlate


def _host(hid, hostname=None):
    return {"id": hid, "ip": f"10.0.0.{hid}", "hostname": hostname, "access": None}


def _cred(user, host_id, kind="password"):
    return {"username": user, "kind": kind, "host_id": host_id}


def _fired(rule, hosts, creds=()):
    return [s for s in correlate.run(hosts, {}, list(creds), []) if s.rule_id == rule]


class SharedDomainTests(unittest.TestCase):
    RULE = "CORR-SHAREDNAME-001"

    def test_two_hosts_same_domain(self):
        s, = _fired(self.RULE, [_host(1, "DC01.Lab.Local"), _host(2, "web.lab.local")])
        for part in ("lab.local", "10.0.0.1", "10.0.0.2"):
            self.assertIn(part, s.text)
        self.assertTrue(s.why)

    def test_silent_cases(self):
        for names in (["dc01.lab.local"], ["server", "box"], ["a.corp.local", "b.other.local"],
                      ["acme.com", "example.com"]):     # '.com' in comune non vuol dire nulla
            hosts = [_host(i, n) for i, n in enumerate(names, start=1)]
            self.assertEqual(_fired(self.RULE, hosts), [], names)


class RecurringAccountTests(unittest.TestCase):
    RULE = "CORR-CREDUSER-001"

    def test_same_user_on_two_hosts(self):
        s, = _fired(self.RULE, [_host(1), _host(2)], [_cred("svc_backup", 1), _cred("svc_backup", 2)])
        self.assertIn("svc_backup", s.text)
        self.assertIsNone(s.host_id)

    def test_same_host_twice_is_not_recurring(self):
        self.assertEqual(_fired(self.RULE, [_host(1)], [_cred("svc", 1), _cred("svc", 1, "hash")]), [])


if __name__ == "__main__":
    unittest.main()
