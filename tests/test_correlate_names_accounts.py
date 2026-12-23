"""P10: due correlazioni che prima trovava solo il modello (0.16.0).

- CORR-ACCT-001: account enumerati su un host, da provare sulle superfici di login degli altri.
- CORR-NAME-001: un nome che si ripete tra host diversi (una share e un percorso web omonimi).

Le regole leggono i fatti strutturati dai finding prodotti dai nostri parser (lo stesso
formato su cui si appoggia gia' report/sanitize.py). Restano deterministiche e spiegabili.
"""

import unittest

from lanterna.knowledge import correlate


def host(ip, hid):
    return {"id": hid, "ip": ip, "hostname": None, "os": None, "access": "none"}


def svc(port):
    return {"port": port, "name": None, "product": None, "version": None}


def accounts_finding(hid, names):
    return {"host_id": hid, "source": "enum4linux",
            "title": f"SMB user enumeration: {len(names)} account(s)",
            "description": f"Accounts visible via SMB: {', '.join(names)}.", "evidence": None}


def shares_finding(hid, names):
    return {"host_id": hid, "source": "enum4linux",
            "title": f"SMB shares visible: {len(names)}",
            "description": f"Accessible shares: {', '.join(names)}.", "evidence": None}


def path_finding(hid, path, ip, status=200):
    return {"host_id": hid, "source": "ffuf", "evidence": f"http://{ip}{path}",
            "title": f"Web path {path} ({status}) on {ip}:80", "description": ""}


def ids(out, rule):
    return [s for s in out if s.rule_id == rule]


class AccountsCorrelationTests(unittest.TestCase):
    def test_enumerated_accounts_suggested_on_another_hosts_auth(self):
        hosts = [host("10.0.0.5", 1), host("10.0.0.9", 2)]
        svcs = {1: [svc(445)], 2: [svc(21)]}  # .9 ha FTP, che autentica
        finds = [accounts_finding(1, ["administrator", "guest", "j.doe", "svc_backup"])]
        got = ids(correlate.run(hosts, svcs, [], [], finds), "CORR-ACCT-001")
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].host_id, 2)                 # il bersaglio e' l'ALTRO host
        self.assertIn("j.doe", got[0].text)
        self.assertIn("svc_backup", got[0].text)
        self.assertNotIn("administrator", got[0].text)      # i generici non sono il segnale
        self.assertNotIn("guest", got[0].text)
        self.assertIn("FTP", got[0].text)
        self.assertTrue(got[0].why)

    def test_not_suggested_on_the_origin_host(self):
        # solo .5 ha account; .5 ha SMB (autentica) ma gli account vengono da li': niente auto-rimando
        hosts = [host("10.0.0.5", 1)]
        finds = [accounts_finding(1, ["j.doe", "svc_backup"])]
        self.assertEqual(ids(correlate.run(hosts, {1: [svc(445)]}, [], [], finds), "CORR-ACCT-001"), [])

    def test_web_login_page_is_an_auth_surface(self):
        # .9 non ha porte di login, ma espone /admin: superficie di autenticazione lo stesso
        hosts = [host("10.0.0.5", 1), host("10.0.0.9", 2)]
        svcs = {1: [svc(445)], 2: [svc(80)]}
        finds = [accounts_finding(1, ["svc_backup"]), path_finding(2, "/admin", "10.0.0.9")]
        got = ids(correlate.run(hosts, svcs, [], [], finds), "CORR-ACCT-001")
        self.assertEqual(len(got), 1)
        self.assertIn("/admin", got[0].text)

    def test_only_generic_accounts_do_not_fire(self):
        hosts = [host("10.0.0.5", 1), host("10.0.0.9", 2)]
        finds = [accounts_finding(1, ["administrator", "guest", "root"])]
        self.assertEqual(ids(correlate.run(hosts, {1: [svc(445)], 2: [svc(21)]}, [], [], finds),
                             "CORR-ACCT-001"), [])


class NameEchoCorrelationTests(unittest.TestCase):
    def test_share_echoes_web_path_on_another_host(self):
        hosts = [host("10.0.0.5", 1), host("10.0.0.9", 2)]
        finds = [shares_finding(1, ["IPC$", "backups"]), path_finding(2, "/backup", "10.0.0.9", 301)]
        got = ids(correlate.run(hosts, {1: [svc(445)], 2: [svc(80)]}, [], [], finds), "CORR-NAME-001")
        self.assertEqual(len(got), 1)
        self.assertIn("backups", got[0].text)
        self.assertIn("backup", got[0].text)
        self.assertIn("10.0.0.5", got[0].text)
        self.assertIn("10.0.0.9", got[0].text)
        self.assertTrue(got[0].why)

    def test_same_host_is_not_an_echo(self):
        hosts = [host("10.0.0.5", 1)]
        finds = [shares_finding(1, ["backups"]), path_finding(1, "/backup", "10.0.0.5")]
        self.assertEqual(ids(correlate.run(hosts, {1: [svc(445)]}, [], [], finds), "CORR-NAME-001"), [])

    def test_two_web_paths_without_a_share_do_not_echo(self):
        # senza una share (un deposito di file) un /admin su due web e' solo rumore
        hosts = [host("10.0.0.5", 1), host("10.0.0.9", 2)]
        finds = [path_finding(1, "/admin", "10.0.0.5"), path_finding(2, "/admin", "10.0.0.9")]
        self.assertEqual(ids(correlate.run(hosts, {1: [svc(80)], 2: [svc(80)]}, [], [], finds),
                             "CORR-NAME-001"), [])


if __name__ == "__main__":
    unittest.main()
