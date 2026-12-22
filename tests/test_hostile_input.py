"""Input ostili e malformati: un singolo elemento sporco non deve far perdere
tutto il resto. Ogni test fallisce con il vecchio codice (abort/crash) e passa
con i guard aggiunti."""

import unittest

from lanterna.ingest import ffuf, nmap
from lanterna.report import generator
from lanterna.state import State


class NmapHostileTests(unittest.TestCase):
    def test_portid_non_numerico_salta_solo_quella_porta(self):
        xml = (
            '<nmaprun><host><status state="up"/>'
            '<address addr="10.0.0.1" addrtype="ipv4"/><ports>'
            '<port protocol="tcp" portid="abc"><state state="open"/>'
            '<service name="x"/></port>'
            '<port protocol="tcp" portid="80"><state state="open"/>'
            '<service name="http"/></port>'
            '</ports></host></nmaprun>'
        )
        res = nmap.parse(xml)
        self.assertEqual(len(res.hosts), 1)
        _, svcs = res.hosts[0]
        self.assertEqual([s.port for s in svcs], [80])  # la 80 sopravvive
        self.assertTrue(any("portid" in w for w in res.warnings))

    def test_entity_expansion_rifiutata(self):
        xml = (
            '<?xml version="1.0"?><!DOCTYPE lolz ['
            '<!ENTITY a "AAAAAAAAAA">'
            '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>'
            '<nmaprun><host><status state="up"/>'
            '<address addr="10.0.0.1" addrtype="ipv4"/></host></nmaprun>'
        )
        res = nmap.parse(xml)
        self.assertEqual(res.hosts, [])
        self.assertTrue(any("entity" in w.lower() for w in res.warnings))

    def test_doctype_nmap_normale_accettato(self):
        # nmap VERO include <!DOCTYPE nmaprun> senza entita': deve passare
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE nmaprun>'
            '<nmaprun><host><status state="up"/>'
            '<address addr="10.0.0.1" addrtype="ipv4"/><ports>'
            '<port protocol="tcp" portid="22"><state state="open"/>'
            '<service name="ssh"/></port></ports></host></nmaprun>'
        )
        res = nmap.parse(xml)
        self.assertEqual(len(res.hosts), 1)


class FfufHostileTests(unittest.TestCase):
    def test_url_porta_fuori_range_salta_solo_quello(self):
        raw = (
            '{"results":['
            '{"status":200,"url":"http://10.0.0.9:99999/x","length":1},'
            '{"status":200,"url":"http://10.0.0.9/ok","length":2}]}'
        )
        res = ffuf.parse(raw)
        titles = [f.title for f in res.findings]
        self.assertTrue(any("/ok" in t for t in titles))       # il buono c'e'
        self.assertFalse(any("/x" in t for t in titles))       # il rotto no
        self.assertTrue(any("invalid URL" in w for w in res.warnings))


class ReportHostileTests(unittest.TestCase):
    def test_finding_multiriga_non_spezza_elenco(self):
        st = State(":memory:")
        hid = st.upsert_host(__import__("lanterna.models", fromlist=["Host"]).Host(ip="10.0.0.2"))
        from lanterna.models import Finding
        st.add_finding(Finding(severity="info", title="riga1\nriga2",
                               description="desc1\ndesc2"), host_id=hid)
        md = generator.generate(st)
        st.close()
        # il titolo del finding resta su una sola riga di elenco
        self.assertIn("riga1 riga2", md)
        self.assertNotIn("riga1\nriga2", md)


if __name__ == "__main__":
    unittest.main()
