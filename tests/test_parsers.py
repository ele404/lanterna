import pathlib
import unittest

from lanterna.ingest import ffuf, generic, nmap

DATA = pathlib.Path(__file__).parent / "data"


def read(name):
    return (DATA / name).read_text(encoding="utf-8")


class NmapParserTests(unittest.TestCase):
    def setUp(self):
        self.r = nmap.parse(read("sample_nmap.xml"))

    def test_only_up_hosts(self):
        ips = [h.ip for h, _ in self.r.hosts]
        self.assertIn("10.10.10.5", ips)
        self.assertIn("10.10.10.9", ips)
        self.assertNotIn("10.10.10.99", ips)  # era down

    def test_hostname_and_os(self):
        host5 = next(h for h, _ in self.r.hosts if h.ip == "10.10.10.5")
        self.assertEqual(host5.hostname, "dc01.lab.local")
        self.assertEqual(host5.os, "Linux 4.x")  # accuracy piu' alta vince

    def test_only_open_ports(self):
        svcs = {s.port: s for h, ss in self.r.hosts if h.ip == "10.10.10.5" for s in ss}
        self.assertIn(22, svcs)
        self.assertIn(445, svcs)
        self.assertNotIn(8080, svcs)  # era closed

    def test_service_fields(self):
        svcs = {s.port: s for h, ss in self.r.hosts if h.ip == "10.10.10.5" for s in ss}
        self.assertEqual(svcs[22].name, "ssh")
        self.assertEqual(svcs[22].product, "OpenSSH")
        self.assertIn("OpenSSH", svcs[22].banner)

    def test_broken_xml_warns_not_crashes(self):
        r = nmap.parse("<nmaprun><host>")
        self.assertTrue(any("invalid" in w for w in r.warnings))
        self.assertEqual(r.hosts, [])


class FfufParserTests(unittest.TestCase):
    def setUp(self):
        self.r = ffuf.parse(read("sample_ffuf.json"))

    def test_interesting_only(self):
        titles = [f.title for f in self.r.findings]
        self.assertTrue(any("/admin" in t for t in titles))
        self.assertTrue(any("/secret" in t for t in titles))
        self.assertFalse(any("/missing" in t for t in titles))  # 404 scartato

    def test_host_and_service(self):
        self.assertEqual(len(self.r.hosts), 1)
        host, svcs = self.r.hosts[0]
        self.assertEqual(host.ip, "10.10.10.9")
        self.assertEqual(svcs[0].name, "http")
        self.assertEqual(svcs[0].port, 80)

    def test_bad_json_warns(self):
        r = ffuf.parse("{not json")
        self.assertTrue(any("JSON" in w for w in r.warnings))


class GenericParserTests(unittest.TestCase):
    def test_parses_nmap_text(self):
        text = (
            "Starting Nmap 7.94\n"
            "Nmap scan report for dc01 (10.10.10.5)\n"
            "Host is up (0.012s latency).\n"
            "PORT    STATE SERVICE VERSION\n"
            "22/tcp  open  ssh     OpenSSH 8.2p1 Ubuntu\n"
            "445/tcp open  microsoft-ds Samba smbd 4.6.2\n"
        )
        r = generic.parse(text)
        self.assertEqual(len(r.hosts), 1)
        host, svcs = r.hosts[0]
        self.assertEqual(host.ip, "10.10.10.5")
        self.assertEqual(host.hostname, "dc01")
        ports = {s.port for s in svcs}
        self.assertEqual(ports, {22, 445})

    def test_noise_warns(self):
        r = generic.parse("just some random text\nnothing here")
        self.assertTrue(any("no host" in w for w in r.warnings))


if __name__ == "__main__":
    unittest.main()
