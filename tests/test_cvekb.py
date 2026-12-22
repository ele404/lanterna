"""P4: KB CVE/riferimenti locale (store curato, solo riferimenti, zero payload)."""

import io
import pathlib
import tempfile
import unittest

from lanterna.cli import main
from lanterna.knowledge import cvekb
from lanterna.models import Host, Service
from lanterna.state import State


def _hosts(product, version):
    return [({"id": 1, "ip": "10.0.0.1"},
             [{"id": 10, "port": 80, "product": product, "version": version}])]


class CveKbTests(unittest.TestCase):
    def test_bundled_store_loads(self):
        refs = cvekb.load()
        self.assertGreaterEqual(len(refs), 6)
        # ogni voce ha una fonte http e un id CVE
        for r in refs:
            self.assertTrue(r.cve.startswith("CVE-"))
            self.assertTrue(r.reference.startswith("http"))
            self.assertTrue(r.version_contains)

    def test_match_on_product_and_version(self):
        out = cvekb.match(_hosts("Apache httpd", "2.4.49"))
        ids = [s.rule_id for s in out]
        self.assertIn("CVE-2021-41773", ids)
        s = next(s for s in out if s.rule_id == "CVE-2021-41773")
        self.assertEqual(s.host_id, 1)
        self.assertEqual(s.service_id, 10)
        self.assertIn("Authorized targets only", s.text)

    def test_no_match_on_different_version(self):
        out = cvekb.match(_hosts("Apache httpd", "2.4.52"))
        self.assertEqual(out, [])

    def test_no_match_without_version(self):
        # match solo-prodotto e' troppo rumoroso: niente versione, niente match
        out = cvekb.match(_hosts("Apache httpd", None))
        self.assertEqual(out, [])

    def test_whole_version_only(self):
        self.assertEqual(cvekb.match(_hosts("Exim smtpd", "14.87")), [])
        self.assertEqual(cvekb.match(_hosts("Exim smtpd", "4.870")), [])
        self.assertEqual(cvekb.match(_hosts("ProFTPD", "1.3.5a")), [])   # 1.3.5a ha la correzione
        self.assertEqual(len(cvekb.match(_hosts("OpenSMTPD", "6.6.1p1"))), 1)

    def test_affected_range_and_nmap_product_names(self):
        # nmap riconosce Webmin come "MiniServ 1.910 (Webmin httpd)"
        for product, version, cve in (("MiniServ", "1.910", "CVE-2019-15107"),
                                      ("Exim smtpd", "4.91", "CVE-2019-10149"),
                                      ("Apache httpd", "2.4.49", "CVE-2021-42013")):
            self.assertIn(cve, [s.rule_id for s in cvekb.match(_hosts(product, version))])

    # --- schema severo ---

    def test_forbidden_operational_field_rejected(self):
        d = tempfile.mkdtemp()
        pathlib.Path(d, "bad.yaml").write_text(
            "- cve: CVE-9999-0001\n  product: Foo\n  version_contains: '1.0'\n"
            "  summary: x\n  reference: http://x\n  exploit: 'do bad things'\n"
        )
        with self.assertRaises(cvekb.CveError):
            cvekb.load(d)

    def test_missing_required_field_rejected(self):
        d = tempfile.mkdtemp()
        pathlib.Path(d, "bad.yaml").write_text(
            "- cve: CVE-9999-0002\n  product: Foo\n  version_contains: '1.0'\n  summary: x\n"
        )  # manca 'reference'
        with self.assertRaises(cvekb.CveError):
            cvekb.load(d)

    def test_empty_dir_is_empty(self):
        self.assertEqual(cvekb.load(tempfile.mkdtemp()), [])

    # --- end-to-end via suggest ---

    def test_suggest_surfaces_cve_reference(self):
        db = tempfile.mktemp(suffix=".db")
        st = State(db)
        hid = st.upsert_host(Host(ip="10.10.10.7"))
        st.upsert_service(hid, Service(port=21, proto="tcp", name="ftp",
                                       product="ProFTPD", version="1.3.5"))
        st.close()
        out, err = io.StringIO(), io.StringIO()
        rc = main(["--db", db, "suggest"], out=out, err=err)
        text = out.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("Known CVE references", text)
        self.assertIn("CVE-2015-3306", text)

    def test_suggest_dedups_cve_on_second_run(self):
        db = tempfile.mktemp(suffix=".db")
        st = State(db)
        hid = st.upsert_host(Host(ip="10.10.10.7"))
        st.upsert_service(hid, Service(port=21, proto="tcp", name="ftp",
                                       product="ProFTPD", version="1.3.5"))
        st.close()
        main(["--db", db, "suggest"], out=io.StringIO(), err=io.StringIO())
        st = State(db)
        cve_rows = [r for r in st.suggestions() if r["rule_id"].startswith("CVE-")]
        st.close()
        self.assertEqual(len(cve_rows), 1)  # non si duplica


if __name__ == "__main__":
    unittest.main()
