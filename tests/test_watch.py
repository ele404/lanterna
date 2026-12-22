"""Watch mode (P7): rilevamento del tool, scansione dei file nuovi, e un giro di
tick che importa e produce suggerimenti. Niente loop infiniti: si prova _watch_tick."""

import io
import os
import tempfile
import unittest

from lanterna import watch
from lanterna.cli import _watch_tick
from lanterna.state import State

_NMAP = (
    '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
    '<address addr="10.10.10.5" addrtype="ipv4"/><ports>'
    '<port protocol="tcp" portid="445"><state state="open"/>'
    '<service name="microsoft-ds"/></port></ports></host></nmaprun>'
)


class DetectToolTests(unittest.TestCase):
    def test_by_extension_and_content(self):
        self.assertEqual(watch.detect_tool("scan.xml", "<nmaprun>"), "nmap")
        self.assertEqual(watch.detect_tool("noext", "<?xml version='1.0'?><nmaprun>"), "nmap")
        self.assertEqual(watch.detect_tool("web.json", "{}"), "ffuf")
        self.assertEqual(watch.detect_tool("x", '{"results": []}'), "ffuf")
        self.assertEqual(watch.detect_tool("o.txt", "Nmap scan report for 10.0.0.1"), "paste")
        self.assertIsNone(watch.detect_tool("notes.md", "just some prose"))


class ScanNewTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.seen = {}

    def test_new_then_unchanged_then_changed(self):
        p = os.path.join(self.d, "a.xml")
        with open(p, "w") as fh:
            fh.write("<nmaprun/>")
        self.assertEqual(len(watch.scan_new(self.d, self.seen)), 1)   # nuovo
        self.assertEqual(len(watch.scan_new(self.d, self.seen)), 0)   # invariato
        with open(p, "a") as fh:
            fh.write("<!-- more -->")
        os.utime(p, (os.stat(p).st_mtime + 2, os.stat(p).st_mtime + 2))
        self.assertEqual(len(watch.scan_new(self.d, self.seen)), 1)   # cambiato

    def test_hidden_files_ignored(self):
        with open(os.path.join(self.d, ".hidden"), "w") as fh:
            fh.write("x")
        self.assertEqual(watch.scan_new(self.d, self.seen), [])


class WatchTickTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.watchdir = os.path.join(self.tmp, "out")
        os.makedirs(self.watchdir)
        self.db = os.path.join(self.tmp, "e.db")

    def test_tick_imports_and_suggests(self):
        state = State(self.db)
        seen = {}
        out, err = io.StringIO(), io.StringIO()
        # niente ancora
        self.assertEqual(_watch_tick(state, self.watchdir, seen, None, None, out, err), (0, 0))
        # arriva un output nmap
        with open(os.path.join(self.watchdir, "scan.xml"), "w") as fh:
            fh.write(_NMAP)
        n_files, n_new = _watch_tick(state, self.watchdir, seen, None, None, out, err)
        self.assertEqual(n_files, 1)
        self.assertGreater(n_new, 0)                 # SMB fa scattare dei suggerimenti
        self.assertEqual(len(state.hosts()), 1)
        # secondo giro senza novita'
        self.assertEqual(_watch_tick(state, self.watchdir, seen, None, None, out, err), (0, 0))
        state.close()


if __name__ == "__main__":
    unittest.main()
