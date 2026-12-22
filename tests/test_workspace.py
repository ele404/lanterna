"""Workspace (P1): un ingaggio = una cartella con il suo DB. Isolamento, puntatore
al corrente, validazione dei nomi, e routing del DB dalla CLI."""

import io
import os
import shutil
import tempfile
import unittest

from lanterna import workspace
from lanterna.cli import main
from lanterna.state import State

_XML = (
    '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
    '<address addr="10.10.10.5" addrtype="ipv4"/><ports>'
    '<port protocol="tcp" portid="445"><state state="open"/>'
    '<service name="microsoft-ds"/></port></ports></host></nmaprun>'
)


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        self._old = os.environ.get("LANTERNA_HOME")
        os.environ["LANTERNA_HOME"] = self.home

    def tearDown(self):
        if self._old is None:
            os.environ.pop("LANTERNA_HOME", None)
        else:
            os.environ["LANTERNA_HOME"] = self._old
        shutil.rmtree(self.home, ignore_errors=True)

    def test_create_selects_and_locates(self):
        db = workspace.create("acme-ext")
        self.assertTrue(workspace.exists("acme-ext"))
        self.assertEqual(workspace.get_current(), "acme-ext")
        self.assertTrue(str(db).startswith(self.home))

    def test_use_switches_current(self):
        workspace.create("a")
        workspace.create("b")
        self.assertEqual(workspace.get_current(), "b")
        workspace.set_current("a")
        self.assertEqual(workspace.get_current(), "a")
        self.assertEqual(workspace.list_names(), ["a", "b"])

    def test_purge_removes_and_clears_current(self):
        workspace.create("gone")
        workspace.purge("gone")
        self.assertFalse(workspace.exists("gone"))
        self.assertIsNone(workspace.get_current())

    def test_current_pointer_to_missing_is_ignored(self):
        workspace.create("x")
        shutil.rmtree(workspace.ws_dir("x"))
        self.assertIsNone(workspace.get_current())  # non indica un workspace sparito

    def test_invalid_names_rejected(self):
        for bad in ("", "..", "a/b", "with space", "-leading", "x" * 65):
            with self.assertRaises(workspace.WorkspaceError):
                workspace.validate_name(bad)

    # --- routing del DB dalla CLI ----------------------------------------

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        rc = main(argv, out=out, err=err)
        return rc, out.getvalue(), err.getvalue()

    def test_cli_import_without_db_lands_in_current_workspace(self):
        self.assertEqual(self._run(["workspace", "create", "job1"])[0], 0)
        xml = os.path.join(self.home, "scan.xml")
        with open(xml, "w", encoding="utf-8") as fh:
            fh.write(_XML)
        rc, out, err = self._run(["import", "--tool", "nmap", xml])  # NESSUN --db
        self.assertEqual(rc, 0, err)
        # i dati sono finiti nel DB del workspace corrente
        st = State(str(workspace.ws_db("job1")))
        self.assertEqual(len(st.hosts()), 1)
        st.close()

    def test_cli_purge_requires_yes(self):
        self._run(["workspace", "create", "job2"])
        self.assertEqual(self._run(["workspace", "purge", "job2"])[0], 2)      # senza --yes
        self.assertTrue(workspace.exists("job2"))
        self.assertEqual(self._run(["workspace", "purge", "job2", "--yes"])[0], 0)
        self.assertFalse(workspace.exists("job2"))

    def test_cli_create_requires_name(self):
        self.assertEqual(self._run(["workspace", "create"])[0], 2)


if __name__ == "__main__":
    unittest.main()
