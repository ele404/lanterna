"""DB, copie grezze e report li legge solo chi li ha creati, con qualunque umask."""

import io
import os
import stat
import tempfile
import unittest
from unittest import mock

from lanterna.cli import main
from lanterna.models import Credential, Suggestion
from lanterna.report import generator
from lanterna.state import State


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@unittest.skipUnless(os.name == "posix", "POSIX permissions")
class PermissionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.db = os.path.join(self.dir, "e.db")

    def with_umask(self, value):
        self.addCleanup(os.umask, os.umask(value))

    def test_new_database_is_private(self):
        for umask in (0o022, 0o000):
            with self.subTest(umask=oct(umask)):
                self.with_umask(umask)
                path = os.path.join(self.dir, f"{umask}.db")
                State(path).close()
                self.assertEqual(mode(path), 0o600)

    def test_existing_open_database_is_tightened_and_kept(self):
        st = State(self.db)
        st.add_credential(Credential(username="bob", secret="finta"))
        st.close()
        os.chmod(self.db, 0o644)
        st = State(self.db)
        self.assertEqual([c["username"] for c in st.credentials()], ["bob"])
        st.close()
        self.assertEqual(mode(self.db), 0o600)

    def test_database_that_cannot_be_protected_is_refused(self):
        State(self.db).close()
        os.chmod(self.db, 0o644)
        with mock.patch("lanterna.state.os.chmod", side_effect=PermissionError(1, "not the owner")):
            err = io.StringIO()
            self.assertEqual(main(["--db", self.db, "show"], out=io.StringIO(), err=err), 2)
        self.assertIn("not the owner", err.getvalue())

    def test_journal_files_are_private_too(self):
        self.with_umask(0)
        for journal, suffix in (("WAL", "-wal"), ("PERSIST", "-journal")):
            with self.subTest(journal=journal):
                path = os.path.join(self.dir, journal + ".db")
                st = State(path)
                st.conn.execute(f"PRAGMA journal_mode={journal}")
                st.add_credential(Credential(username="bob"))
                self.assertEqual(mode(path + suffix), 0o600)
                st.close()

    def test_files_written_by_the_cli(self):
        self.with_umask(0)
        scan, report, csv = (os.path.join(self.dir, n) for n in ("scan.txt", "r.md", "i.csv"))
        with open(scan, "w", encoding="utf-8") as fh:
            fh.write("Nmap scan report for 10.0.0.5\n22/tcp open ssh\n")
        for argv in (["import", "--tool", "paste", scan], ["report", "-o", report], ["export", "-o", csv]):
            self.assertEqual(main(["--db", self.db, *argv], out=io.StringIO(), err=io.StringIO()), 0)
        raw = os.path.join(self.dir, "raw")
        self.assertEqual(mode(raw), 0o700)
        for path in (report, csv, *(os.path.join(raw, n) for n in os.listdir(raw))):
            self.assertEqual(mode(path), 0o600, path)
        self.assertEqual(os.umask(0), 0)   # la umask di chi chiama torna com'era

    def test_command_run_by_the_operator_keeps_their_umask(self):
        self.with_umask(0o022)
        path = os.path.join(self.dir, "mine.txt")
        self.assertEqual(main(["--db", self.db, "run", f"touch '{path}'"], out=io.StringIO(), err=io.StringIO()), 0)
        self.assertEqual(mode(path), 0o644)

    def test_ai_notes_are_replaced_not_piled_up(self):
        st = State(self.db)
        st.add_suggestion(Suggestion(rule_id="R", text="rule", why="w"))
        for text in ("a", "b"):
            st.replace_ai_notes([Suggestion(rule_id="AI", text=text, why="w", origin="ai")])
        self.assertEqual([r["text"] for r in st.suggestions(origin="ai")], ["b"])
        self.assertEqual([r["text"] for r in st.suggestions(origin="rule")], ["rule"])
        st.close()

    def test_stored_secret_never_reaches_the_report(self):
        st = State(self.db)
        st.add_credential(Credential(username="bob", secret="Finta-Password-1", note="n"))
        self.assertNotIn("Finta-Password-1", generator.generate(st))
        st.close()


if __name__ == "__main__":
    unittest.main()
