"""Command & evidence journal (P3): cattura, hash, import automatico, redazione.
R5: 'run' esegue il comando dell'operatore e lo registra; i test usano comandi
innocui (echo/printf/sh)."""

import io
import os
import tempfile
import unittest

from lanterna import journal
from lanterna.cli import main
from lanterna.state import State


class RedactTests(unittest.TestCase):
    def test_masks_common_secrets(self):
        self.assertIn("***", journal.redact_secrets("password=hunter2"))
        self.assertIn("***", journal.redact_secrets("token: abc123xyz"))
        self.assertIn("***AWS_KEY***", journal.redact_secrets("AKIAIOSFODNN7EXAMPLE here"))
        self.assertIn("***HASH***", journal.redact_secrets("aad3b435b51404eeaad3b435b51404ee"))

    def test_does_not_mask_nmap_port_flag(self):
        # il flag porte di nmap non e' una password
        self.assertEqual(journal.redact_secrets("nmap -p 445 10.0.0.1"), "nmap -p 445 10.0.0.1")


class RunCaptureTests(unittest.TestCase):
    def test_captures_stdout_and_exit(self):
        out, err, code = journal.run_and_capture("echo lanterna-test")
        self.assertIn("lanterna-test", out)
        self.assertEqual(code, 0)

    def test_nonzero_exit_recorded(self):
        _, _, code = journal.run_and_capture("sh -c 'exit 3'")
        self.assertEqual(code, 3)


class JournalCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "e.db")

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        rc = main(["--db", self.db] + argv, out=out, err=err)
        return rc, out.getvalue(), err.getvalue()

    def test_run_records_entry_and_capture_file(self):
        rc, out, _ = self._run(["run", "echo hello-world"])
        self.assertEqual(rc, 0)
        self.assertIn("[exit 0]", out)
        st = State(self.db)
        rows = st.journal()
        st.close()
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["sha256"])
        self.assertTrue(os.path.exists(rows[0]["stdout_path"]))

    def test_run_failing_command_is_recorded(self):
        rc, out, _ = self._run(["run", "sh -c 'exit 3'"])
        self.assertEqual(rc, 0)          # il comando fallisce, ma 'run' no
        self.assertIn("[exit 3]", out)
        st = State(self.db)
        self.assertEqual(st.journal()[0]["exit_code"], 3)
        st.close()

    def test_run_with_tool_auto_imports(self):
        cmd = "printf 'Nmap scan report for 10.0.0.1\\n80/tcp open http\\n'"
        rc, out, _ = self._run(["run", cmd, "--tool", "paste"])
        self.assertEqual(rc, 0)
        self.assertIn("imported (paste)", out)
        st = State(self.db)
        self.assertEqual(len(st.hosts()), 1)
        st.close()

    def test_log_records_without_executing(self):
        out, err = io.StringIO(), io.StringIO()
        import sys
        saved = sys.stdin
        sys.stdin = io.StringIO("Nmap scan report for 10.0.0.2\n22/tcp open ssh\n")
        try:
            rc = main(["--db", self.db, "log", "--command", "nmap (run on the jump box)",
                       "--tool", "paste", "--stdin"], out=out, err=err)
        finally:
            sys.stdin = saved
        self.assertEqual(rc, 0)
        st = State(self.db)
        self.assertEqual(len(st.journal()), 1)
        self.assertEqual(len(st.hosts()), 1)       # l'output incollato e' stato importato
        st.close()

    def test_journal_search_and_redact(self):
        self._run(["run", "echo password=hunter2"])
        self._run(["run", "echo somethingelse"])
        _, out, _ = self._run(["journal", "--query", "password"])
        self.assertIn("password", out)
        self.assertNotIn("somethingelse", out)     # il filtro esclude l'altro
        _, out_r, _ = self._run(["journal", "--query", "password", "--redact"])
        self.assertIn("***", out_r)                # segreto mascherato nella vista


if __name__ == "__main__":
    unittest.main()
