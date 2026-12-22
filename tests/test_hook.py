"""P8: shell hook e 'suggest --oneline'. L'hook bash e' provato in una bash vera."""

import io
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from lanterna import cli, journal, workspace
from lanterna.models import Credential, Host
from lanterna.state import State

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    rc = cli.main(argv, out=out, err=err)
    return rc, out.getvalue()


class _Home(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        env = mock.patch.dict(os.environ, {"LANTERNA_HOME": str(self.tmp / "home")})
        env.start()
        self.addCleanup(env.stop)

    def commands(self):
        st = State(str(workspace.ws_db(workspace.get_current())))
        rows = [(r["command"], r["exit_code"]) for r in st.journal()]
        st.close()
        return sorted(rows)


class HookTests(_Home):
    @unittest.skipUnless(shutil.which("bash"), "serve bash")
    def test_bash_records_what_was_typed(self):
        # la 0.13 registrava solo "_lanterna_prompt": la prova va fatta in una shell vera
        _run(["workspace", "create", "h"])
        bindir = self.tmp / "bin"
        bindir.mkdir()
        exe = bindir / "lanterna"
        exe.write_text(f'#!/bin/sh\nPYTHONPATH="{ROOT}" exec "{sys.executable}" -m lanterna "$@"\n')
        exe.chmod(0o755)
        env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", HISTCONTROL="ignorespace",
                   HISTFILE=str(self.tmp / "hist"), PS1="$ ", TERM="dumb")
        env.pop("PROMPT_COMMAND", None)
        typed = ('eval "$(lanterna hook bash)"\n'
                 "echo a | cat; echo b\n"
                 "false\n"
                 " echo privato\n"
                 "lanterna workspace list\n"
                 "exit\n")
        subprocess.run(["bash", "--norc", "--noprofile", "-i"], input=typed, text=True, env=env,
                       cwd=self.tmp, capture_output=True, timeout=60)
        self.assertEqual(self.commands(), [("echo a | cat; echo b", 0), ("false", 1)])

    def test_password_is_masked_before_saving(self):
        _run(["workspace", "create", "h"])
        _run(["log", "--hook", "--command", "crackmapexec smb 10.0.0.5 -u bob -p Estate2026"])
        self.assertEqual(self.commands(), [("crackmapexec smb 10.0.0.5 -u bob -p ***", 0)])

    def test_nothing_happens_without_a_workspace(self):
        here = os.getcwd()
        os.chdir(self.tmp)
        self.addCleanup(os.chdir, here)
        self.assertEqual(_run(["log", "--hook", "--command", "ls"]), (0, ""))
        self.assertFalse((self.tmp / "engagement.db").exists())

    def test_snippets(self):
        for sh, marker in (("bash", "PROMPT_COMMAND"), ("zsh", "add-zsh-hook")):
            rc, out = _run(["hook", sh])
            self.assertEqual(rc, 0)
            self.assertIn(marker, out)
            self.assertIn("NEVER executes", out)


class RedactCommandTests(unittest.TestCase):
    def test_password_arguments(self):
        for cmd, secret in (("mysql -u root -pSegreta1 db", "Segreta1"),
                            ("evil-winrm -i 10.0.0.5 -u a -p 'due parole'", "due parole"),
                            ("smbclient //10.0.0.5/c -U bob%Segreta1", "Segreta1"),
                            ("curl http://bob:Segreta1@10.0.0.5/", "Segreta1"),
                            ("secretsdump.py ACME/bob:Segreta1@10.0.0.5", "Segreta1")):
            self.assertNotIn(secret, journal.redact_secrets(cmd), cmd)

    def test_ordinary_commands_are_untouched(self):
        for cmd in ("nmap -p 1-65535 -Pn 10.0.0.5", "nmap -p- 10.0.0.5", "ssh -p 2222 bob@10.0.0.5",
                    "mkdir -p a/b", "curl http://10.0.0.5:8080/a", "scp f bob@10.0.0.5:/tmp"):
            self.assertEqual(journal.redact_secrets(cmd), cmd)


class OnelineTests(_Home):
    def seed(self, creds=False):
        db = str(self.tmp / "e.db")
        st = State(db)
        for i, name in enumerate(("dc01", "web"), start=1):
            hid = st.upsert_host(Host(ip=f"10.0.0.{i}", hostname=f"{name}.lab.local"))
            if creds:
                st.add_credential(Credential(username="svc", kind="password", secret="x"), host_id=hid)
        st.close()
        return db

    def test_one_line_then_silence(self):
        db = self.seed()
        _, out = _run(["--db", db, "suggest", "--oneline"])
        self.assertEqual(len(out.splitlines()), 1)
        self.assertTrue(out.startswith("lanterna: [CORR-SHAREDNAME-001]"))
        self.assertEqual(_run(["--db", db, "suggest", "--oneline"]), (0, ""))

    def test_silent_without_hosts(self):
        self.assertEqual(_run(["--db", str(self.tmp / "v.db"), "suggest", "--oneline"]), (0, ""))

    def test_correlations_first(self):
        _, out = _run(["--db", self.seed(creds=True), "suggest", "--oneline"])
        self.assertTrue(out.startswith("lanterna: [CORR-"))


if __name__ == "__main__":
    unittest.main()
