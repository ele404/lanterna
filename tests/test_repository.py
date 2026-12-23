"""
Controlli sul repository, non sul programma: .gitignore deve restare coerente (LANT-03).

Un risultato d'ingaggio non deve mai finire in un commit con "git add .", e i file del
progetto devono restare tracciabili. Usano git in una cartella temporanea; se git non c'e'
(immagini slim di Python) vengono saltati, e in CI li esegue il job di lint.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# nomi inventati: conta solo se git li aggiungerebbe. Includono i file laterali SQLite
# (-wal, -shm, -journal, .sqlite) e percorsi annidati, che e' cio' che mancava.
PRIVATE = [
    "engagement.db",
    "acme.db",
    "acme.db-journal",
    "acme.db-wal",
    "acme.db-shm",
    "acme.sqlite3",
    "report.md",
    "report-acme.md",
    "share.md",
    "share-acme.md",
    "inventory.csv",
    "raw/abc.xml",
    "journal/2026.log",
    "loot/hash.txt",
    "evidence.json",
    "scan.xml",
    "web.json",
    "config.toml",
]
LEGITIMATE = [
    "tests/data/sample_ffuf.json",
    "tests/data/sample_nmap.xml",
    "tests/data/sample_nuclei.jsonl",
    "tests/data/sample_enum4linux.txt",
    "config.example.toml",
    "docs/how-it-works.md",
    "lanterna/knowledge/rules/smb.yaml",
]


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class GitignoreTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name) / "repo"
        self.repo.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(HOME=temporary.name, XDG_CONFIG_HOME=temporary.name, GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "-q")
        shutil.copy(ROOT / ".gitignore", self.repo)

    def git(self, *args, cwd=None):
        return subprocess.run(["git", *args], cwd=cwd or self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout

    def committable(self, names):
        for name in names:
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x", encoding="utf-8")
        listed = self.git("ls-files", "--others", "--exclude-standard").splitlines()
        return sorted(set(listed) - {".gitignore"})

    def test_results_are_ignored_in_any_folder(self):
        names = [folder + name for name in PRIVATE for folder in ("", "clients/acme/", "work/")]
        names.append("private/anything.txt")
        self.assertEqual(self.committable(names), [])

    def test_project_files_are_not_ignored(self):
        self.assertEqual(self.committable(LEGITIMATE), sorted(LEGITIMATE))

    def test_every_file_of_this_repository_can_be_committed(self):
        if not (ROOT / ".git").exists():
            self.skipTest("not a git checkout")
        tracked = subprocess.run(["git", "-c", f"safe.directory={ROOT}", "ls-files"], cwd=ROOT, check=True,
                                 capture_output=True, text=True).stdout.splitlines()
        expected = sorted(set(tracked) - {".gitignore"})
        self.assertEqual(self.committable(expected), expected)


if __name__ == "__main__":
    unittest.main()
