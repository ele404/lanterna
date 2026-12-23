"""Command & evidence journal (P3).

Registra cosa ha lanciato l'operatore: comando, output, codice d'uscita, ora e
hash. R5 vale: ``run_and_capture`` esegue il comando DELL'OPERATORE sulla sua
macchina e lo registra; non sceglie bersagli e non origina attacchi. E' un
registratore, come ``script(1)``, piu' l'hash per una traccia verificabile.

Questo modulo non conosce SQL (lo stato lo scrive ``state.py``) ne' la CLI:
esegue, cattura, redige e calcola hash. Nient'altro.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from typing import Optional, Tuple


def run_and_capture(command: str, timeout: Optional[int] = None,
                    umask: int = -1) -> Tuple[str, str, int]:
    """Esegue il comando dell'operatore nella shell e cattura stdout, stderr e il
    codice d'uscita. Non solleva: un timeout diventa un codice 124 con una nota.
    umask: quella dell'operatore, perche' i file che crea il SUO comando restino com'erano."""
    try:
        proc = subprocess.run(
            command, shell=True, capture_output=True, text=True, timeout=timeout, umask=umask,
        )
        return proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        return out, err + f"\n[lanterna] comando interrotto dopo {timeout}s", 124


# Pattern di segreti da mascherare in un export/vista redatta. Conservativo:
# meglio mascherare un hex innocuo che far trapelare una password.
_SECRET_PATTERNS = [
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[-_]?key)(\s*[=:]\s*)(\S+)"),
     r"\1\2***"),
    # solo --password esplicito: '-p' da solo e' ambiguo (porte di nmap) e lo evitiamo
    (re.compile(r"(?i)(--password)(\s+)(\S+)"), r"\1\2***"),
    # '-p SEGRETO' solo dopo strumenti in cui -p e' la password (in nmap/ssh e' una porta)
    (re.compile(r"\b((?:crackmapexec|cme|netexec|nxc|evil-winrm|smbmap|hydra|medusa|sshpass)\b"
                r"[^|;&]*?\s-p)(\s*)('[^']*'|\"[^\"]*\"|\S+)"), r"\1\2***"),
    # mysql vuole la password attaccata: -pSEGRETO
    (re.compile(r"\b((?:mysql\w*|mariadb)\b[^|;&]*?\s-p)('[^']*'|\"[^\"]*\"|\S+)"), r"\1***"),
    # smbclient/rpcclient: -U utente%password
    (re.compile(r"(\s-U\s*['\"]?[^\s%'\"]+%)([^\s'\"]+)"), r"\1***"),
    # utente:password@host (URL, impacket)
    (re.compile(r"([\w.\\/-]+:)([^\s:@/]+)(@[\w.\[])"), r"\1***\3"),
    (re.compile(r"(?i)(authorization:\s*bearer\s+)(\S+)"), r"\1***"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "***AWS_KEY***"),
    (re.compile(r"\b[a-fA-F0-9]{32,}\b"), "***HASH***"),
]


def redact_secrets(text: str) -> str:
    """Maschera i segreti piu' comuni. Usato quando il journal viene mostrato o
    esportato con ``--redact``, mai sui dati salvati (quelli restano integri nel
    workspace, protetti dai permessi e git-ignored)."""
    if not text:
        return text
    for pat, repl in _SECRET_PATTERNS:
        text = pat.sub(repl, text)
    return text


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()
