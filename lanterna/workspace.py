"""Workspace: un ingaggio = una cartella con il suo DB e i suoi grezzi.

Scelta di design (P0 del BLUEPRINT): un DB per workspace, non una tabella unica.
Isola ogni ingaggio e rende banale il purge (R8/R10): cancellare la cartella
elimina tutto. Nessun dato di un cliente finisce nel DB di un altro.

Questo modulo non conosce SQL: gestisce solo cartelle, il puntatore al workspace
corrente e la validazione dei nomi. ``state.State`` crea il DB all'apertura.
"""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path
from typing import List, Optional

# nome sicuro: niente '/', niente '..', niente spazi; evita traversal e nomi strani
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_MAX_NAME = 64


class WorkspaceError(ValueError):
    """Nome non valido o workspace inesistente: si fallisce chiaro."""


def base_dir() -> Path:
    """Radice dei dati locali. Override con LANTERNA_HOME (utile anche nei test)."""
    env = os.environ.get("LANTERNA_HOME")
    if env:
        return Path(env)
    return Path.home() / ".local" / "share" / "lanterna"


def _workspaces_root() -> Path:
    return base_dir() / "workspaces"


def _current_file() -> Path:
    return base_dir() / "current"


def validate_name(name: str) -> str:
    if not name or len(name) > _MAX_NAME or name in (".", "..") or not _NAME_RE.match(name):
        raise WorkspaceError(
            f"invalid workspace name '{name}': use letters, digits, '.', '_' or '-' "
            f"(max {_MAX_NAME} chars, must start alphanumeric)"
        )
    return name


def ws_dir(name: str) -> Path:
    return _workspaces_root() / validate_name(name)


def ws_db(name: str) -> Path:
    return ws_dir(name) / "engagement.db"


def exists(name: str) -> bool:
    return ws_dir(name).is_dir()


def create(name: str) -> Path:
    """Crea la cartella del workspace (se non c'e') e lo rende corrente. Torna il
    percorso del DB. Non crea il DB: lo fa State() alla prima apertura."""
    d = ws_dir(name)
    d.mkdir(parents=True, exist_ok=True)
    d.chmod(0o700)  # credenziali e output del cliente: solo il proprietario
    set_current(name)
    return ws_db(name)


def list_names() -> List[str]:
    root = _workspaces_root()
    if not root.is_dir():
        return []
    return sorted(p.name for p in root.iterdir() if p.is_dir())


def get_current() -> Optional[str]:
    f = _current_file()
    if not f.is_file():
        return None
    name = f.read_text(encoding="utf-8").strip()
    # un puntatore che indica un workspace sparito non vale
    if name and exists(name):
        return name
    return None


def set_current(name: str) -> None:
    validate_name(name)
    base_dir().mkdir(parents=True, exist_ok=True)
    _current_file().write_text(name, encoding="utf-8")


def purge(name: str) -> None:
    """Elimina del tutto un workspace (cartella, DB, grezzi). Se era il corrente,
    azzera il puntatore."""
    validate_name(name)
    d = ws_dir(name)
    if not d.is_dir():
        raise WorkspaceError(f"workspace '{name}' does not exist")
    shutil.rmtree(d)
    if get_current_raw() == name:
        _current_file().unlink(missing_ok=True)


def get_current_raw() -> Optional[str]:
    """Il contenuto del puntatore senza controllare che il workspace esista
    (serve a purge per decidere se azzerarlo)."""
    f = _current_file()
    return f.read_text(encoding="utf-8").strip() if f.is_file() else None
