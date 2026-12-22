"""P8: shell hook (snippet) e modalita' 'suggest --oneline' usata dall'hook."""

import io
import tempfile

from lanterna import cli
from lanterna.models import Credential, Host
from lanterna.state import State


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    rc = cli.main(argv, out=out, err=err)
    return rc, out.getvalue(), err.getvalue()


# --- hook snippet ------------------------------------------------------------

def test_hook_zsh_snippet():
    rc, out, _ = _run(["hook", "zsh"])
    assert rc == 0
    assert "add-zsh-hook" in out
    assert "preexec" in out and "precmd" in out
    assert "lanterna log" in out
    assert "suggest --oneline" in out
    assert "NEVER executes" in out  # promemoria di sicurezza


def test_hook_bash_snippet():
    rc, out, _ = _run(["hook", "bash"])
    assert rc == 0
    assert "_lanterna_prompt" in out
    assert "PROMPT_COMMAND" in out
    assert "lanterna log" in out
    assert "suggest --oneline" in out
    assert "NEVER executes" in out


def test_hook_snippet_has_no_target_commands():
    # l'hook non deve contenere nulla che agisca su un bersaglio (solo log + suggest)
    _, out, _ = _run(["hook", "bash"])
    for forbidden in ("nmap", "curl", "nc ", "msfconsole", "hydra"):
        assert forbidden not in out


# --- suggest --oneline -------------------------------------------------------

def _seed_two_domain_hosts():
    db = tempfile.mktemp(suffix=".db")
    st = State(db)
    st.upsert_host(Host(ip="10.0.0.1", hostname="dc01.lab.local"))
    st.upsert_host(Host(ip="10.0.0.2", hostname="web.lab.local"))
    st.close()
    return db


def test_oneline_prints_single_line_for_new_suggestion():
    db = _seed_two_domain_hosts()
    rc, out, _ = _run(["--db", db, "suggest", "--oneline"])
    assert rc == 0
    lines = [ln for ln in out.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert lines[0].startswith("lanterna: [")
    # la correlazione di dominio ha priorita' nell'hook
    assert "CORR-SHAREDNAME-001" in lines[0]


def test_oneline_silent_when_nothing_new():
    db = _seed_two_domain_hosts()
    _run(["--db", db, "suggest", "--oneline"])         # prima volta: crea i suggerimenti
    rc, out, _ = _run(["--db", db, "suggest", "--oneline"])  # seconda: nulla di nuovo
    assert rc == 0
    assert out.strip() == ""


def test_oneline_silent_when_no_hosts():
    db = tempfile.mktemp(suffix=".db")
    State(db).close()
    rc, out, _ = _run(["--db", db, "suggest", "--oneline"])
    assert rc == 0
    assert out.strip() == ""


def test_oneline_prefers_correlation_over_service_rule():
    # con credenziali su piu' host la correlazione resta la riga scelta
    db = tempfile.mktemp(suffix=".db")
    st = State(db)
    i1 = st.upsert_host(Host(ip="10.0.0.1", hostname="dc01.lab.local"))
    i2 = st.upsert_host(Host(ip="10.0.0.2", hostname="web.lab.local"))
    st.add_credential(Credential(username="svc", kind="password", secret="x"), host_id=i1)
    st.add_credential(Credential(username="svc", kind="password", secret="y"), host_id=i2)
    st.close()
    rc, out, _ = _run(["--db", db, "suggest", "--oneline"])
    assert rc == 0
    assert out.strip().startswith("lanterna: [CORR-")
