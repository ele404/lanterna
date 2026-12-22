"""P8: export sanitizzato del report (segreti rimossi, host anonimizzati)."""

import tempfile

from lanterna.models import Finding, Host, Service
from lanterna.report import generator
from lanterna.state import State


def _state():
    db = tempfile.mktemp(suffix=".db")
    st = State(db)
    h1 = st.upsert_host(Host(ip="10.10.10.5", hostname="dc01.lab.local"))
    st.upsert_host(Host(ip="10.10.10.9", hostname="web.lab.local"))
    st.upsert_service(h1, Service(port=445, proto="tcp", name="microsoft-ds",
                                  version="Samba 4.10"))
    st.add_finding(
        Finding(severity="high", title="Leaked token on 10.10.10.5",
                description="Found token=hunter2SECRET and key AKIA1234567890ABCDEF "
                            "on dc01.lab.local", confidence="verified"),
        host_id=h1,
    )
    st.add_scope("allow", "10.10.10.0/24")
    st.add_scope("deny", "10.10.10.1/32")
    return st


def test_sanitized_removes_ips_hostnames_and_secrets():
    st = _state()
    text = generator.generate(st, sanitize=True)
    st.close()
    # nessun identificatore host reale
    assert "10.10.10.5" not in text
    assert "10.10.10.9" not in text
    assert "dc01.lab.local" not in text
    assert "web.lab.local" not in text
    # etichette neutre presenti
    assert "host-1" in text and "host-2" in text
    # nessun segreto memorizzato
    assert "hunter2SECRET" not in text
    assert "AKIA1234567890ABCDEF" not in text
    # avviso e confidenza presenti
    assert "SANITIZED" in text
    assert "confidence:" in text


def test_sanitized_scope_section_redacts_ranges():
    st = _state()
    text = generator.generate(st, sanitize=True)
    st.close()
    assert "Authorized scope" in text
    assert "redacted" in text
    assert "10.10.10.0/24" not in text  # il range non compare in chiaro


def test_unsanitized_keeps_real_values():
    st = _state()
    text = generator.generate(st, sanitize=False)
    st.close()
    assert "10.10.10.5" in text
    assert "dc01.lab.local" in text
    assert "10.10.10.0/24" in text          # scope in chiaro
    assert "Authorized scope" in text
    assert "SANITIZED" not in text


def test_label_is_stable_by_ip_order():
    # host-1 deve essere il primo IP in ordine, a prescindere dall'ordine d'inserimento
    st = _state()
    text = generator.generate(st, sanitize=True)
    st.close()
    i1 = text.index("host-1")
    i2 = text.index("host-2")
    assert i1 < i2  # 10.10.10.5 (host-1) prima di 10.10.10.9 (host-2)


def test_no_scope_recorded_note():
    db = tempfile.mktemp(suffix=".db")
    st = State(db)
    st.upsert_host(Host(ip="10.0.0.1"))
    text = generator.generate(st, sanitize=True)
    st.close()
    assert "No scope recorded" in text
