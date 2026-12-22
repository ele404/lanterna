"""P5: nuove regole di correlazione (dominio condiviso, account ricorrente)."""

from lanterna.knowledge import correlate


def _host(hid, ip, hostname=None, access=None):
    return {"id": hid, "ip": ip, "hostname": hostname, "access": access}


def _ids(suggestions):
    return {s.rule_id for s in suggestions}


# --- CORR-SHAREDNAME-001: host sotto lo stesso dominio -----------------------

def test_shared_domain_fires_with_two_hosts():
    hosts = [
        _host(1, "10.0.0.1", "dc01.lab.local"),
        _host(2, "10.0.0.2", "web.lab.local"),
    ]
    out = correlate.run(hosts, {}, [], [])
    s = [x for x in out if x.rule_id == "CORR-SHAREDNAME-001"]
    assert len(s) == 1
    assert "lab.local" in s[0].text
    assert "10.0.0.1" in s[0].text and "10.0.0.2" in s[0].text
    assert s[0].why


def test_shared_domain_needs_two_distinct_hosts():
    hosts = [_host(1, "10.0.0.1", "dc01.lab.local")]
    out = correlate.run(hosts, {}, [], [])
    assert "CORR-SHAREDNAME-001" not in _ids(out)


def test_shared_domain_ignores_bare_hostnames():
    # hostname senza punto non ha un suffisso di dominio
    hosts = [_host(1, "10.0.0.1", "server"), _host(2, "10.0.0.2", "box")]
    out = correlate.run(hosts, {}, [], [])
    assert "CORR-SHAREDNAME-001" not in _ids(out)


def test_shared_domain_case_insensitive():
    hosts = [
        _host(1, "10.0.0.1", "DC01.Lab.Local"),
        _host(2, "10.0.0.2", "web.lab.local"),
    ]
    out = correlate.run(hosts, {}, [], [])
    assert "CORR-SHAREDNAME-001" in _ids(out)


def test_different_domains_do_not_group():
    hosts = [
        _host(1, "10.0.0.1", "a.corp.local"),
        _host(2, "10.0.0.2", "b.other.local"),
    ]
    out = correlate.run(hosts, {}, [], [])
    assert "CORR-SHAREDNAME-001" not in _ids(out)


# --- CORR-CREDUSER-001: stesso account su piu' host --------------------------

def test_cred_user_recurs_across_hosts():
    hosts = [_host(1, "10.0.0.1"), _host(2, "10.0.0.2")]
    creds = [
        {"username": "svc_backup", "kind": "password", "host_id": 1},
        {"username": "svc_backup", "kind": "password", "host_id": 2},
    ]
    out = correlate.run(hosts, {}, creds, [])
    s = [x for x in out if x.rule_id == "CORR-CREDUSER-001"]
    assert len(s) == 1
    assert "svc_backup" in s[0].text
    assert s[0].host_id is None


def test_cred_user_single_host_does_not_fire():
    hosts = [_host(1, "10.0.0.1")]
    creds = [{"username": "svc_backup", "kind": "password", "host_id": 1}]
    out = correlate.run(hosts, {}, creds, [])
    assert "CORR-CREDUSER-001" not in _ids(out)


def test_cred_user_same_host_twice_does_not_fire():
    # stesso utente, stesso host (due reperti) non e' "piu' host"
    hosts = [_host(1, "10.0.0.1")]
    creds = [
        {"username": "svc", "kind": "password", "host_id": 1},
        {"username": "svc", "kind": "hash", "host_id": 1},
    ]
    out = correlate.run(hosts, {}, creds, [])
    assert "CORR-CREDUSER-001" not in _ids(out)
