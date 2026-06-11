import json

import pytest

import subscope as ss


# --- normalise -------------------------------------------------------------

def test_normalise_lowercases_and_strips_dot():
    assert ss.normalise("WWW.Example.COM.", "example.com") == "www.example.com"


def test_normalise_strips_wildcard():
    assert ss.normalise("*.api.example.com", "example.com") == "api.example.com"


def test_normalise_accepts_bare_domain():
    assert ss.normalise("example.com", "example.com") == "example.com"


def test_normalise_rejects_other_domain():
    assert ss.normalise("evil.com", "example.com") is None


def test_normalise_rejects_suffix_trick():
    # notexample.com must not count as a subdomain of example.com
    assert ss.normalise("notexample.com", "example.com") is None


def test_normalise_rejects_invalid_hostname():
    assert ss.normalise("bad_.-.example.com", "example.com") is None


# --- HOST_RE ---------------------------------------------------------------

@pytest.mark.parametrize("name,ok", [
    ("a.example.com", True),
    ("deep.sub.example.com", True),
    ("example..com", False),
    ("-bad.example.com", False),
])
def test_host_re(name, ok):
    assert bool(ss.HOST_RE.match(name)) is ok


# --- run_source ------------------------------------------------------------

def test_run_source_collects_and_filters(monkeypatch):
    def fake(domain, timeout):
        yield "A.Example.com"          # normalises
        yield "elsewhere.net"          # dropped: other domain
        yield "a.example.com"          # duplicate after lowercasing

    monkeypatch.setitem(ss.SOURCES, "fake", fake)
    key, names, err, _secs = ss.run_source("fake", "example.com", 1.0, retries=0)
    assert key == "fake" and err is None
    assert names == {"a.example.com"}


def test_run_source_reports_errors(monkeypatch):
    def boom(domain, timeout):
        raise RuntimeError("rate limited")
        yield  # pragma: no cover

    monkeypatch.setitem(ss.SOURCES, "boom", boom)
    key, names, err, _secs = ss.run_source("boom", "example.com", 1.0, retries=0)
    assert names == set() and "rate limited" in err


# --- src_otx parsing (offline) ---------------------------------------------

def test_src_otx_yields_hostnames(monkeypatch):
    payload = {"passive_dns": [
        {"hostname": "a.example.com"},
        {"hostname": "b.example.com"},
        {"address": "1.2.3.4"},  # no hostname -> skipped
    ]}
    monkeypatch.setattr(ss, "fetch", lambda url, timeout: json.dumps(payload))
    assert list(ss.src_otx("example.com", 1.0)) == ["a.example.com", "b.example.com"]
