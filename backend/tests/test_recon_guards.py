import requests

from agent import recon


def test_private_and_metadata_addresses_are_not_public():
    for ip in ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1"]:
        assert not recon._is_public_ip(ip), ip
    assert recon._is_public_ip("93.184.215.14")


def test_run_recon_refuses_internal_targets(monkeypatch):
    monkeypatch.delenv("ALLOW_PRIVATE_TARGETS", raising=False)
    monkeypatch.setattr(recon.socket, "getaddrinfo",
                        lambda host, port: [(None, None, None, None, ("169.254.169.254", 0))])

    def no_http(*a, **k):
        raise AssertionError("must not fetch an internal address")

    monkeypatch.setattr(recon.requests, "get", no_http)
    out = recon.run_recon("http://metadata.internal/latest/meta-data/")
    assert out["blocked"] is True
    assert out["detected_technologies"] == []


def test_tls_failure_is_retried_and_reported(monkeypatch):
    calls = []

    class Resp:
        status_code = 200

    def fake_get(url, verify=True, **kwargs):
        calls.append(verify)
        if verify:
            raise requests.exceptions.SSLError("certificate verify failed")
        return Resp()

    monkeypatch.setattr(recon.requests, "get", fake_get)
    state = {"verify_failed": False}
    recon._http_get("https://self-signed.example", state, timeout=1)
    assert calls == [True, False]
    assert state["verify_failed"] is True


def test_valid_tls_is_not_retried(monkeypatch):
    calls = []
    monkeypatch.setattr(recon.requests, "get", lambda url, verify=True, **k: calls.append(verify) or object())
    state = {"verify_failed": False}
    recon._http_get("https://example.com", state, timeout=1)
    assert calls == [True] and state["verify_failed"] is False
