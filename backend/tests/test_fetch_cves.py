import requests

from agent import vuln_assessment as va


def _vuln(cve_id, score, matches):
    return {"cve": {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": f"{cve_id} description"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score, "baseSeverity": "HIGH"}}]},
        "weaknesses": [],
        "published": "2024-01-01T00:00:00.000",
        "configurations": [{"nodes": [{"cpeMatch": matches}]}],
    }}


OLD_ONLY = {"vulnerable": True, "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
            "versionEndExcluding": "1.20.0"}
COVERS_1_20 = {"vulnerable": True, "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
               "versionStartIncluding": "1.19.0", "versionEndExcluding": "1.21.0"}


def test_versioned_lookup_uses_cpe_name_and_filters(monkeypatch):
    calls = []

    def fake_get(params):
        calls.append(params)
        return {"vulnerabilities": [_vuln("CVE-OLD", 9.8, [OLD_ONLY]),
                                    _vuln("CVE-HIT", 7.5, [COVERS_1_20])]}

    monkeypatch.setattr(va, "_nvd_get", fake_get)
    out = va.fetch_cves({"name": "Nginx", "version": "1.20.1"})

    assert calls[0]["cpeName"] == "cpe:2.3:a:nginx:nginx:1.20.1:*:*:*:*:*:*:*"
    assert "keywordSearch" not in calls[0]
    # CVE-OLD has the higher score but does not affect 1.20.1, so it must be dropped
    assert [c["cve_id"] for c in out] == ["CVE-HIT"]
    assert out[0]["match_status"] == "confirmed"


def test_falls_back_to_virtual_match_when_cpe_name_rejected(monkeypatch):
    calls = []

    def fake_get(params):
        calls.append(params)
        if "cpeName" in params:
            raise requests.HTTPError("404")
        return {"vulnerabilities": [_vuln("CVE-HIT", 7.5, [COVERS_1_20])]}

    monkeypatch.setattr(va, "_nvd_get", fake_get)
    out = va.fetch_cves({"name": "Nginx", "version": "1.20.1"})
    assert calls[1]["virtualMatchString"] == "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"
    assert [c["cve_id"] for c in out] == ["CVE-HIT"]


def test_unknown_version_is_labelled_not_confirmed(monkeypatch):
    monkeypatch.setattr(va, "_nvd_get", lambda p: {"vulnerabilities": [
        _vuln("CVE-A", 5.0, [OLD_ONLY]), _vuln("CVE-B", 8.0, [COVERS_1_20])]})
    out = va.fetch_cves({"name": "Nginx", "version": None})
    assert [c["cve_id"] for c in out] == ["CVE-B", "CVE-A"]          # sorted by CVSS
    assert {c["match_status"] for c in out} == {"version_unknown"}


def test_unknown_technology_returns_error_not_guess(monkeypatch):
    monkeypatch.setattr(va, "_nvd_get", lambda p: (_ for _ in ()).throw(AssertionError("no call")))
    out = va.fetch_cves({"name": "Mystery", "cpe_keyword": "mystery"})
    assert "error" in out[0]
