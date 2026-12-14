from agent.cpe import (build_cpe, clean_version, cve_affects_version,
                       match_covers_version, vendor_product)


def _cve(*matches):
    return {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": list(matches)}]}]}


def test_build_cpe_with_and_without_version():
    assert build_cpe("nginx", "nginx", "1.25.3") == "cpe:2.3:a:nginx:nginx:1.25.3:*:*:*:*:*:*:*"
    assert build_cpe("nginx", "nginx") == "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"


def test_clean_version_strips_distro_suffix():
    assert clean_version("1.18.0-ubuntu1") == "1.18.0"
    assert clean_version("") is None
    assert clean_version("unknown") is None


def test_vendor_product_uses_nvd_names():
    assert vendor_product({"name": "IIS"}) == ("microsoft", "internet_information_services")
    assert vendor_product({"name": "Foo", "cpe_keyword": "acme foo"}) == ("acme", "foo")
    assert vendor_product({"name": "Foo", "cpe_keyword": "foo"}) is None


def test_range_end_excluding():
    m = {"vulnerable": True, "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "1.1.4", "versionEndExcluding": "1.22.1"}
    assert match_covers_version(m, "nginx", "nginx", "1.20.0")
    assert not match_covers_version(m, "nginx", "nginx", "1.22.1")   # end is excluded
    assert not match_covers_version(m, "nginx", "nginx", "1.25.3")   # newer, not affected
    assert not match_covers_version(m, "nginx", "nginx", "1.0.9")    # older than start


def test_numeric_not_string_comparison():
    m = {"vulnerable": True, "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
         "versionEndIncluding": "8.1.9"}
    # "8.1.10" > "8.1.9" numerically even though it sorts lower as a string
    assert not match_covers_version(m, "php", "php", "8.1.10")
    assert match_covers_version(m, "php", "php", "8.1.9")


def test_exact_version_criteria():
    m = {"vulnerable": True, "criteria": "cpe:2.3:a:jquery:jquery:1.12.4:*:*:*:*:*:*:*"}
    assert match_covers_version(m, "jquery", "jquery", "1.12.4")
    assert not match_covers_version(m, "jquery", "jquery", "3.7.1")


def test_other_product_and_non_vulnerable_entries_ignored():
    other = {"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx_plus:*:*:*:*:*:*:*:*",
             "versionEndExcluding": "99"}
    platform = {"vulnerable": False, "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"}
    assert not cve_affects_version(_cve(other, platform), "nginx", "nginx", "1.20.0")


def test_cve_affects_version_any_node():
    good = {"vulnerable": True, "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
            "versionEndExcluding": "1.21.0"}
    assert cve_affects_version(_cve(good), "nginx", "nginx", "1.20.2")
    assert not cve_affects_version(_cve(good), "nginx", "nginx", "1.21.0")
