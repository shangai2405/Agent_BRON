"""
CPE helpers for version-aware CVE matching.

Why this exists: the first version of fetch_cves() sent NVD a keywordSearch on the
product name ("nginx nginx") and kept the first 5 hits. That returns CVEs that
merely mention the product, for any version, so a site running nginx 1.25.3 could
be shown CVEs that only affect nginx 0.7.

Now:
  * if recon found a version, we ask NVD for CVEs whose CPE match criteria cover
    cpe:2.3:a:<vendor>:<product>:<version> (cpeName), and we re-check every CVE's
    configurations locally with cve_affects_version() before keeping it;
  * if recon found no version, we query by vendor/product (virtualMatchString) and
    mark every result "version_unknown", so the report never presents a possible
    match as a confirmed one.
"""
import re

# Display name -> (vendor, product) exactly as NVD's CPE dictionary spells them.
CPE_PRODUCTS = {
    "Apache":    ("apache", "http_server"),
    "Nginx":     ("nginx", "nginx"),
    "IIS":       ("microsoft", "internet_information_services"),
    "PHP":       ("php", "php"),
    "WordPress": ("wordpress", "wordpress"),
    "Drupal":    ("drupal", "drupal"),
    "Django":    ("djangoproject", "django"),
    "Express":   ("expressjs", "express"),
    "jQuery":    ("jquery", "jquery"),
    "Bootstrap": ("getbootstrap", "bootstrap"),
    "OpenSSL":   ("openssl", "openssl"),
}

_VERSION_RE = re.compile(r"^\d+(\.\d+)*")


def vendor_product(tech):
    """Return (vendor, product) for a detected technology, or None if unknown."""
    if tech.get("name") in CPE_PRODUCTS:
        return CPE_PRODUCTS[tech["name"]]
    # Fall back to the legacy "vendor product" keyword if it has exactly two words.
    parts = (tech.get("cpe_keyword") or "").split()
    if len(parts) == 2:
        return parts[0], parts[1]
    return None


def clean_version(version):
    """'1.25.3-ubuntu' -> '1.25.3'; returns None for empty or non-numeric versions."""
    if not version:
        return None
    m = _VERSION_RE.match(str(version).strip())
    return m.group(0) if m else None


def build_cpe(vendor, product, version=None):
    """cpe:2.3:a:<vendor>:<product>:<version or *>:*:*:*:*:*:*:*"""
    return f"cpe:2.3:a:{vendor}:{product}:{version or '*'}:*:*:*:*:*:*:*"


def version_key(version):
    """Comparable key for dotted numeric versions: '1.2.10' > '1.2.9'."""
    return tuple(int(p) for p in re.findall(r"\d+", version or ""))


def _cmp(a, b):
    ka, kb = version_key(a), version_key(b)
    # pad so 1.2 == 1.2.0
    n = max(len(ka), len(kb))
    ka += (0,) * (n - len(ka))
    kb += (0,) * (n - len(kb))
    return (ka > kb) - (ka < kb)


def match_covers_version(match, vendor, product, version):
    """
    Does one NVD cpeMatch entry say vendor:product at `version` is vulnerable?

    Entry shape (NVD CVE API 2.0):
      {"vulnerable": true, "criteria": "cpe:2.3:a:nginx:nginx:*:*:...",
       "versionStartIncluding": "1.1.4", "versionEndExcluding": "1.22.1"}
    """
    if not match.get("vulnerable", False):
        return False
    parts = match.get("criteria", "").split(":")
    if len(parts) < 6 or parts[3] != vendor or parts[4] != product:
        return False

    crit_version = parts[5]
    if crit_version not in ("*", "-", ""):
        return _cmp(crit_version, version) == 0

    has_range = False
    if "versionStartIncluding" in match:
        has_range = True
        if _cmp(version, match["versionStartIncluding"]) < 0:
            return False
    if "versionStartExcluding" in match:
        has_range = True
        if _cmp(version, match["versionStartExcluding"]) <= 0:
            return False
    if "versionEndIncluding" in match:
        has_range = True
        if _cmp(version, match["versionEndIncluding"]) > 0:
            return False
    if "versionEndExcluding" in match:
        has_range = True
        if _cmp(version, match["versionEndExcluding"]) >= 0:
            return False
    # A bare "*" with no range means "all versions".
    return has_range or crit_version == "*"


def cve_affects_version(cve, vendor, product, version):
    """
    True if any vulnerable cpeMatch in the CVE's configurations covers the version.

    Note: AND-nodes ("nginx X running on OS Y") are treated as matching on the
    application part alone, because a passive scan can't see the OS reliably.
    That errs towards reporting, never towards hiding a CVE.
    """
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if match_covers_version(match, vendor, product, version):
                    return True
    return False
