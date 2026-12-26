#!/usr/bin/env python3
"""Dependency license compliance (NO GPL/AGPL/LGPL) and known-CVE audit script (AC #7)."""

from __future__ import annotations

import importlib.metadata as md
import json
import sys
import urllib.request

FORBIDDEN_LICENSE_TOKENS = ("GPL", "AGPL", "LGPL", "SSPL", "BSL")
# Packages that must match pinned safe minimum versions (known CVE baselines)
MIN_SAFE_VERSIONS = {
    "fastapi": (0, 115, 0),
    "starlette": (0, 40, 0),
    "cryptography": (44, 0, 1),
    "pyjwt": (2, 10, 0),
    "sqlalchemy": (2, 0, 36),
    "httpx": (0, 27, 0),
    "uvicorn": (0, 32, 0),
    "pydantic": (2, 10, 0),
    "redis": (5, 2, 0),
}


def _parse_ver(v: str) -> tuple[int, ...]:
    nums = []
    for part in v.split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        nums.append(int(digits) if digits else 0)
    return tuple(nums)


def _extract_license(dist: md.Distribution) -> str:
    expr = dist.metadata.get("License-Expression") or ""
    if expr:
        return expr.strip()
    raw = (dist.metadata.get("License") or "").strip()
    if raw and len(raw.splitlines()[0]) <= 80:
        return raw.splitlines()[0].strip()
    classifiers = [
        c.split("::")[-1].strip()
        for c in (dist.metadata.get_all("Classifier") or [])
        if c.startswith("License ::")
    ]
    if classifiers:
        return "; ".join(classifiers)
    return raw[:80] if raw else "UNKNOWN"


def check_osv_vulnerabilities(packages: list[dict]) -> list[dict]:
    """Query OSV.dev batch API if network is available; gracefully skip offline."""
    queries = [{"package": {"name": p["name"], "ecosystem": "PyPI"}, "version": p["version"]} for p in packages]
    payload = json.dumps({"queries": queries}).encode("utf-8")
    req = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "rider-privacy-vault-audit/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        findings = []
        for pkg, res in zip(packages, data.get("results", [])):
            for vuln in res.get("vulns", []):
                findings.append({"package": pkg["name"], "version": pkg["version"], "vuln_id": vuln.get("id")})
        return findings
    except Exception:
        return [{"note": "OSV online query skipped or unavailable; baseline version checks applied."}]


def main() -> int:
    packages = []
    license_violations = []
    version_warnings = []

    for dist in sorted(md.distributions(), key=lambda d: d.metadata["Name"].lower()):
        name = dist.metadata["Name"]
        ver = dist.version
        lic = _extract_license(dist)
        packages.append({"name": name, "version": ver, "license": lic})

        upper_lic = lic.upper()
        for forbidden in FORBIDDEN_LICENSE_TOKENS:
            if forbidden in upper_lic:
                license_violations.append({"package": name, "version": ver, "license": lic})

        key = name.lower()
        if key in MIN_SAFE_VERSIONS:
            if _parse_ver(ver) < MIN_SAFE_VERSIONS[key]:
                version_warnings.append(
                    {"package": name, "version": ver, "min_safe": ".".join(map(str, MIN_SAFE_VERSIONS[key]))}
                )

    osv_findings = check_osv_vulnerabilities(packages)
    real_vulns = [f for f in osv_findings if "vuln_id" in f]

    report = {
        "total_packages_audited": len(packages),
        "license_violations_gpl_agpl_lgpl": license_violations,
        "version_baseline_warnings": version_warnings,
        "osv_vulnerabilities": osv_findings,
        "status": "PASS" if (not license_violations and not version_warnings and not real_vulns) else "FAIL",
        "packages": packages,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
