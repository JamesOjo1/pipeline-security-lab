#!/usr/bin/env python3
"""Policy gate: fail the build on critical/high scanner findings.

Scanners report; policy decides. This script reads the JSON reports
the pipeline already produced (Bandit, pip-audit, Trivy) and exits
non-zero when findings cross the thresholds below, so the same rule
applies in GitLab CI, the GitHub mirror workflow, and locally.

Thresholds (documented in README.md):
  - Bandit:    any HIGH severity / HIGH confidence issue fails.
  - pip-audit: any known vulnerability fails.
  - Trivy:     any CRITICAL vulnerability fails; HIGH is reported
               as a warning so base-image noise stays visible
               without blocking every build.

Usage:
    policy_gate.py [--bandit bandit.json] [--pip-audit pip-audit.json]
                   [--trivy trivy.json]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def load(path: str | None) -> dict | list | None:
    if not path:
        return None
    file = Path(path)
    if not file.exists():
        print(f"policy-gate: report not found, skipping: {path}")
        return None
    return json.loads(file.read_text())


def check_bandit(report: dict | None) -> list[str]:
    failures = []
    for issue in (report or {}).get("results", []):
        if issue.get("issue_severity") == "HIGH" and issue.get("issue_confidence") == "HIGH":
            failures.append(
                f"bandit {issue.get('test_id')} {issue.get('filename')}:{issue.get('line_number')}"
            )
    return failures


def check_pip_audit(report: dict | list | None) -> list[str]:
    failures = []
    dependencies = report.get("dependencies", []) if isinstance(report, dict) else report or []
    for dep in dependencies:
        for vuln in dep.get("vulns", []):
            failures.append(f"pip-audit {dep.get('name')} {vuln.get('id')}")
    return failures


def check_trivy(report: dict | None) -> tuple[list[str], list[str]]:
    failures, warnings = [], []
    for result in (report or {}).get("Results", []):
        for vuln in result.get("Vulnerabilities") or []:
            label = f"trivy {vuln.get('PkgName')} {vuln.get('VulnerabilityID')}"
            if vuln.get("Severity") == "CRITICAL":
                failures.append(label)
            elif vuln.get("Severity") == "HIGH":
                warnings.append(label)
    return failures, warnings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bandit")
    parser.add_argument("--pip-audit")
    parser.add_argument("--trivy")
    args = parser.parse_args(argv)

    failures = check_bandit(load(args.bandit))
    failures += check_pip_audit(load(args.pip_audit))
    trivy_failures, warnings = check_trivy(load(args.trivy))
    failures += trivy_failures

    for warning in warnings:
        print(f"policy-gate: WARNING (non-blocking) {warning}")
    if failures:
        print("policy-gate: FAILED - blocking findings:")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("policy-gate: PASSED - no blocking findings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
