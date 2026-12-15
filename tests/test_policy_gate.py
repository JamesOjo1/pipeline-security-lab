import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import policy_gate  # noqa: E402


def write_report(payload) -> str:
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(payload, handle)
    handle.close()
    return handle.name


class PolicyGateTests(unittest.TestCase):
    def test_clean_reports_pass(self):
        bandit = write_report({"results": []})
        pip_audit = write_report({"dependencies": []})
        trivy = write_report({"Results": []})
        self.assertEqual(
            policy_gate.main(["--bandit", bandit, "--pip-audit", pip_audit, "--trivy", trivy]),
            0,
        )

    def test_bandit_high_high_fails(self):
        bandit = write_report(
            {
                "results": [
                    {
                        "test_id": "B307",
                        "filename": "app.py",
                        "line_number": 3,
                        "issue_severity": "HIGH",
                        "issue_confidence": "HIGH",
                    }
                ]
            }
        )
        self.assertEqual(policy_gate.main(["--bandit", bandit]), 1)

    def test_pip_audit_vuln_fails(self):
        pip_audit = write_report(
            {"dependencies": [{"name": "demo", "vulns": [{"id": "CVE-0000-0000"}]}]}
        )
        self.assertEqual(policy_gate.main(["--pip-audit", pip_audit]), 1)

    def test_trivy_critical_fails_high_warns(self):
        critical = write_report(
            {
                "Results": [
                    {
                        "Vulnerabilities": [
                            {
                                "PkgName": "openssl",
                                "VulnerabilityID": "CVE-0000-0001",
                                "Severity": "CRITICAL",
                            }
                        ]
                    }
                ]
            }
        )
        high = write_report(
            {
                "Results": [
                    {
                        "Vulnerabilities": [
                            {
                                "PkgName": "openssl",
                                "VulnerabilityID": "CVE-0000-0002",
                                "Severity": "HIGH",
                            }
                        ]
                    }
                ]
            }
        )
        self.assertEqual(policy_gate.main(["--trivy", critical]), 1)
        self.assertEqual(policy_gate.main(["--trivy", high]), 0)

    def test_missing_report_is_skipped(self):
        self.assertEqual(policy_gate.main(["--bandit", "/nonexistent/bandit.json"]), 0)


if __name__ == "__main__":
    unittest.main()
