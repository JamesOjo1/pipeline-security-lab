# Pipeline Security Lab

A small, runnable DevSecOps pipeline: a sample service, the security
gates that protect it, and a policy gate that decides whether a build
may ship. Built as portfolio work by **James Ojo**, DevSecOps Engineer
(cybersecurity focus).

It reflects patterns from my production work - GitLab CI/CD security
gates with SAST, DAST, and container scanning in regulated
environments - rebuilt with open-source tools (Bandit/Semgrep,
pip-audit, Trivy, OWASP ZAP) and synthetic code. No employer code,
data, or infrastructure.

## Architecture

```
            ┌─────────────┐   ┌──────────────┐   ┌───────────────┐
  commit ──▶│ build image │──▶│ unit tests   │──▶│ SAST          │
            └─────────────┘   └──────────────┘   │ Bandit/Semgrep│
                                                 └──────┬────────┘
            ┌─────────────┐   ┌──────────────┐          │
            │ policy gate │◀──│ DAST (ZAP)   │◀─────────┤
            │ pass / fail │   │ baseline     │          ▼
            └──────┬──────┘   └──────────────┘   ┌───────────────┐
                   │                             │ dependency +  │
                   ▼                             │ container scan│
            hardened deploy                      │ pip-audit/Trivy│
            (Helm / k8s)                         └───────────────┘
```

- **`app/`** - the fixed sample service. Python standard library
  only, input validation, security headers, no version disclosure.
- **`vulnerable/`** - intentionally insecure demo code (hardcoded
  credential, `eval`, `shell=True`, reflected XSS, debug mode),
  clearly labeled **do not deploy**. It exists so reviewers can see
  what the gates catch. It is excluded from CI scans for exactly
  that reason - scanning it in CI would make every build red by
  design. Run `bandit -r vulnerable/` locally to watch SAST fire.
- **`scripts/policy_gate.py`** - scanners report, policy decides.
  Reads Bandit / pip-audit / Trivy JSON and fails the build on
  blocking findings, identically in GitLab CI, the GitHub mirror
  workflow, and locally.
- **`Dockerfile`** - pinned slim base, non-root user, healthcheck.
- **`charts/pipeline-lab/`** and **`k8s/`** - hardened deployment:
  non-root, read-only root filesystem, all capabilities dropped,
  resource limits, seccomp, NetworkPolicy, no service-account token.

## The gates

| Stage | Tool | Blocks when | NIST 800-53 theme* |
| --- | --- | --- | --- |
| SAST | Bandit + Semgrep | HIGH severity + HIGH confidence | SA-11 Developer Testing, SI-10 Input Validation |
| Dependency scan | pip-audit | Any known vulnerability | RA-5 Vulnerability Monitoring, SI-2 Flaw Remediation |
| Container scan | Trivy | Any CRITICAL vulnerability (HIGH warns) | CM-6 Configuration Settings, RA-5 |
| DAST | OWASP ZAP baseline | Report reviewed; `allow_failure` in this lab (see Limitations) | CA-8 Penetration Testing, SI-10 |
| Policy gate | `policy_gate.py` | Any blocking finding above | CM-3 Configuration Change Control, SA-11 |

\* Control *themes* the gates support - not a compliance claim.
Mapping scanner output to controls is how findings become ATO
evidence; it does not by itself make a system compliant.

## Run it locally

Requires Python 3.10+. No third-party runtime dependencies.

```bash
git clone https://github.com/JamesOjo1/pipeline-security-lab.git
cd pipeline-security-lab

# Service + tests
python3 -m app.main &                 # http://127.0.0.1:8080/health
python3 -m unittest discover -s tests -v

# Gates, the way CI runs them
pip install bandit pip-audit
bandit -r app scripts -f json -o bandit.json
pip-audit -r requirements.txt --format json --output pip-audit.json
docker build -t pipeline-security-lab:local .
trivy image --format json --output trivy.json pipeline-security-lab:local
python3 scripts/policy_gate.py --bandit bandit.json \
    --pip-audit pip-audit.json --trivy trivy.json

# Watch a gate fail on purpose
bandit -r vulnerable/
```

## How gates pass and fail

- **Pass:** the fixed service is clean - Bandit finds no HIGH/HIGH
  issues, pip-audit has no dependencies to flag, and the slim base
  image carries no CRITICAL vulnerabilities at build time. The
  policy gate exits 0.
- **Fail:** introduce a blocking finding (point Bandit at
  `vulnerable/`, add a dependency with a known CVE, or let the base
  image age into a CRITICAL) and the policy gate exits 1 with the
  offending findings listed. HIGH Trivy findings warn without
  blocking, so base-image noise stays visible instead of training
  everyone to ignore a permanently red pipeline.
- **Thresholds are code**, in `scripts/policy_gate.py`, unit-tested
  in `tests/test_policy_gate.py` - changing policy is a reviewed
  commit, not a scanner UI toggle nobody remembers.

## CI

- **`.gitlab-ci.yml`** - the primary pipeline: build, test, SAST,
  dependency scan, container scan, DAST, policy gate.
- **`.github/workflows/pipeline-security.yml`** - a mirror so the
  same gates run on every push to this repo.

## Deploy

```bash
helm install pipeline-lab charts/pipeline-lab \
  --set image.repository=<your-registry>/pipeline-security-lab
# or, without Helm:
kubectl apply -f k8s/deployment.yaml
```

## Limitations

- The sample service is deliberately tiny and dependency-free; real
  services bring transitive dependencies, secrets management, image
  signing/provenance (cosign/SLSA), and registry promotion gates
  this lab does not attempt.
- ZAP baseline is passive-only and `allow_failure` here because a
  shared runner may not reach the service; in production DAST
  blocks promotion and authenticated scans cover logged-in flows.
- Trivy HIGH findings warn rather than block (documented above);
  a stricter environment would block on fixable HIGHs too.
- No SBOM generation, admission control, or runtime detection -
  natural next layers, intentionally out of scope for one lab.

## Related portfolio work

- [secure-aws-baseline-terraform](https://github.com/JamesOjo1/secure-aws-baseline-terraform)
  - hardened AWS baseline with Checkov CI, NIST 800-53 mapping.
- [python-security-automation-linux-recovery](https://github.com/JamesOjo1/python-security-automation-linux-recovery)
  - Python log analysis, vulnerability triage, recovery verification.

## License

MIT - see [LICENSE](LICENSE).
