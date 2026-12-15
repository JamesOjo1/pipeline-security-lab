"""INTENTIONALLY VULNERABLE DEMO CODE - DO NOT DEPLOY, DO NOT IMPORT.

This file exists so reviewers can see exactly what the pipeline gates
are meant to catch, side by side with the fixed service in ``app/``.
It is excluded from CI scans (documented in README.md) precisely
because it is supposed to fail them. Run Bandit against it manually
to watch the SAST gate fire:

    bandit -r vulnerable/

Anti-patterns demonstrated:
  1. Hardcoded credential            (Bandit B105)
  2. eval() on user input            (Bandit B307)
  3. shell=True command execution    (Bandit B602)
  4. Reflected, unescaped input      (XSS - what ZAP baseline flags)
  5. Debug mode / verbose errors     (information disclosure)
"""

import subprocess

# 1. Hardcoded credential - in real code this belongs in a secret manager.
ADMIN_PASSWORD = "demo-password-do-not-use"


def calculate(expression: str):
    # 2. eval() on untrusted input = remote code execution.
    return eval(expression)


def ping(host: str) -> str:
    # 3. shell=True with string interpolation = command injection.
    return subprocess.check_output(
        f"ping -c1 {host}", shell=True, text=True
    )


def greet_page(name: str) -> str:
    # 4. Reflected input without escaping = cross-site scripting.
    return f"<html><body><h1>Hello, {name}!</h1></body></html>"


DEBUG = True  # 5. Debug mode must never reach a deployed environment.
