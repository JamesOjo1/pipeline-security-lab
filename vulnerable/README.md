# Intentionally vulnerable - do not deploy

`app.py` in this folder is demo code with deliberate anti-patterns
(hardcoded credential, `eval`, `shell=True`, reflected XSS, debug
mode). It exists so reviewers can see what the pipeline gates in
this repo are meant to catch, next to the fixed service in `../app/`.

It is excluded from CI scans on purpose and must never be built,
deployed, or imported. To watch the SAST gate fire on it:

```bash
bandit -r vulnerable/
```
