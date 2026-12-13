# secretscan

Catch leaked API keys, tokens and private keys in your code before they are pushed.

A key committed by mistake is one of the most common ways cloud accounts get breached. Bots scan public repos within minutes, and deleting the file later doesn't remove it from git history. secretscan runs locally, in a pre-commit hook or in CI, and stops the commit or build when it finds a credential.

## What it detects

| Rule | Severity |
|---|---|
| AWS access key IDs and secret access keys | critical |
| GitHub personal access / OAuth / app tokens | critical |
| Stripe live secret keys | critical |
| Private key blocks (RSA, EC, DSA, OpenSSH, PGP) | critical |
| Slack tokens, Google API keys, OpenAI-style keys | high |
| Passwords embedded in URLs (`postgres://user:pass@host`) | high |
| JSON Web Tokens | medium |
| Hard-coded `password = "..."`, `api_key = "..."` style assignments | medium |

Two things keep false positives down:
- **Entropy check.** Generic assignments only count if the value looks random (Shannon entropy) and mixes letters and digits, so `password = "correcthorsebattery"` or `secretscan = "secretscan.cli:main"` isn't flagged.
- **Placeholder filter.** Values like `YOUR_API_KEY`, `<paste-here>`, `${VAR}`, `{settings.password}` or `os.environ[...]` are skipped.

Secrets are **never printed in full**. Reports show a redacted prefix and a fingerprint (a hash), so the report itself doesn't become a leak.

## Quick start

```bash
pip install .            # no third-party dependencies
secretscan .             # scan the current repo
secretscan src/ config/ --format json
secretscan . --format sarif -o results.sarif   # for GitHub code scanning
```

Exit code is `1` when something is found, so it fails CI. Use `--fail-on high` to fail only on high and critical findings.

### Pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/nikbhtt/secretscan
    rev: main
    hooks:
      - id: secretscan
```

### Adopting it on an existing repo

Old findings you have already rotated can be accepted without hiding new ones:

```bash
secretscan . --write-baseline .secretscan-allow
```

This stores only fingerprints, never the secret values. You can also add path globs (`path:docs/*`) to the same file, or put `# secretscan:allow` on a single line.

## Layout

```
secretscan/
  rules.py     detection rules, severities, placeholder filter
  entropy.py   Shannon entropy
  scanner.py   file walking (skips .git, node_modules, venvs, binaries), allowlist, fingerprints
  report.py    text, JSON and SARIF 2.1.0 output
  cli.py       command line, exit codes, baseline
```

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

27 tests cover every rule, the entropy and placeholder filters, inline and file allowlists, baselines, skipping binaries and vendor folders, exit codes and the SARIF format. Test credentials are generated at runtime and are not real keys. CI also runs secretscan on its own source.

## Limits

- It scans the files as they are now, not past git history. Use it as a pre-commit hook so new leaks never get into history in the first place.
- Regex rules catch known formats. A random string with no recognisable prefix and no `password=`-style name around it won't be caught.
- If it finds a real key, **rotate the key**. Removing it from the code is not enough.

Open-source demo project.
