import argparse
import sys
from pathlib import Path

from .report import to_json, to_sarif, to_text
from .rules import SEVERITIES
from .scanner import Allowlist, scan_paths


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="secretscan", description="Find leaked credentials in files and folders.")
    ap.add_argument("paths", nargs="*", default=["."])
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("--output", "-o", help="write the report to a file instead of stdout")
    ap.add_argument("--allowlist", default=".secretscan-allow", help="path globs and accepted fingerprints")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="low",
                    help="exit 1 only if a finding is at least this severe")
    ap.add_argument("--write-baseline", metavar="FILE",
                    help="accept all current findings by writing their fingerprints to FILE")
    a = ap.parse_args(argv)

    findings, scanned = scan_paths(a.paths, Allowlist.load(a.allowlist))

    if a.write_baseline:
        with open(a.write_baseline, "a") as fh:
            for f in findings:
                fh.write(f"{f.fingerprint}  # {f.rule} {f.path}:{f.line}\n")
        print(f"Baselined {len(findings)} finding(s) into {a.write_baseline}")
        return 0

    report = {"text": to_text, "json": to_json, "sarif": to_sarif}[a.format](findings, scanned)
    if a.output:
        Path(a.output).write_text(report)
    else:
        print(report)
    threshold = SEVERITIES.index(a.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
