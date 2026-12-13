import json

from . import __version__
from .rules import DEFAULT_RULES

_SARIF_LEVEL = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}


def to_text(findings, scanned: int) -> str:
    lines = [f"{f.path}:{f.line}:{f.column}  [{f.severity.upper()}] {f.description} ({f.rule})  {f.redacted}  id={f.fingerprint}"
             for f in findings]
    lines.append(f"\n{len(findings)} finding(s) in {scanned} file(s) scanned.")
    return "\n".join(lines)


def to_json(findings, scanned: int) -> str:
    return json.dumps({"scanned_files": scanned, "findings": [f.to_dict() for f in findings]}, indent=2)


def to_sarif(findings, scanned: int) -> str:
    """SARIF 2.1.0, which GitHub code scanning and most CI tools can ingest."""
    rules = [{"id": r.id, "shortDescription": {"text": r.description},
              "defaultConfiguration": {"level": _SARIF_LEVEL[r.severity]}} for r in DEFAULT_RULES]
    results = [{
        "ruleId": f.rule,
        "level": _SARIF_LEVEL[f.severity],
        "message": {"text": f"{f.description}: {f.redacted}"},
        "partialFingerprints": {"secretscan/v1": f.fingerprint},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path},
                                            "region": {"startLine": f.line, "startColumn": f.column}}}],
    } for f in findings]
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "secretscan", "version": __version__, "rules": rules}},
                     "results": results}]}
    return json.dumps(doc, indent=2)
