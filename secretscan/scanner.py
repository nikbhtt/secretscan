import fnmatch
import hashlib
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

from .entropy import shannon
from .rules import DEFAULT_RULES, PLACEHOLDER, Rule

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build", ".mypy_cache", ".pytest_cache"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".whl", ".pyc", ".so", ".dll", ".exe", ".ico", ".woff", ".woff2"}
INLINE_ALLOW = "secretscan:allow"
MAX_BYTES = 2_000_000


@dataclass
class Finding:
    rule: str
    description: str
    severity: str
    path: str
    line: int
    column: int
    redacted: str
    fingerprint: str

    def to_dict(self):
        return asdict(self)


def redact(secret: str) -> str:
    keep = 4 if len(secret) > 12 else 2
    return secret[:keep] + "*" * min(len(secret) - keep, 12)


def fingerprint(rule_id: str, path: str, secret: str) -> str:
    """Stable id for baselines. Hashes the secret so the baseline file never stores it."""
    return hashlib.sha256(f"{rule_id}:{path}:{secret}".encode()).hexdigest()[:16]


class Allowlist:
    """Lines of an allowlist file: path globs (path:docs/*) or finding fingerprints."""

    def __init__(self, globs: Iterable[str] = (), fingerprints: Iterable[str] = ()):
        self.globs = list(globs)
        self.fingerprints = set(fingerprints)

    @classmethod
    def load(cls, path) -> "Allowlist":
        globs, fps = [], []
        if path and Path(path).exists():
            for raw in Path(path).read_text().splitlines():
                line = raw.split("#", 1)[0].strip()
                if line.startswith("path:"):
                    globs.append(line[5:].strip())
                elif line:
                    fps.append(line)
        return cls(globs, fps)

    def path_allowed(self, rel: str) -> bool:
        return any(fnmatch.fnmatch(rel, g) for g in self.globs)


def is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def scan_text(text: str, rel: str, rules: list[Rule] = DEFAULT_RULES) -> list[Finding]:
    out = []
    for no, line in enumerate(text.splitlines(), 1):
        if INLINE_ALLOW in line:
            continue
        seen = set()
        for rule in rules:
            for m in rule.pattern.finditer(line):
                secret = rule.secret_of(m)
                if PLACEHOLDER.search(secret):
                    continue
                if rule.min_entropy and shannon(secret) < rule.min_entropy:
                    continue
                if not rule.plausible(secret):
                    continue
                span = m.span("secret") if "secret" in m.groupdict() else m.span()
                if any(s[0] <= span[0] < s[1] for s in seen):
                    continue  # a more specific rule already reported this text
                seen.add(span)
                out.append(Finding(rule.id, rule.description, rule.severity, rel, no, span[0] + 1,
                                   redact(secret), fingerprint(rule.id, rel, secret)))
    return out


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for f in sorted(filenames):
            yield Path(dirpath) / f


def scan_paths(paths: Iterable[str], allow: Allowlist | None = None,
               rules: list[Rule] = DEFAULT_RULES) -> tuple[list[Finding], int]:
    """Scan files and folders. Returns (findings, number_of_files_scanned)."""
    allow = allow or Allowlist()
    findings, scanned = [], 0
    for p in paths:
        root = Path(p)
        base = root if root.is_dir() else root.parent
        for f in iter_files(root):
            rel = f.relative_to(base).as_posix() if root.is_dir() else f.as_posix()
            if f.suffix.lower() in SKIP_EXT or allow.path_allowed(rel):
                continue
            try:
                if f.stat().st_size > MAX_BYTES:
                    continue
                data = f.read_bytes()
            except OSError:
                continue
            if is_binary(data):
                continue
            scanned += 1
            for fd in scan_text(data.decode("utf-8", "replace"), rel, rules):
                if fd.fingerprint not in allow.fingerprints:
                    findings.append(fd)
    return findings, scanned
