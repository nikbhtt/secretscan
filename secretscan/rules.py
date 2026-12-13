"""Detection rules. Each rule is a regex; group "secret" (or the whole match) is the value checked."""
import re
from dataclasses import dataclass

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    pattern: re.Pattern
    severity: str = "high"
    min_entropy: float = 0.0  # applied to the captured secret
    needs_digit: bool = False  # generic values must mix letters and digits, like real keys

    def plausible(self, secret: str) -> bool:
        if self.needs_digit and not (any(c.isdigit() for c in secret) and any(c.isalpha() for c in secret)):
            return False
        return True

    def secret_of(self, m: re.Match) -> str:
        return m.group("secret") if "secret" in m.groupdict() else m.group(0)


def _r(id, desc, rx, sev="high", ent=0.0, flags=0, needs_digit=False):
    return Rule(id, desc, re.compile(rx, flags), sev, ent, needs_digit)


DEFAULT_RULES = [
    _r("aws-access-key-id", "AWS access key ID", r"\b(?P<secret>(?:AKIA|ASIA)[0-9A-Z]{16})\b", "critical"),
    _r("aws-secret-key", "AWS secret access key assignment",
       r"aws_?secret_?access_?key\s*[:=]\s*['\"]?(?P<secret>[A-Za-z0-9/+=]{40})", "critical", 3.5, re.I),
    _r("github-token", "GitHub token", r"\b(?P<secret>(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,90})\b", "critical"),
    _r("slack-token", "Slack token", r"\b(?P<secret>xox[abprs]-[A-Za-z0-9-]{10,72})\b", "high"),
    _r("stripe-live-key", "Stripe live secret key", r"\b(?P<secret>[sr]k_live_[A-Za-z0-9]{20,99})\b", "critical"),
    _r("google-api-key", "Google API key", r"\b(?P<secret>AIza[0-9A-Za-z_\-]{35})\b", "high"),
    _r("openai-key", "OpenAI-style API key", r"\b(?P<secret>sk-(?:proj-)?[A-Za-z0-9_\-]{32,})\b", "high", 3.5),
    _r("private-key", "Private key block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----", "critical"),
    _r("jwt", "JSON Web Token", r"\b(?P<secret>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b", "medium"),
    _r("url-credentials", "Password embedded in a URL",
       r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:(?P<secret>[^\s:/@]{6,})@[^\s/]+", "high"),
    _r("generic-secret", "Hard-coded secret assignment",
       r"(?:password|passwd|pwd|secret|api_?key|token|auth)[\w.-]{0,20}\s*[:=]\s*['\"](?P<secret>[^'\"\s]{12,})['\"]",
       "medium", 3.3, re.I, needs_digit=True),
]

# Values that look like secrets but are obviously placeholders.
PLACEHOLDER = re.compile(r"(?i)(example|placeholder|changeme|your[_-]?|dummy|xxxx|\*{4}|<[^>]+>|\$\{[^}]+\}|\{[\w.\[\]']+\}|os\.environ|getenv)")
