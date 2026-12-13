import pytest

from secretscan.entropy import shannon
from secretscan.scanner import scan_text
from tests import fakes


def rules_found(text):
    return [f.rule for f in scan_text(text, "x.py")]


@pytest.mark.parametrize("line,rule", [
    (f"key = '{fakes.AWS_ID}'", "aws-access-key-id"),
    (f"aws_secret_access_key = {fakes.AWS_SECRET}", "aws-secret-key"),
    (f"TOKEN={fakes.GITHUB}", "github-token"),
    (f"slack: {fakes.SLACK}", "slack-token"),
    (f"stripe.api_key = '{fakes.STRIPE}'", "stripe-live-key"),
    (f"url = 'https://maps.example.org?key={fakes.GOOGLE}'", "google-api-key"),
    (fakes.PRIVATE_KEY_HEADER, "private-key"),
    (f"Authorization: Bearer {fakes.JWT}", "jwt"),
    (f"DATABASE_URL=postgres://app:{fakes.DB_PASSWORD}@db.internal:5432/prod", "url-credentials"),
])
def test_each_rule_detects_its_secret(line, rule):
    assert rule in rules_found(line)


def test_generic_assignment_needs_high_entropy():
    assert "generic-secret" in rules_found(f'db_password = "{fakes.DB_PASSWORD}"')
    assert rules_found('password = "aaaaaaaaaaaaaaaa"') == []          # low entropy
    assert rules_found('password = "correcthorsebattery"') == []        # dictionary words


@pytest.mark.parametrize("line", [
    'api_key = "YOUR_API_KEY_HERE_123"',
    'token = "${GITHUB_TOKEN_VALUE}"',
    'password = os.environ["DB_PASSWORD"]',
    'secret = "<paste-secret-here>"',
    "AWS key looks like AKIA followed by 16 characters",
])
def test_placeholders_and_env_lookups_are_ignored(line):
    assert rules_found(line) == []


def test_inline_allow_comment():
    assert rules_found(f"k = '{fakes.GITHUB}'  # secretscan:allow test fixture") == []


def test_one_finding_per_secret_even_if_rules_overlap():
    found = scan_text(f'api_key = "{fakes.STRIPE}"', "x.py")
    assert [f.rule for f in found] == ["stripe-live-key"]


def test_finding_is_redacted_and_located():
    (f,) = scan_text(f"\n\nx = 1; t = '{fakes.GITHUB}'", "app/settings.py")
    assert (f.path, f.line) == ("app/settings.py", 3)
    assert f.redacted.startswith(fakes.GITHUB[:4]) and fakes.GITHUB not in f.redacted
    assert f.column == len("x = 1; t = '") + 1


def test_entropy():
    assert shannon("") == 0 and shannon("aaaa") == 0
    assert shannon(fakes.AWS_SECRET) > 4.5


def test_template_interpolation_is_not_a_secret():
    assert rules_found('password = "{settings.db_password}"') == []
    assert rules_found('dsn = f"postgres://app:{cfg.password}@db:5432/x"') == []


def test_config_values_without_digits_are_not_generic_secrets():
    assert rules_found('secretscan = "secretscan.cli:main"') == []
    assert rules_found('auth_backend = "django.contrib.auth.backends.ModelBackend"') == []
