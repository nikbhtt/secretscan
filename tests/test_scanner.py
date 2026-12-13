import json

from secretscan.cli import main
from secretscan.scanner import Allowlist, scan_paths
from tests import fakes


def make_repo(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "settings.py").write_text(f"DEBUG = True\nGITHUB_TOKEN = '{fakes.GITHUB}'\n")
    (tmp_path / "app" / "clean.py").write_text("def add(a, b):\n    return a + b\n")
    (tmp_path / "deploy.env").write_text(f"AWS_ACCESS_KEY_ID={fakes.AWS_ID}\n")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "example.md").write_text(f"Example: {fakes.STRIPE}\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text(f"var k='{fakes.GOOGLE}'")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\x00\x00" + fakes.AWS_ID.encode())
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01" + fakes.GITHUB.encode())
    return tmp_path


def test_scans_tree_and_skips_vendor_and_binary(tmp_path):
    findings, scanned = scan_paths([str(make_repo(tmp_path))])
    where = sorted((f.path, f.rule) for f in findings)
    assert where == [("app/settings.py", "github-token"), ("deploy.env", "aws-access-key-id"),
                     ("docs/example.md", "stripe-live-key")]
    assert scanned == 4  # settings.py, clean.py, deploy.env, example.md


def test_allowlist_paths_and_fingerprints(tmp_path):
    repo = make_repo(tmp_path)
    findings, _ = scan_paths([str(repo)])
    fp = next(f.fingerprint for f in findings if f.rule == "aws-access-key-id")
    allow_file = tmp_path / "allow.txt"
    allow_file.write_text(f"# accepted\npath:docs/*\n{fp}  # rotated already\n")
    findings, _ = scan_paths([str(repo)], Allowlist.load(allow_file))
    assert [f.rule for f in findings] == ["github-token"]


def test_cli_exit_codes_and_fail_on(tmp_path, capsys):
    repo = make_repo(tmp_path)
    assert main([str(repo / "app" / "clean.py")]) == 0
    assert main([str(repo)]) == 1
    (tmp_path / "only_jwt.txt").write_text(f"t={fakes.JWT}\n")
    assert main([str(tmp_path / "only_jwt.txt"), "--fail-on", "high"]) == 0   # jwt is medium
    assert main([str(tmp_path / "only_jwt.txt"), "--fail-on", "medium"]) == 1


def test_json_report_never_contains_raw_secret(tmp_path, capsys):
    repo = make_repo(tmp_path)
    main([str(repo), "--format", "json"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert len(data["findings"]) == 3
    for secret in (fakes.GITHUB, fakes.AWS_ID, fakes.STRIPE):
        assert secret not in out


def test_sarif_report_shape(tmp_path):
    repo = make_repo(tmp_path)
    out = tmp_path / "r.sarif"
    main([str(repo), "--format", "sarif", "-o", str(out)])
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0"
    results = doc["runs"][0]["results"]
    assert {r["ruleId"] for r in results} == {"github-token", "aws-access-key-id", "stripe-live-key"}
    loc = results[0]["locations"][0]["physicalLocation"]
    assert loc["region"]["startLine"] >= 1 and loc["artifactLocation"]["uri"]


def test_baseline_accepts_existing_findings_but_catches_new_ones(tmp_path, capsys):
    repo = make_repo(tmp_path)
    base = tmp_path / "baseline"
    assert main([str(repo), "--write-baseline", str(base)]) == 0
    assert fakes.GITHUB not in base.read_text()
    assert main([str(repo), "--allowlist", str(base)]) == 0
    (repo / "app" / "new.py").write_text(f"slack = '{fakes.SLACK}'\n")
    assert main([str(repo), "--allowlist", str(base)]) == 1
