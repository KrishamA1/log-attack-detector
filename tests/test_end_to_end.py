"""Run the whole tool on the bundled sample logs and check every planted attack is found."""

import json
import subprocess
import sys
from pathlib import Path

from logdetect.cli import main
from logdetect.models import Event
from logdetect.report import ip_kind, to_html
from logdetect.rules import run_all

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


def run_json(*files, capsys):
    code = main([*map(str, files), "--json", "-"])
    out = capsys.readouterr().out
    return code, json.loads(out)


def test_samples_exist():
    assert (SAMPLES / "linux_auth.log").exists(), "run: python tools/generate_samples.py"


def test_linux_sample_finds_all_four_attacks(capsys):
    code, data = run_json(SAMPLES / "linux_auth.log", capsys=capsys)
    titles = [f["title"] for f in data["findings"]]
    assert code == 1
    assert "Possible account compromise: 'deploy'" in titles
    assert "Brute-force attack on account 'root'" in titles
    assert "Password spraying from 203.0.113.77" in titles
    assert "Distributed attack on account 'admin'" in titles
    assert data["findings"][0]["severity"] == "critical"
    # Normal staff logins (with the odd typo) must not be flagged.
    assert not any(u in ("alice", "bob", "carol") for f in data["findings"]
                   if f["rule"] == "success_after_failures" for u in f["users"])


def test_windows_sample(capsys):
    _, data = run_json(SAMPLES / "windows_security.csv", capsys=capsys)
    rules = {f["rule"] for f in data["findings"]}
    assert {"password_spray", "account_lockout"} <= rules


def test_mfa_sample(capsys):
    _, data = run_json(SAMPLES / "mfa_portal_auth.log", capsys=capsys)
    assert data["findings"][0]["rule"] == "mfa_guessing"


def test_wildcards_and_html_report(tmp_path, capsys):
    out = tmp_path / "report.html"
    main([str(SAMPLES / "*.*"), "--html", str(out), "--no-colour"])
    text = out.read_text(encoding="utf-8")
    assert "Possible account compromise" in text and "Password spraying" in text


def test_html_escapes_attacker_controlled_values():
    from datetime import datetime
    evil = "<script>alert(1)</script>"
    events = [Event(datetime(2026, 1, 1, 0, 0, i), "linux", "failure", evil, "192.0.2.1", raw=evil)
              for i in range(12)]
    page = to_html(events, run_all(events), ["x.log"])
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page


def test_ip_kinds():
    assert ip_kind("127.0.0.1") == "this machine"
    assert ip_kind("10.1.2.3") == "internal"
    assert ip_kind("203.0.113.5") == "documentation/test"
    assert ip_kind("8.8.8.8") == "internet"
    assert ip_kind("not-an-ip") == "unknown"


def test_missing_file_returns_error_code(capsys):
    assert main(["does-not-exist.log"]) == 2


def test_runs_as_module():
    r = subprocess.run([sys.executable, "-m", "logdetect", str(SAMPLES / "mfa_portal_auth.log"), "--no-colour"],
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 1 and "probably known to an attacker" in r.stdout
