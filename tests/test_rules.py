from datetime import datetime, timedelta

from logdetect.models import FAILURE, LOCKOUT, SUCCESS, Event
from logdetect.rules import Settings, run_all, sliding_bursts

T0 = datetime(2026, 12, 20, 12, 0, 0)


def ev(seconds, outcome, user, ip, stage="password"):
    return Event(T0 + timedelta(seconds=seconds), "linux", outcome, user, ip, stage=stage)


def rules_hit(events, **settings):
    return sorted({f.rule for f in run_all(events, Settings(**settings))})


def test_sliding_window_merges_one_long_attack_into_one_burst():
    events = [ev(i * 30, FAILURE, "root", "192.0.2.1") for i in range(40)]  # 20 minutes
    bursts = sliding_bursts(events, 10, timedelta(minutes=10))
    assert len(bursts) == 1 and len(bursts[0]) == 40


def test_slow_failures_spread_over_days_are_not_an_attack():
    events = [ev(i * 86400, FAILURE, "alice", "10.0.0.5") for i in range(20)]  # one a day
    assert rules_hit(events) == []


def test_brute_force():
    events = [ev(i * 5, FAILURE, "root", "203.0.113.45") for i in range(12)]
    findings = run_all(events)
    assert [f.rule for f in findings] == ["brute_force"]
    assert findings[0].mitre_id == "T1110.001"
    assert findings[0].severity == "high"


def test_password_spray():
    users = ["admin", "test", "oracle", "git", "guest", "backup"]
    events = [ev(i * 10, FAILURE, u, "203.0.113.77") for i, u in enumerate(users)]
    findings = run_all(events)
    assert [f.rule for f in findings] == ["password_spray"]
    assert findings[0].mitre_id == "T1110.003"


def test_distributed_attack():
    events = [ev(i * 10, FAILURE, "admin", f"192.0.2.{i}") for i in range(1, 8)]
    assert rules_hit(events) == ["distributed_attack"]


def test_success_after_failures_is_critical():
    events = [ev(i * 5, FAILURE, "deploy", "203.0.113.99") for i in range(4)]
    events.append(ev(30, SUCCESS, "deploy", "203.0.113.99"))
    findings = run_all(events)
    assert findings[0].rule == "success_after_failures"
    assert findings[0].severity == "critical"
    assert len(findings[0].events) == 5


def test_one_typo_then_success_is_normal():
    events = [ev(0, FAILURE, "alice", "10.0.0.5"), ev(8, SUCCESS, "alice", "10.0.0.5")]
    assert rules_hit(events) == []


def test_mfa_guessing_means_password_is_known():
    events = [ev(i * 10, FAILURE, "j.smith", "198.51.100.200", stage="mfa") for i in range(3)]
    findings = run_all(events)
    assert [f.rule for f in findings] == ["mfa_guessing"]
    assert findings[0].severity == "critical"


def test_mfa_failures_do_not_count_as_password_brute_force():
    events = [ev(i * 2, FAILURE, "j.smith", "198.51.100.200", stage="mfa") for i in range(12)]
    assert "brute_force" not in rules_hit(events)


def test_lockout_reported_as_low():
    findings = run_all([ev(0, LOCKOUT, "alice", "-")])
    assert findings[0].rule == "account_lockout" and findings[0].severity == "low"


def test_thresholds_are_configurable():
    events = [ev(i * 5, FAILURE, "root", "203.0.113.45") for i in range(4)]
    assert rules_hit(events) == []
    assert rules_hit(events, brute_force_failures=3) == ["brute_force"]


def test_findings_sorted_by_severity():
    events = [ev(0, LOCKOUT, "x", "-")]
    events += [ev(100 + i, FAILURE, "root", "203.0.113.45") for i in range(10)]
    events += [ev(200 + i, FAILURE, "d", "203.0.113.9") for i in range(3)] + [ev(210, SUCCESS, "d", "203.0.113.9")]
    assert [f.severity for f in run_all(events)] == ["critical", "high", "low"]
