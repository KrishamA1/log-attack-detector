from datetime import datetime

from logdetect.models import FAILURE, LOCKOUT, SUCCESS
from logdetect.parsers import detect_format, parse_linux_auth, parse_mfa_portal, parse_windows_csv

LINUX = """\
Dec 20 02:14:03 web01 sshd[1201]: Failed password for root from 203.0.113.45 port 51122 ssh2
Dec 20 02:14:09 web01 sshd[1201]: Invalid user admin from 203.0.113.77 port 40000
Dec 20 02:14:09 web01 sshd[1201]: Failed password for invalid user admin from 203.0.113.77 port 40000 ssh2
Dec 20 09:01:00 web01 sshd[2001]: Accepted publickey for alice from 10.20.0.12 port 50000 ssh2
Dec 20 09:05:00 web01 CRON[300]: pam_unix(cron:session): session opened for user root
2026-12-20T10:00:00.123456+00:00 web01 sshd[3001]: Failed password for bob from 2001:db8::5 port 1 ssh2
"""


def test_linux_parses_failures_successes_and_skips_noise():
    events = parse_linux_auth(LINUX.splitlines(), year=2026)
    assert [(e.outcome, e.user, e.ip) for e in events] == [
        (FAILURE, "root", "203.0.113.45"),
        (FAILURE, "admin", "203.0.113.77"),      # counted once, not twice
        (SUCCESS, "alice", "10.20.0.12"),
        (FAILURE, "bob", "2001:db8::5"),         # ISO timestamp and IPv6
    ]
    assert events[0].time == datetime(2026, 12, 20, 2, 14, 3)
    assert events[3].time == datetime(2026, 12, 20, 10, 0, 0, 123456)


def test_linux_year_rollover():
    lines = ["Dec 31 23:59:00 h sshd[1]: Failed password for a from 192.0.2.1 port 1 ssh2",
             "Jan  1 00:01:00 h sshd[1]: Failed password for a from 192.0.2.1 port 1 ssh2"]
    events = parse_linux_auth(lines, year=2026)
    assert events[1].time == datetime(2027, 1, 1, 0, 1, 0)


WINDOWS = """\
"TimeCreated","EventId","TargetUserName","IpAddress","LogonType"
"2026-12-20T03:10:15.1234567+00:00","4625","alice","203.0.113.120","10"
"2026-12-20T09:00:00","4624","bob","10.20.0.15","3"
"2026-12-20T09:00:01","4624","SYSTEM","-","5"
"2026-12-20T09:00:02","4740","alice","-","0"
"2026-12-20T09:00:03","4672","bob","-","0"
"""


def test_windows_csv():
    events = parse_windows_csv(WINDOWS.splitlines())
    assert [(e.outcome, e.user, e.ip) for e in events] == [
        (FAILURE, "alice", "203.0.113.120"),
        (SUCCESS, "bob", "10.20.0.15"),          # local SYSTEM logon skipped
        (LOCKOUT, "alice", "-"),                 # 4672 (privileges) ignored
    ]


MFA = """\
2026-12-20 19:05:00,101 PASSWORD_OK user='j.smith' ip=198.51.100.200
2026-12-20 19:05:10,202 MFA_FAIL user='j.smith' ip=198.51.100.200
2026-12-20 19:05:20,303 LOGIN_SUCCESS user="o'brien" ip=10.20.0.11
2026-12-20 19:05:30,404 ACCOUNT_LOCKED user='j.smith\\nFAKE_LINE' ip=198.51.100.200
"""


def test_mfa_portal_log_including_quoted_names():
    events = parse_mfa_portal(MFA.splitlines())
    assert [(e.outcome, e.stage, e.user) for e in events] == [
        (FAILURE, "mfa", "j.smith"),
        (SUCCESS, "mfa", "o'brien"),
        (LOCKOUT, "password", "j.smith\nFAKE_LINE"),  # log-injection attempt stays one event
    ]


def test_iso_times_from_windows_and_utc():
    from logdetect.parsers import parse_iso
    assert parse_iso("2026-12-20T03:10:15.1234567+00:00") == datetime(2026, 12, 20, 3, 10, 15, 123456)
    assert parse_iso("2026-12-20T03:10:15Z") == datetime(2026, 12, 20, 3, 10, 15)


def test_format_detection():
    assert detect_format("x.csv", "") == "windows"
    assert detect_format("auth.log", MFA) == "mfa-portal"
    assert detect_format("auth.log", LINUX) == "linux"
