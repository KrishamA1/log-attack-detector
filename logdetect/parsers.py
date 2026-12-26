"""Readers for three kinds of authentication log.

Each reader turns lines into Event objects. Lines that are not about logins
(cron jobs, sudo, other services) are skipped.

1. Linux SSH  (/var/log/auth.log or /var/log/secure), both the classic
   "Dec 26 14:02:11 host sshd[123]: ..." format and the newer ISO format
   "2026-12-26T14:02:11.123456+00:00 host sshd[123]: ...".
2. Windows Security log exported to CSV (event 4624 = logon success,
   4625 = logon failure, 4740 = account locked out). See
   tools/export_windows_logons.ps1.
3. The audit log (auth.log) written by my MFA Payroll Portal project.
"""

import ast
import csv
import re
from datetime import datetime
from pathlib import Path

from .models import FAILURE, LOCKOUT, SUCCESS, Event

# --------------------------------------------------------------------------- Linux sshd
_CLASSIC_TS = r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})"
_ISO_TS = r"(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
_PREFIX = rf"^(?:{_CLASSIC_TS}|{_ISO_TS}) \S+ sshd\[\d+\]: "

# Every password guess produces one "Failed ..." line, so those are what we count.
# (sshd also writes "Invalid user X from IP" when a connection names an unknown
# account; counting both would double-count the same guess.)
SSH_PATTERNS = [
    (FAILURE, re.compile(_PREFIX + r"Failed (?:password|publickey|keyboard-interactive/pam) for "
                         r"(?:invalid user )?(?P<user>\S*) from (?P<ip>[0-9a-fA-F.:]+)")),
    (SUCCESS, re.compile(_PREFIX + r"Accepted (?:password|publickey|keyboard-interactive/pam) for "
                         r"(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)")),
]


def parse_iso(stamp):
    """ISO 8601 time that works on every supported Python version.

    Windows writes 7 decimal places (".1234567") and "Z" for UTC; Python 3.10's
    fromisoformat only accepts up to 6 and no "Z", so normalise first.
    """
    stamp = re.sub(r"(\.\d{6})\d+", r"\1", stamp.strip().replace("Z", "+00:00"))
    return datetime.fromisoformat(stamp).replace(tzinfo=None)


def _parse_time(match, year):
    if match.group("iso"):
        return parse_iso(match.group("iso"))
    # Classic syslog lines have no year, so the caller supplies it.
    return datetime.strptime(f"{year} {' '.join(match.group('ts').split())}", "%Y %b %d %H:%M:%S")


def parse_linux_auth(lines, year=None, file=""):
    year = year or datetime.now().year
    events = []
    previous = None
    for no, line in enumerate(lines, 1):
        for outcome, pattern in SSH_PATTERNS:
            m = pattern.search(line)
            if m:
                ts = _parse_time(m, year)
                # Classic lines have no year: a jump from December back to January
                # means the log crossed New Year.
                if m.group("ts") and previous and (previous - ts).days > 180:
                    year += 1
                    ts = ts.replace(year=year)
                previous = ts
                events.append(Event(ts, "linux", outcome, m.group("user") or "(empty)",
                                    m.group("ip"), file=file, line_no=no, raw=line.rstrip()))
                break
    return events


# --------------------------------------------------------------------------- Windows CSV
WINDOWS_IDS = {"4624": SUCCESS, "4625": FAILURE, "4740": LOCKOUT}


def _column(row, *names):
    for n in names:
        for key in row:
            if key and key.strip().lower() == n.lower():
                return (row[key] or "").strip()
    return ""


def parse_windows_csv(lines, file=""):
    events = []
    reader = csv.DictReader(lines)
    for no, row in enumerate(reader, 2):  # line 1 is the header
        outcome = WINDOWS_IDS.get(_column(row, "EventId", "Id", "Event ID"))
        if not outcome:
            continue
        stamp = _column(row, "TimeCreated", "Date and Time", "Time")
        try:
            ts = parse_iso(stamp)
        except ValueError:
            continue
        ip = _column(row, "IpAddress", "Source Network Address") or "-"
        user = _column(row, "TargetUserName", "Account Name", "User") or "(empty)"
        if outcome == SUCCESS and ip in ("-", "127.0.0.1", "::1"):
            continue  # local/system logons are noise for attack detection
        events.append(Event(ts, "windows", outcome, user, ip, file=file, line_no=no,
                            raw=",".join(f"{k}={v}" for k, v in row.items())))
    return events


# --------------------------------------------------------------------------- MFA portal
MFA_LINE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ (?P<event>[A-Z_]+) "
                      r"user=(?P<user>'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\") ip=(?P<ip>\S+)")
MFA_EVENTS = {
    "PASSWORD_FAIL": (FAILURE, "password"),
    "PASSWORD_FAIL_UNKNOWN_USER": (FAILURE, "password"),
    "MFA_FAIL": (FAILURE, "mfa"),
    "BACKUP_CODE_FAIL": (FAILURE, "mfa"),
    "BANK_CHANGE_CODE_FAIL": (FAILURE, "mfa"),
    "LOGIN_SUCCESS": (SUCCESS, "mfa"),
    "ACCOUNT_LOCKED": (LOCKOUT, "password"),
}


def parse_mfa_portal(lines, file=""):
    events = []
    for no, line in enumerate(lines, 1):
        m = MFA_LINE.match(line)
        if not m or m.group("event") not in MFA_EVENTS:
            continue
        outcome, stage = MFA_EVENTS[m.group("event")]
        try:
            user = ast.literal_eval(m.group("user"))  # the portal writes repr(username)
        except (ValueError, SyntaxError):
            user = m.group("user").strip("'\"")
        ts = datetime.strptime(m.group("ts"), "%Y-%m-%d %H:%M:%S")
        events.append(Event(ts, "mfa-portal", outcome, user, m.group("ip"), stage=stage,
                            file=file, line_no=no, raw=line.rstrip()))
    return events


# --------------------------------------------------------------------------- auto-detect
def detect_format(path, head):
    if Path(path).suffix.lower() == ".csv" or re.search(r"(EventId|TimeCreated)", head[:500]):
        return "windows"
    if MFA_LINE.search(head) or re.search(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d+ [A-Z_]+ user=",
                                          head, re.M):
        return "mfa-portal"
    return "linux"


def load(path, fmt="auto", year=None):
    """Read a log file and return (format, events)."""
    text = Path(path).read_text(encoding="utf-8-sig", errors="replace")
    fmt = detect_format(path, text[:4000]) if fmt == "auto" else fmt
    lines = text.splitlines()
    name = str(path)
    if fmt == "windows":
        return fmt, parse_windows_csv(lines, file=name)
    if fmt == "mfa-portal":
        return fmt, parse_mfa_portal(lines, file=name)
    return fmt, parse_linux_auth(lines, year=year, file=name)
