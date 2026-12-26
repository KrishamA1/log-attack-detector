"""Create realistic SAMPLE logs containing a normal day plus several attacks.

All IP addresses are from ranges reserved for documentation (RFC 5737), so
they never belong to a real person or company. Output is always the same
(fixed random seed), so the README examples and tests stay valid.

Usage:  python tools/generate_samples.py
"""

import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"
rng = random.Random(2026)
DAY = datetime(2026, 12, 20)

STAFF = ["alice", "bob", "carol", "dave", "erin"]
OFFICE = [f"10.20.0.{n}" for n in range(10, 30)]


def ssh(ts, msg):
    return f"{ts:%b %d %H:%M:%S} web01 sshd[{rng.randint(1000, 65000)}]: {msg}"


def linux():
    lines = []
    # A normal working day: staff log in, sometimes mistype once.
    for user in STAFF:
        for hour in (9, 13, 16):
            t = DAY + timedelta(hours=hour, minutes=rng.randint(0, 50), seconds=rng.randint(0, 59))
            ip = rng.choice(OFFICE)
            if rng.random() < 0.3:
                lines.append((t, ssh(t, f"Failed password for {user} from {ip} port {rng.randint(40000, 65000)} ssh2")))
                t += timedelta(seconds=8)
            lines.append((t, ssh(t, f"Accepted publickey for {user} from {ip} port {rng.randint(40000, 65000)} ssh2")))

    # Attack 1: brute force against root (60 guesses in about 5 minutes).
    t = DAY + timedelta(hours=2, minutes=14)
    for _ in range(60):
        t += timedelta(seconds=rng.randint(3, 7))
        lines.append((t, ssh(t, f"Failed password for root from 203.0.113.45 port {rng.randint(40000, 65000)} ssh2")))

    # Attack 2: password spraying, one guess each against many usernames.
    t = DAY + timedelta(hours=4, minutes=2)
    for user in ["admin", "test", "oracle", "postgres", "ubuntu", "git", "jenkins", "deploy", "support",
                 "guest", "ftp", "backup", "alice", "bob", "user", "dev", "www-data", "mysql"]:
        t += timedelta(seconds=rng.randint(10, 25))
        prefix = "" if user in STAFF + ["deploy", "backup"] else "invalid user "
        lines.append((t, ssh(t, f"Invalid user {user} from 203.0.113.77 port {rng.randint(40000, 65000)}")
                      if prefix else None))
        lines.append((t, ssh(t, f"Failed password for {prefix}{user} from 203.0.113.77 port "
                                f"{rng.randint(40000, 65000)} ssh2")))

    # Attack 3: a botnet - many addresses, one target account.
    t = DAY + timedelta(hours=6, minutes=30)
    for n in range(1, 16):
        t += timedelta(seconds=rng.randint(5, 30))
        lines.append((t, ssh(t, f"Failed password for admin from 192.0.2.{n * 7} port {rng.randint(40000, 65000)} ssh2")))

    # Attack 4: the attacker eventually gets in (critical!).
    t = DAY + timedelta(hours=22, minutes=47)
    for _ in range(6):
        t += timedelta(seconds=rng.randint(4, 9))
        lines.append((t, ssh(t, f"Failed password for deploy from 203.0.113.99 port {rng.randint(40000, 65000)} ssh2")))
    t += timedelta(seconds=6)
    lines.append((t, ssh(t, f"Accepted password for deploy from 203.0.113.99 port {rng.randint(40000, 65000)} ssh2")))

    # Unrelated noise that the parser must ignore.
    for hour in range(0, 24, 3):
        t = DAY + timedelta(hours=hour)
        lines.append((t, f"{t:%b %d %H:%M:%S} web01 CRON[{rng.randint(1000, 9000)}]: "
                         "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"))

    lines = [l for l in lines if l[1]]
    lines.sort(key=lambda x: x[0])
    (OUT / "linux_auth.log").write_text("\n".join(l for _, l in lines) + "\n", encoding="utf-8")
    return len(lines)


def windows():
    rows = []
    for user in STAFF:
        t = DAY + timedelta(hours=9, minutes=rng.randint(0, 30))
        rows.append((t, 4624, user, rng.choice(OFFICE), 3))
    # RDP password spraying from one address.
    t = DAY + timedelta(hours=3, minutes=10)
    for user in ["Administrator", "alice", "bob", "carol", "dave", "erin", "helpdesk", "scanner",
                 "sqlsvc", "backup", "itadmin", "reception"]:
        for _ in range(2):
            t += timedelta(seconds=rng.randint(15, 40))
            rows.append((t, 4625, user, "203.0.113.120", 10))
    rows.append((t + timedelta(seconds=30), 4740, "Administrator", "-", 0))
    rows.sort(key=lambda r: r[0])
    with open(OUT / "windows_security.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["TimeCreated", "EventId", "TargetUserName", "IpAddress", "LogonType"])
        for t, eid, user, ip, lt in rows:
            w.writerow([t.isoformat(), eid, user, ip, lt])
    return len(rows)


def mfa_portal():
    lines = []

    def log(t, event, user, ip):
        lines.append(f"{t:%Y-%m-%d %H:%M:%S},{rng.randint(100, 999)} {event} user={user!r} ip={ip}")

    t = DAY + timedelta(hours=9)
    for user in ["a.patel", "j.smith", "m.jones"]:
        t += timedelta(minutes=rng.randint(1, 20))
        ip = rng.choice(OFFICE)
        log(t, "PASSWORD_OK", user, ip)
        log(t + timedelta(seconds=12), "LOGIN_SUCCESS", user, ip)
    # The attacker has j.smith's password (phished) but not their phone.
    t = DAY + timedelta(hours=19, minutes=5)
    log(t, "PASSWORD_OK", "j.smith", "198.51.100.200")
    for _ in range(5):
        t += timedelta(seconds=rng.randint(6, 15))
        log(t, "MFA_FAIL", "j.smith", "198.51.100.200")
    log(t, "ACCOUNT_LOCKED", "j.smith", "198.51.100.200")
    (OUT / "mfa_portal_auth.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    print(f"linux_auth.log         {linux():>4} lines")
    print(f"windows_security.csv   {windows():>4} rows")
    print(f"mfa_portal_auth.log    {mfa_portal():>4} lines")
    print(f"Written to {OUT}")
