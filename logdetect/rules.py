"""Detection rules.

Each rule looks for a pattern of login events that is typical of an attack
and returns Findings. Every finding is mapped to a MITRE ATT&CK technique,
the industry-standard catalogue of attacker behaviour, so an analyst
immediately knows what kind of attack it is and where to read more.

Rules use a sliding time window: "5 failures within 10 minutes" rather than
"5 failures ever", so a user who mistypes their password once a week is
not flagged.
"""

from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta

from .models import FAILURE, LOCKOUT, SUCCESS, Finding


@dataclass
class Settings:
    window_minutes: int = 10
    brute_force_failures: int = 10     # failures, same IP and same account
    spray_accounts: int = 5            # different accounts tried by one IP
    distributed_ips: int = 5           # different IPs failing against one account
    compromise_failures: int = 3       # failures right before a successful login
    mfa_failures: int = 3              # wrong second-factor codes after a correct password

    @property
    def window(self):
        return timedelta(minutes=self.window_minutes)


def sliding_bursts(events, threshold, window, distinct=None):
    """Return groups of events where at least `threshold` events (or distinct
    values of `distinct(event)`) happen within `window`. Overlapping windows
    are merged into one burst, so a long attack is reported once."""
    events = sorted(events, key=lambda e: e.time)
    bursts, current, start = [], None, 0
    for end in range(len(events)):
        while events[end].time - events[start].time > window:
            start += 1
        in_window = events[start:end + 1]
        size = len({distinct(e) for e in in_window}) if distinct else len(in_window)
        if size >= threshold:
            if current is not None and start <= current[1]:
                current = (current[0], end)
            else:
                if current is not None:
                    bursts.append(current)
                current = (start, end)
    if current is not None:
        bursts.append(current)
    return [events[a:b + 1] for a, b in bursts]


def _group(events, key):
    groups = defaultdict(list)
    for e in events:
        groups[key(e)].append(e)
    return groups


def _span(evts):
    minutes = (evts[-1].time - evts[0].time).total_seconds() / 60
    return f"{minutes:.0f} minute{'s' if round(minutes) != 1 else ''}" if minutes >= 1 else "under a minute"


# --------------------------------------------------------------------------- rules
def brute_force(events, s):
    """Many wrong passwords for ONE account from ONE address."""
    failures = [e for e in events if e.outcome == FAILURE and e.stage == "password"]
    findings = []
    for (ip, user), evts in _group(failures, lambda e: (e.ip, e.user)).items():
        for burst in sliding_bursts(evts, s.brute_force_failures, s.window):
            findings.append(Finding(
                "brute_force", f"Brute-force attack on account '{user}'", "high",
                "T1110.001", "Brute Force: Password Guessing",
                f"{len(burst)} failed logins for '{user}' from {ip} in {_span(burst)}.",
                f"Block {ip} at the firewall, check '{user}' has a strong password and MFA, "
                "and consider rate limiting or fail2ban.",
                burst))
    return findings


def password_spray(events, s):
    """One address trying a few passwords against MANY accounts (avoids lockouts)."""
    failures = [e for e in events if e.outcome == FAILURE and e.stage == "password"]
    findings = []
    for ip, evts in _group(failures, lambda e: e.ip).items():
        for burst in sliding_bursts(evts, s.spray_accounts, s.window, distinct=lambda e: e.user):
            accounts = sorted({e.user for e in burst})
            findings.append(Finding(
                "password_spray", f"Password spraying from {ip}", "high",
                "T1110.003", "Brute Force: Password Spraying",
                f"{ip} tried {len(accounts)} different accounts ({len(burst)} attempts) in {_span(burst)}: "
                f"{', '.join(accounts[:8])}"
                f"{f' and {len(accounts) - 8} more' if len(accounts) > 8 else ''}.",
                f"Block {ip}. Check whether any of these accounts logged in successfully afterwards, "
                "and make sure every account uses MFA.",
                burst))
    return findings


def distributed_attack(events, s):
    """MANY addresses failing against ONE account (a botnet hiding behind many IPs)."""
    failures = [e for e in events if e.outcome == FAILURE and e.stage == "password"]
    findings = []
    for user, evts in _group(failures, lambda e: e.user).items():
        for burst in sliding_bursts(evts, s.distributed_ips, s.window, distinct=lambda e: e.ip):
            ips = sorted({e.ip for e in burst})
            findings.append(Finding(
                "distributed_attack", f"Distributed attack on account '{user}'", "medium",
                "T1110", "Brute Force",
                f"{len(ips)} different IP addresses failed to log in as '{user}' "
                f"({len(burst)} attempts) in {_span(burst)}.",
                f"Blocking single IPs will not stop this. Protect '{user}' with MFA, consider "
                "disabling password logins for it (keys or SSO only), and review the source networks.",
                burst))
    return findings


def success_after_failures(events, s):
    """A successful login straight after a run of failures: the attacker may have got in."""
    ordered = sorted(events, key=lambda e: e.time)
    findings = []
    recent = defaultdict(list)  # user -> recent password failures
    for e in ordered:
        if e.outcome == FAILURE and e.stage == "password":
            recent[e.user].append(e)
        elif e.outcome == SUCCESS:
            window = [f for f in recent[e.user] if e.time - f.time <= s.window]
            if len(window) >= s.compromise_failures:
                findings.append(Finding(
                    "success_after_failures", f"Possible account compromise: '{e.user}'", "critical",
                    "T1078", "Valid Accounts",
                    f"'{e.user}' logged in successfully from {e.ip} straight after {len(window)} failed "
                    f"attempts in {_span(window + [e])} (from {', '.join(sorted({f.ip for f in window}))}).",
                    f"Confirm with the owner of '{e.user}' that this login was really them. If not: "
                    "reset the password, end their sessions and investigate what the account did.",
                    window + [e]))
            recent[e.user] = []
    return findings


def mfa_guessing(events, s):
    """Correct password, then wrong second-factor codes: the password is known to someone."""
    mfa_failures = [e for e in events if e.outcome == FAILURE and e.stage == "mfa"]
    findings = []
    for user, evts in _group(mfa_failures, lambda e: e.user).items():
        for burst in sliding_bursts(evts, s.mfa_failures, s.window):
            findings.append(Finding(
                "mfa_guessing", f"Password for '{user}' is probably known to an attacker", "critical",
                "T1110", "Brute Force (second factor)",
                f"{len(burst)} wrong MFA codes for '{user}' from {', '.join(sorted({e.ip for e in burst}))} "
                f"in {_span(burst)}. Reaching the code step means the password was correct.",
                f"Reset the password for '{user}' now. MFA stopped this attack, but the password is "
                "no longer secret.",
                burst))
    return findings


def lockouts(events, s):
    """Accounts that were locked because of too many failures."""
    locks = [e for e in events if e.outcome == LOCKOUT]
    findings = []
    for user, evts in _group(locks, lambda e: e.user).items():
        findings.append(Finding(
            "account_lockout", f"Account '{user}' was locked out", "low",
            "T1110", "Brute Force",
            f"'{user}' was locked {len(evts)} time(s). Lockout means the defences worked, "
            "but someone was trying.",
            "Check the findings above for the attack that caused it. If it is an attack on a "
            "real person's account, warn them about phishing.",
            evts))
    return findings


RULES = [success_after_failures, mfa_guessing, brute_force, password_spray, distributed_attack, lockouts]


def run_all(events, settings=None):
    from .models import SEVERITY_ORDER
    settings = settings or Settings()
    findings = [f for rule in RULES for f in rule(events, settings)]
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.start))
