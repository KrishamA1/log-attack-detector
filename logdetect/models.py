"""The common shape every log line is turned into, whatever system it came from."""

from dataclasses import dataclass, field
from datetime import datetime

SUCCESS, FAILURE, LOCKOUT = "success", "failure", "lockout"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Event:
    time: datetime
    source: str          # "linux", "windows" or "mfa-portal"
    outcome: str         # SUCCESS, FAILURE or LOCKOUT
    user: str
    ip: str
    stage: str = "password"   # "password" or "mfa" (second factor)
    file: str = ""
    line_no: int = 0
    raw: str = ""

    def short(self):
        return f"{self.time:%Y-%m-%d %H:%M:%S}  {self.outcome:<8} user={self.user!r} ip={self.ip}  [{self.source}]"


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    mitre_id: str
    mitre_name: str
    summary: str
    recommendation: str
    events: list = field(default_factory=list)

    @property
    def start(self):
        return self.events[0].time

    @property
    def end(self):
        return self.events[-1].time

    @property
    def ips(self):
        return sorted({e.ip for e in self.events})

    @property
    def users(self):
        return sorted({e.user for e in self.events})

    def to_dict(self, max_evidence=20):
        return {
            "rule": self.rule, "title": self.title, "severity": self.severity,
            "mitre": {"id": self.mitre_id, "name": self.mitre_name,
                      "url": f"https://attack.mitre.org/techniques/{self.mitre_id.replace('.', '/')}/"},
            "summary": self.summary, "recommendation": self.recommendation,
            "start": self.start.isoformat(), "end": self.end.isoformat(),
            "event_count": len(self.events), "ips": self.ips, "users": self.users,
            "evidence": [e.short() for e in self.events[:max_evidence]],
        }
