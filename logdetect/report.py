"""Turn events and findings into a console summary, JSON or an HTML report."""

import html
import ipaddress
import json
from collections import Counter
from datetime import datetime

from .models import FAILURE, SUCCESS

SEV_COLOURS = {"critical": "\033[95m", "high": "\033[91m", "medium": "\033[93m", "low": "\033[96m"}
RESET = "\033[0m"

# Ranges reserved for documentation and examples (RFC 5737 / RFC 3849): the sample logs use them.
DOC_NETWORKS = [ipaddress.ip_network(n) for n in
                ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def ip_kind(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if addr.is_loopback:
        return "this machine"
    if any(addr in net for net in DOC_NETWORKS):
        return "documentation/test"   # check first: Python also counts these as "private"
    if addr.is_private:
        return "internal"
    return "internet"


def statistics(events):
    failures = [e for e in events if e.outcome == FAILURE]
    return {
        "events": len(events),
        "failures": len(failures),
        "successes": sum(e.outcome == SUCCESS for e in events),
        "first": min((e.time for e in events), default=None),
        "last": max((e.time for e in events), default=None),
        "top_ips": Counter(e.ip for e in failures).most_common(10),
        "top_users": Counter(e.user for e in failures).most_common(10),
        "sources": Counter(e.source for e in events),
    }


# --------------------------------------------------------------------------- console
def console(events, findings, files, colour=True):
    st = statistics(events)
    paint = (lambda sev, text: f"{SEV_COLOURS[sev]}{text}{RESET}") if colour else (lambda sev, text: text)
    out = [
        "",
        "LOG ATTACK DETECTOR",
        "=" * 70,
        f"Files analysed : {', '.join(files)}",
        f"Login events   : {st['events']:,}  ({st['failures']:,} failed, {st['successes']:,} successful)",
    ]
    if st["first"]:
        out.append(f"Time covered   : {st['first']:%Y-%m-%d %H:%M} → {st['last']:%Y-%m-%d %H:%M}")
    counts = Counter(f.severity for f in findings)
    out.append("Findings       : " + (", ".join(
        paint(s, f"{counts[s]} {s}") for s in ("critical", "high", "medium", "low") if counts[s]) or "none"))
    out.append("=" * 70)

    for n, f in enumerate(findings, 1):
        out += [
            "",
            f"[{n}] {paint(f.severity, f.severity.upper())}  {f.title}",
            f"    MITRE ATT&CK : {f.mitre_id} {f.mitre_name}",
            f"    When         : {f.start:%Y-%m-%d %H:%M:%S} → {f.end:%H:%M:%S}",
            f"    What         : {f.summary}",
            f"    Do this      : {f.recommendation}",
        ]
    if st["top_ips"]:
        out += ["", "Top addresses by failed logins:"]
        out += [f"    {ip:<40} {n:>6}  ({ip_kind(ip)})" for ip, n in st["top_ips"][:5]]
    if not findings:
        out += ["", "No attack patterns found with the current thresholds."]
    out.append("")
    return "\n".join(out)


# --------------------------------------------------------------------------- JSON
def to_json(events, findings, files):
    st = statistics(events)
    return json.dumps({
        "generated": datetime.now().isoformat(timespec="seconds"),
        "files": files,
        "summary": {
            "events": st["events"], "failures": st["failures"], "successes": st["successes"],
            "first": st["first"].isoformat() if st["first"] else None,
            "last": st["last"].isoformat() if st["last"] else None,
            "findings": dict(Counter(f.severity for f in findings)),
        },
        "top_ips": [{"ip": ip, "failures": n, "kind": ip_kind(ip)} for ip, n in st["top_ips"]],
        "top_users": [{"user": u, "failures": n} for u, n in st["top_users"]],
        "findings": [f.to_dict() for f in findings],
    }, indent=2)


# --------------------------------------------------------------------------- HTML
CSS = """
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
color:#16212b;background:#f3f6f8;line-height:1.5}.wrap{max-width:1000px;margin:0 auto;padding:32px 20px}
h1{margin:0 0 4px}h2{margin:32px 0 12px;font-size:1.2rem}.muted{color:#5a6875}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:20px}
.card{background:#fff;border:1px solid #dde3e8;border-radius:12px;padding:16px}
.card b{display:block;font-size:1.6rem}.finding{background:#fff;border:1px solid #dde3e8;
border-left:6px solid var(--c);border-radius:10px;padding:16px 18px;margin-bottom:12px}
.finding h3{margin:0 0 6px;font-size:1.05rem}.badge{display:inline-block;padding:1px 9px;border-radius:999px;
color:#fff;background:var(--c);font-size:.75rem;font-weight:700;text-transform:uppercase;margin-right:8px}
.critical{--c:#7b1fa2}.high{--c:#c62828}.medium{--c:#ef6c00}.low{--c:#0277bd}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #dde3e8;border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid #eef1f4}th{background:#f8fafb;font-size:.85rem}
details{margin-top:8px}summary{cursor:pointer;color:#0e5e54}pre{background:#0f1720;color:#d7e0e8;padding:12px;
border-radius:8px;overflow-x:auto;font-size:.8rem}dl{display:grid;grid-template-columns:max-content 1fr;
gap:2px 14px;margin:8px 0 0}dt{font-weight:600}dd{margin:0}a{color:#0e5e54}
"""


def to_html(events, findings, files, max_evidence=50):
    st = statistics(events)
    e = html.escape  # every value from a log file is escaped: logs are attacker-controlled
    counts = Counter(f.severity for f in findings)
    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>Log Attack Detector report</title><style>{CSS}</style></head><body><div class='wrap'>",
        "<h1>Log Attack Detector report</h1>",
        f"<p class='muted'>Generated {datetime.now():%Y-%m-%d %H:%M} · Files: {e(', '.join(files))}</p>",
    ]
    if st["first"]:
        parts.append(f"<p class='muted'>Logs cover {st['first']:%Y-%m-%d %H:%M} to {st['last']:%Y-%m-%d %H:%M}</p>")
    parts.append("<div class='cards'>")
    parts.append(f"<div class='card'>Login events<b>{st['events']:,}</b></div>")
    parts.append(f"<div class='card'>Failed logins<b>{st['failures']:,}</b></div>")
    for sev in ("critical", "high", "medium", "low"):
        parts.append(f"<div class='card {sev}' style='border-top:4px solid var(--c)'>"
                     f"{sev.title()} findings<b>{counts[sev]}</b></div>")
    parts.append("</div><h2>Findings</h2>")
    if not findings:
        parts.append("<p>No attack patterns found with the current thresholds.</p>")
    for n, f in enumerate(findings, 1):
        d = f.to_dict(max_evidence)
        parts.append(
            f"<div class='finding {f.severity}'><h3><span class='badge'>{e(f.severity)}</span>"
            f"{n}. {e(f.title)}</h3><p>{e(f.summary)}</p><dl>"
            f"<dt>MITRE ATT&amp;CK</dt><dd><a href='{e(d['mitre']['url'])}' rel='noopener noreferrer'>"
            f"{e(f.mitre_id)} {e(f.mitre_name)}</a></dd>"
            f"<dt>When</dt><dd>{f.start:%Y-%m-%d %H:%M:%S} → {f.end:%Y-%m-%d %H:%M:%S}</dd>"
            f"<dt>Addresses</dt><dd>{e(', '.join(f.ips[:15]))}{' …' if len(f.ips) > 15 else ''}</dd>"
            f"<dt>Accounts</dt><dd>{e(', '.join(f.users[:15]))}{' …' if len(f.users) > 15 else ''}</dd>"
            f"<dt>Recommended</dt><dd>{e(f.recommendation)}</dd></dl>"
            f"<details><summary>Evidence ({len(f.events)} events"
            f"{f', first {max_evidence} shown' if len(f.events) > max_evidence else ''})</summary>"
            f"<pre>{e(chr(10).join(ev.raw or ev.short() for ev in f.events[:max_evidence]))}</pre></details></div>")
    if st["top_ips"]:
        parts.append("<h2>Top addresses by failed logins</h2><table><tr><th>IP address</th><th>Failed logins</th>"
                     "<th>Type</th></tr>")
        parts += [f"<tr><td>{e(ip)}</td><td>{n:,}</td><td>{e(ip_kind(ip))}</td></tr>" for ip, n in st["top_ips"]]
        parts.append("</table>")
    if st["top_users"]:
        parts.append("<h2>Most targeted accounts</h2><table><tr><th>Account</th><th>Failed logins</th></tr>")
        parts += [f"<tr><td>{e(u)}</td><td>{n:,}</td></tr>" for u, n in st["top_users"]]
        parts.append("</table>")
    parts.append("<p class='muted' style='margin-top:32px'>Severity: <b>critical</b> = an attacker may already "
                 "have access · <b>high</b> = active attack · <b>medium</b> = suspicious · <b>low</b> = "
                 "defences triggered.</p></div></body></html>")
    return "".join(parts)
