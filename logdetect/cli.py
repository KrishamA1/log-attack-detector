"""Command-line interface: python -m logdetect LOGFILE [LOGFILE ...]"""

import argparse
import glob
import sys
from pathlib import Path

from . import parsers, report
from .rules import Settings, run_all


def expand(patterns):
    """Expand wildcards ourselves, because Windows shells pass '*.log' through unchanged."""
    files = []
    for p in patterns:
        matches = sorted(glob.glob(p)) or [p]
        files += [m for m in matches if m not in files]
    return files


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    d = Settings()
    parser = argparse.ArgumentParser(
        prog="logdetect",
        description="Find brute-force, password-spraying and account-takeover attacks in login logs.")
    parser.add_argument("files", nargs="+", help="log files (Linux auth.log, Windows CSV export, MFA portal log)")
    parser.add_argument("--format", choices=["auto", "linux", "windows", "mfa-portal"], default="auto",
                        help="log format (default: detect automatically)")
    parser.add_argument("--year", type=int, help="year for Linux logs that do not include one (default: this year)")
    parser.add_argument("--html", metavar="FILE", help="also write an HTML report to FILE")
    parser.add_argument("--json", metavar="FILE", help="also write a JSON report to FILE ('-' for the screen)")
    parser.add_argument("--no-colour", action="store_true", help="plain output without colours")
    t = parser.add_argument_group("detection thresholds")
    t.add_argument("--window", type=int, default=d.window_minutes, help=f"time window in minutes ({d.window_minutes})")
    t.add_argument("--brute-force", type=int, default=d.brute_force_failures,
                   help=f"failures for one account from one IP ({d.brute_force_failures})")
    t.add_argument("--spray", type=int, default=d.spray_accounts,
                   help=f"different accounts tried by one IP ({d.spray_accounts})")
    t.add_argument("--distributed", type=int, default=d.distributed_ips,
                   help=f"different IPs failing on one account ({d.distributed_ips})")
    t.add_argument("--compromise", type=int, default=d.compromise_failures,
                   help=f"failures before a success to flag it ({d.compromise_failures})")
    t.add_argument("--mfa", type=int, default=d.mfa_failures,
                   help=f"wrong MFA codes after a correct password ({d.mfa_failures})")
    args = parser.parse_args(argv)

    settings = Settings(args.window, args.brute_force, args.spray, args.distributed, args.compromise, args.mfa)
    events, used = [], []
    for path in expand(args.files):
        if not Path(path).is_file():
            print(f"error: file not found: {path}", file=sys.stderr)
            return 2
        fmt, evts = parsers.load(path, args.format, args.year)
        print(f"Read {len(evts):>6,} login events from {path} ({fmt})", file=sys.stderr)
        events += evts
        used.append(path)

    findings = run_all(events, settings)

    if args.json == "-":
        print(report.to_json(events, findings, used))
    else:
        print(report.console(events, findings, used, colour=not args.no_colour and sys.stdout.isatty()))
        if args.json:
            Path(args.json).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json).write_text(report.to_json(events, findings, used), encoding="utf-8")
            print(f"JSON report written to {args.json}")
    if args.html:
        Path(args.html).parent.mkdir(parents=True, exist_ok=True)
        Path(args.html).write_text(report.to_html(events, findings, used), encoding="utf-8")
        print(f"HTML report written to {args.html}  (open it in your browser)")

    return 1 if findings else 0
