# Log Attack Detector

**Reads login logs from Linux servers, Windows computers and web apps, and finds the attacks hiding in them: brute force, password spraying, botnets and, most importantly, attackers who actually got in.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white) ![No dependencies](https://img.shields.io/badge/dependencies-none-2e7d32) [![tests](https://github.com/KrishamA1/log-attack-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/KrishamA1/log-attack-detector/actions/workflows/tests.yml) ![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-c62828)

![HTML report](docs/report-screenshot.png)

---

## Contents
1. [What is this?](#what-is-this)
2. [Why does it matter?](#why-does-it-matter)
3. [What attacks does it find?](#what-attacks-does-it-find)
4. [Getting started (step by step)](#getting-started-step-by-step)
5. [How to use it](#how-to-use-it)
6. [Reading the results](#reading-the-results)
7. [How it works (technical)](#how-it-works-technical)
8. [Project structure](#project-structure)
9. [Running the tests](#running-the-tests)
10. [Limitations and ideas](#limitations-and-ideas)
11. [Glossary](#glossary)

---

## What is this?

Every time someone logs in, or fails to, computers write a line in a **log file**, a bit like a visitor book at a reception desk. A busy server writes thousands of these lines a day. Attacks are buried among them, but nobody can read them all by hand.

This tool reads those logs for you and answers one question: **"Is anyone trying to break in, and did they succeed?"** It produces:
- a clear summary in the terminal
- an **HTML report** you can open in any browser and send to a manager
- a **JSON file** for other tools

It understands three kinds of log:
| Log | Where it comes from |
|---|---|
| **Linux SSH** (`/var/log/auth.log`, `/var/log/secure`) | Remote logins to Linux servers. These are attacked constantly on the internet. |
| **Windows Security log** (events 4624, 4625 and 4740) | Windows PCs and servers, including Remote Desktop. A script to export them is included. |
| **MFA Payroll Portal audit log** | The audit log from my [MFA Payroll Portal](https://github.com/KrishamA1/mfa-payroll-portal) project |

## Why does it matter?

Spotting login attacks in logs is the **everyday work of a Security Operations Centre (SOC)**. It's one of the first things a junior security analyst does. Commercial tools called SIEMs (Splunk, Microsoft Sentinel and others) do this at scale. This project shows the same thinking in a small, readable program you can run on your own.

## What attacks does it find?

| Severity | Finding | What it looks like | MITRE ATT&CK |
|---|---|---|---|
| 🟣 Critical | **Possible account compromise** | A run of failed logins, then a **successful** one for the same account. The attacker may have guessed the password. | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |
| 🟣 Critical | **Password known to an attacker** | Someone got past the password step but kept entering wrong MFA codes. The password itself is no longer secret. | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force |
| 🔴 High | **Brute force** | Many wrong passwords for **one account** from **one address** | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing |
| 🔴 High | **Password spraying** | One address trying a common password against **many accounts**. This avoids triggering lockouts. | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying |
| 🟠 Medium | **Distributed attack** | **Many addresses** (often a botnet) attacking **one account**. Blocking a single address won't stop it. | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force |
| 🔵 Low | **Account lockout** | An account was locked. The defences worked, but someone was trying. | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force |

**MITRE ATT&CK** is a free, worldwide catalogue of how attackers behave, used by security teams everywhere. Labelling each finding with its technique ID means any analyst instantly knows what kind of attack it is.

## Getting started (step by step)

You need **Python 3.10 or newer** ([python.org](https://www.python.org/downloads/); on Windows tick **"Add Python to PATH"**). **No extra packages are needed**: the tool uses only Python's built-in library.

```bash
git clone https://github.com/KrishamA1/log-attack-detector.git
cd log-attack-detector
```
(Or click **Code → Download ZIP** on GitHub and unzip it.)

**Try it straight away on the sample logs:**
```bash
python -m logdetect samples/linux_auth.log
```

## How to use it

### Analyse one or more log files
```bash
python -m logdetect samples/linux_auth.log
python -m logdetect samples/*                                   # all samples together
python -m logdetect /var/log/auth.log --html report.html        # on a real Linux server
```

### Create a report you can share
```bash
python -m logdetect samples/* --html report.html --json report.json
```
Open `report.html` in your browser. Each finding has an **Evidence** section you can expand to see the exact log lines behind it.

### Analyse your own Windows computer
Open PowerShell **as Administrator** (reading the Security log needs this), then run:
```powershell
.\tools\export_windows_logons.ps1 -Days 7 -Out my_logons.csv
python -m logdetect my_logons.csv --html my_report.html
```

### Tune the sensitivity
| Option | Default | Meaning |
|---|---|---|
| `--window` | 10 | Time window in minutes. Events must happen this close together. |
| `--brute-force` | 10 | Failures for one account from one address |
| `--spray` | 5 | Different accounts tried by one address |
| `--distributed` | 5 | Different addresses failing on one account |
| `--compromise` | 3 | Failures just before a success that make it suspicious |
| `--mfa` | 3 | Wrong MFA codes after a correct password |
| `--year` | this year | Year for Linux logs, which don't record one |
| `--format` | auto | Force `linux`, `windows` or `mfa-portal` if detection guesses wrong |

### Example output (from the bundled samples)
```
LOG ATTACK DETECTOR
======================================================================
Login events   : 159  (133 failed, 24 successful)
Time covered   : 2026-12-20 02:14 → 2026-12-20 22:47
Findings       : 2 critical, 3 high, 1 medium, 2 low
======================================================================

[1] CRITICAL  Password for 'j.smith' is probably known to an attacker
    MITRE ATT&CK : T1110 Brute Force (second factor)
    What         : 5 wrong MFA codes for 'j.smith' from 198.51.100.200 in under a minute.
                   Reaching the code step means the password was correct.
    Do this      : Reset the password for 'j.smith' now. MFA stopped this attack, but the
                   password is no longer secret.

[2] CRITICAL  Possible account compromise: 'deploy'
    MITRE ATT&CK : T1078 Valid Accounts
    What         : 'deploy' logged in successfully from 203.0.113.99 straight after 6 failed
                   attempts in under a minute (from 203.0.113.99).

[3] HIGH  Brute-force attack on account 'root'
    What         : 60 failed logins for 'root' from 203.0.113.45 in 5 minutes.
...
```

**Exit codes**, so the tool can be scheduled or used in scripts:
- `0`: nothing found
- `1`: findings were reported
- `2`: a file couldn't be read

## Reading the results

- **Critical:** treat it as a possible break-in. Contact the account owner, reset the password and check what the account did.
- **High:** an active attack. Block the address, and check that the targeted accounts have strong passwords and MFA.
- **Medium:** suspicious, so look into it. For distributed attacks, protect the account itself, because blocking single addresses won't work.
- **Low:** for information. Your defences (such as account lockout) did their job.

The **"Top addresses"** table labels each IP address:
- **internal:** on your own network
- **internet:** outside your network
- **this machine:** the computer itself
- **documentation/test:** a range reserved for examples, which is what the samples use

## How it works (technical)

```
 log files ──► parsers ──► Events ──► detection rules ──► Findings ──► console / HTML / JSON
              (3 formats)  (one common shape)  (sliding time windows)   (MITRE-mapped)
```

1. **Parsing (`logdetect/parsers.py`).** Each format has its own reader that turns lines into one common `Event`: time, user, IP, outcome (success, failure or lockout) and stage (password or MFA). Anything else in the log is ignored, such as cron jobs or sudo.
   - **Linux:** reads both the classic `Dec 20 02:14:03` timestamp and the newer ISO 8601 one, IPv4 and IPv6, and `invalid user` attempts.
   - **Windows:** CSV with flexible column names. Local SYSTEM logons are skipped as noise.
   - **MFA portal:** usernames are read safely with `ast.literal_eval`, so a username crafted to fake extra log lines stays a single event.
   - **New Year:** classic Linux lines have no year, so when the dates jump from December back to January, the year is moved on.
2. **Detection (`logdetect/rules.py`).** Rules use a **sliding time window**: "10 failures within 10 minutes", not "10 failures ever". That way someone who mistypes once a week is never flagged. Overlapping windows are merged, so one long attack becomes one finding, not hundreds. Spraying and distributed attacks count **distinct** accounts or addresses inside the window.
3. **Reporting (`logdetect/report.py`).** Findings are sorted by severity. In the HTML report, every value from a log is **HTML-escaped**. Attackers control what ends up in logs (usernames, for example), so a username like `<script>` must never run in the analyst's browser. A test checks this.

## Project structure
```
log-attack-detector/
├── logdetect/
│   ├── parsers.py        Readers for Linux, Windows and MFA portal logs
│   ├── rules.py          Detection rules and thresholds
│   ├── report.py         Console, JSON and HTML output
│   ├── models.py         Event and Finding data types
│   └── cli.py            Command-line interface
├── samples/              Example logs with planted attacks (safe, made-up data)
├── tools/
│   ├── generate_samples.py         Recreates the sample logs
│   └── export_windows_logons.ps1   Exports your Windows logon events to CSV
├── docs/                 Example HTML and JSON reports, screenshot
└── tests/                27 automated tests
```

All IP addresses in the samples come from ranges **reserved for documentation** (RFC 5737), so they never point at a real person or company.

## Running the tests
```bash
pip install pytest
python -m pytest -v
```
The 27 tests check:
- every log format, including edge cases: IPv6, ISO timestamps, year rollover, and usernames with quotes or fake newlines
- that every rule triggers when it should and stays silent for normal behaviour, such as one typo followed by a successful login, or failures spread over days
- that the whole tool finds every attack planted in the samples
- that the HTML report can't be used to inject script into the analyst's browser

## Limitations and ideas
- It works on log **files** after the event. A real SIEM watches logs live.
- Time zones are taken as written in each log, so logs from different time zones aren't aligned.
- Thresholds are fixed numbers. Learning what's "normal" for each user (baselining) would catch subtler attacks.
- **Ideas:** live monitoring (`tail -f`), adding attacker IPs to a firewall automatically, enriching IPs with geolocation or threat-intelligence feeds, and "impossible travel" detection.

## Glossary
| Term | Meaning |
|---|---|
| **Log** | A file where a system records what happened, one line per event |
| **SSH** | The standard way to log in to a Linux server remotely |
| **Brute force** | Guessing passwords over and over until one works |
| **Password spraying** | Trying one or two common passwords against many accounts, to avoid lockouts |
| **Botnet** | A network of hacked computers that an attacker controls, often used to spread attacks across many addresses |
| **SOC** | Security Operations Centre: the team that watches for and responds to attacks |
| **SIEM** | Security Information and Event Management: software that collects logs and raises alerts |
| **MITRE ATT&CK** | A public catalogue of attacker techniques, each with an ID like T1110 |
| **False positive** | An alert about something that turns out to be harmless |

---
Built by [Krisham Rai](https://github.com/KrishamA1), MSc Advanced Cybersecurity, Cardiff Metropolitan University.
