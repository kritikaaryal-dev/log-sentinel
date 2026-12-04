# LogSentinel

A Python log analyzer and intrusion detection tool. It reads Linux auth logs, web server access logs and Windows Security events. It detects brute-force attacks, password spraying, web attacks, backdoor accounts and log tampering, and maps every alert to **MITRE ATT&CK**. Results go to the console, JSON, or a self-contained HTML report.

It uses only the Python standard library, so there's nothing to install.

![LogSentinel HTML report](docs/report-screenshot.png)

## Features

- **3 log formats, detected automatically:** Linux `auth.log` / `secure` (classic and ISO timestamps), Apache/Nginx access logs (combined and common), and Windows Security events exported with the included PowerShell script.
- **12 detection rules** mapped to MITRE ATT&CK techniques, with severity levels.
- **Correlation across events:** for example, a successful login from an IP that just brute-forced, or an account created and made admin within minutes.
- **Evidence for every alert:** the original log lines that triggered it.
- **Reports:** colored console output, JSON (for SIEMs or scripts), and an HTML report with charts.
- **Tunable:** thresholds, business hours, privileged groups and an IP allowlist in a JSON config.
- **CI-friendly:** `--fail-on high` returns exit code 2 when serious alerts are found.
- **Tested:** 42 unit tests, plus GitHub Actions on Python 3.10–3.13.

## Detection rules

| Rule ID | Detection | Severity | MITRE ATT&CK |
| --- | --- | --- | --- |
| LS-AUTH-001 | Brute-force logins (5+ failures from one IP in 60 s) | High | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing |
| LS-AUTH-002 | Password spraying (5+ different accounts from one IP in 10 min) | High | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying |
| LS-AUTH-003 | Successful login after brute force | Critical | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force |
| LS-AUTH-004 | Login outside business hours | Low | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |
| LS-PRIV-001 | Risky sudo command (shell, passwd, sudoers, setuid) | Medium | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) Sudo and Sudo Caching |
| LS-PRIV-002 | New local account created | Medium | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account |
| LS-PRIV-003 | Account added to a privileged group | High | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation |
| LS-PRIV-004 | New account given admin rights within 10 min | Critical | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account |
| LS-EVADE-001 | Windows Security log cleared | Critical | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) Clear Windows Event Logs |
| LS-WEB-001 | SQL injection, XSS, path traversal, command injection, sensitive file probes | High / Medium | [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application |
| LS-WEB-002 | Security scanner user agent (sqlmap, Nikto, gobuster ...) | Medium | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Vulnerability Scanning |
| LS-WEB-003 | Directory brute force (20+ 404s from one IP in 60 s) | Medium | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) Wordlist Scanning |

Web attack alerts note whether any request got a `2xx` response, which tells the analyst whether the attack may have worked.

## Quick start

```bash
git clone https://github.com/<your-username>/log-sentinel.git
cd log-sentinel

# Analyze the included sample logs and build an HTML report
python -m logsentinel samples/auth.log samples/access.log samples/windows_security.csv \
    --year 2026 --html report.html
```

Requires Python 3.10 or newer.

## Usage

```
python -m logsentinel FILE [FILE ...] [options]

  -f, --format {auto,auth,web,windows}   log format (default: auto-detect)
  --year YEAR                            year for syslog lines that have none
  -c, --config FILE                      JSON file that overrides thresholds
  --html FILE                            write an HTML report
  --json FILE                            write alerts as JSON
  --min-severity {low,medium,high,critical}
  --fail-on {low,medium,high,critical}   exit code 2 if any alert is at/above this level
  -q, --quiet                            no console output
```

**Examples**

```bash
# Your own server's SSH log (needs read access)
sudo python -m logsentinel /var/log/auth.log

# Only high and critical alerts, saved as JSON
python -m logsentinel /var/log/nginx/access.log --min-severity high --json alerts.json

# Custom thresholds and an allowlist
python -m logsentinel /var/log/auth.log -c config.example.json
```

### Windows events

Run the export script in an **Administrator** PowerShell on the Windows machine, then analyze the CSV:

```powershell
.\scripts\export-windows-events.ps1 -Days 3 -OutFile windows_security.csv
```

```bash
python -m logsentinel windows_security.csv --html report.html
```

## Sample data

`samples/` holds two days of generated logs: normal user activity mixed with seven attack scenarios. These are SSH brute force, password spraying, a brute force that succeeds and is followed by a backdoor account, a gobuster scan, sqlmap SQL injection, manual XSS and path traversal, and a Windows SMB brute force followed by a new admin account and a cleared log. Attacker IPs use the RFC 5737 documentation ranges.

Regenerate them with `python samples/generate_samples.py`.

## Running the tests

```bash
python -m unittest discover -s tests -t . -v
```

## Project structure

```
logsentinel/
  models.py      Event and Alert data classes
  parsers.py     auth, web and Windows parsers + format detection
  detectors.py   detection rules and the rule engine
  report.py      console, JSON and HTML reports
  cli.py         command-line interface
samples/         generated sample logs + generator
scripts/         PowerShell exporter for Windows Security events
tests/           unit tests for parsers, detectors and CLI
```

## How it works

1. **Parse:** each parser turns raw lines into normalized `Event` objects (timestamp, type, source IP, user, original line).
2. **Detect:** every rule receives the time-sorted events. Threshold rules use a sliding time window per source IP and group a burst of activity into one alert instead of one alert per line.
3. **Correlate:** some rules look across events, for example a success after failures from the same IP, or an account creation followed by an admin group change.
4. **Report:** alerts are sorted by severity and time, then written to the chosen outputs.

## Adding a rule

Write a function in `detectors.py` and decorate it with `@rule`:

```python
@rule
def my_rule(events, cfg):
    return [Alert(rule_id="LS-CUSTOM-001", title="...", severity="medium",
                  technique_id="T1059", technique_name="Command and Scripting Interpreter",
                  timestamp=e.timestamp, description="...", evidence=[e])
            for e in events if ...]
```

## Ideas for future work

- Read Sysmon events and Wazuh alert JSON directly
- GeoIP lookup for source IPs
- Output alerts in Sigma or Elastic Common Schema format
- Real-time mode that follows a log file (`tail -f`)

## Disclaimer

Built for learning and for defending systems you own or are authorized to monitor. All sample data is synthetic.

## License

MIT
