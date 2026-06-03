# BruteWatch

**BruteWatch** is a lightweight CLI tool that detects SSH brute-force attacks and post-compromise activity by parsing syslog `auth.log` files. It uses a sliding time window to track failed authentication attempts per source IP and alerts when configurable thresholds are exceeded.

---

## Installation

```bash
chmod +x brutewatch.py
./brutewatch.py /var/log/auth.log
```

Requires Python 3.10+ (uses `str | None` union syntax and `defaultdict`). No third-party dependencies.

---

## Usage

```
usage: brutewatch.py [-h] [--window WINDOW] [--threshold THRESHOLD]
                     [--output OUTPUT]
                     path
```

| Argument     | Default | Description                                      |
|--------------|---------|--------------------------------------------------|
| `path`       | —       | Path to SSH auth.log file (positional)           |
| `--window`   | `60`    | Sliding time window in seconds                   |
| `--threshold`| `5`     | Failed attempts within window to trigger alert   |
| `--output`   | —       | Write alerts as JSON to file instead of stdout   |

### Examples

```bash
# Default detection: 5 failures in 60s
./brutewatch.py /var/log/auth.log

# Wide window for slow-and-low attacks
./brutewatch.py /var/log/auth.log --window 300 --threshold 10

# Machine-readable output for SIEM ingestion
./brutewatch.py /var/log/auth.log --output alerts.json
```

---

## Sample Output

```
[ALERT] MEDIUM - 192.168.50.1 - 5 failures (Jun 03 08:04:04 - Jun 03 08:04:12)
[ALERT] HIGH - 192.168.50.1 - 10 failures (Jun 03 08:04:04 - Jun 03 08:04:22)
[ALERT] MEDIUM - 203.0.113.99 - 5 failures (Jun 03 08:05:34 - Jun 03 08:05:41)
[ALERT] HIGH - 203.0.113.99 - 10 failures (Jun 03 08:05:34 - Jun 03 08:05:52)
[CRITICAL] 203.0.113.99 successfully logged in at Jun 03 08:06:02 after brute-force alert
```

JSON output (`--output`):

```json
[
  {
    "ip": "203.0.113.99",
    "fail_count": 10,
    "time_range": "Jun 03 08:05:34 - Jun 03 08:05:52",
    "severity": "HIGH",
    "compromised": true,
    "success_at": "Jun 03 08:06:02"
  }
]
```

---

## Detection Logic

### Sliding Window

Each source IP maintains a deque of failed authentication timestamps. When a new failure arrives, entries older than `--window` seconds are evicted from the front. If the remaining count meets or exceeds `--threshold`, an alert fires. This ensures that only temporally concentrated bursts are flagged, not long-term credential stuffing spread over hours.

A successful login for an IP that has active failures in the deque clears its failure history — the assumption being that legitimate access followed by corrections is not an attack.

### Severity Classification

- **MEDIUM** — 5–9 failures within the window
- **HIGH** — 10+ failures within the window

Severity upgrades are reported as separate alerts (e.g., an IP crossing 5 then 10 failures fires two alerts). This prevents alert fatigue from duplicate notifications while still surfacing escalation.

### Compromise Detection

After the entire log is processed, each alert is cross-referenced against all observed successful logins. If a brute-forcing IP has a successful authentication that occurs **after** the alert's time window, that alert is flagged `compromised: true` and annotated with the success timestamp. A `[CRITICAL]` line is emitted to stdout.

This catches the post-brute-force login that indicates a successful compromise — the moment an attacker gets through.

---

## Testing

A companion generator script is included:

```bash
python3 gen_log.py /tmp/test.log
./brutewatch.py /tmp/test.log --window 120
```

`gen_log.py` produces a synthetic `auth.log` containing normal activity, brute-force bursts, and a simulated compromise, making it easy to validate alerting logic end-to-end.
