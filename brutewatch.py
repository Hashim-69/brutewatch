#!/usr/bin/env python3
import argparse
import json
import re
import sys
from datetime import datetime, timedelta
from collections import defaultdict, deque

FAIL_RE = re.compile(
    r"(\w{3}\s+\d+\s+\d+:\d+:\d+).*sshd\[\d+\]:\s+Failed\s+password\s+for\s+(?:invalid\s+user\s+)?\S+\s+from\s+(\S+)"
)
SUCCESS_RE = re.compile(
    r"(\w{3}\s+\d+\s+\d+:\d+:\d+).*sshd\[\d+\]:\s+Accepted\s+password\s+for\s+\S+\s+from\s+(\S+)"
)


def parse_ts(text: str) -> datetime | None:
    try:
        return datetime.strptime(
            f"{datetime.now().year} {text}", "%Y %b %d %H:%M:%S"
        )
    except ValueError:
        return None


def severity(count: int) -> str:
    return "HIGH" if count >= 10 else "MEDIUM"


def main():
    parser = argparse.ArgumentParser(
        description="Parse SSH auth.log and detect brute-force activity."
    )
    parser.add_argument("path", help="Path to SSH auth.log file")
    parser.add_argument(
        "--window", type=int, default=60, help="Sliding time window in seconds"
    )
    parser.add_argument(
        "--threshold", type=int, default=5, help="Max failed attempts before alert"
    )
    parser.add_argument("--output", help="Optional JSON output file path")
    args = parser.parse_args()

    fails: dict[str, deque[datetime]] = defaultdict(deque)
    alerts: list[dict] = []
    last_sev: dict[str, str] = {}
    successes: dict[str, list[datetime]] = defaultdict(list)

    try:
        with open(args.path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue

                m = FAIL_RE.search(line)
                if m:
                    ts = parse_ts(m.group(1))
                    ip = m.group(2)
                    if ts is None:
                        continue
                    q = fails[ip]
                    q.append(ts)
                    cutoff = ts - timedelta(seconds=args.window)
                    while q and q[0] < cutoff:
                        q.popleft()
                    if len(q) >= args.threshold:
                        sev = severity(len(q))
                        prev = last_sev.get(ip)
                        if prev is None or (prev == "MEDIUM" and sev == "HIGH"):
                            last_sev[ip] = sev
                            time_range = f"{q[0].strftime('%b %d %H:%M:%S')} - {q[-1].strftime('%b %d %H:%M:%S')}"
                            alert = {
                                "ip": ip,
                                "fail_count": len(q),
                                "time_range": time_range,
                                "severity": sev,
                            }
                            alerts.append(alert)
                            print(
                                f"[ALERT] {sev} - {ip} - {alert['fail_count']} failures "
                                f"({alert['time_range']})"
                            )
                    continue
                m = SUCCESS_RE.search(line)
                if m:
                    ts = parse_ts(m.group(1))
                    ip = m.group(2)
                    if ts is not None:
                        successes[ip].append(ts)
                        if ip in fails:
                            fails[ip].clear()

    except FileNotFoundError:
        print(f"Error: file not found: {args.path}", file=sys.stderr)
        sys.exit(1)

    crit_printed: set[str] = set()
    for alert in alerts:
        ip = alert["ip"]
        if ip in successes:
            end = datetime.strptime(
                f"{datetime.now().year} {alert['time_range'].split(' - ')[1]}",
                "%Y %b %d %H:%M:%S",
            )
            for sts in successes[ip]:
                if sts > end:
                    alert["compromised"] = True
                    alert["success_at"] = sts.strftime("%b %d %H:%M:%S")
                    if ip not in crit_printed:
                        crit_printed.add(ip)
                        print(
                            f"[CRITICAL] {ip} successfully logged in at "
                            f"{alert['success_at']} after brute-force alert"
                        )
                    break

    if args.output:
        with open(args.output, "w") as fo:
            json.dump(alerts, fo, indent=2)


if __name__ == "__main__":
    main()
