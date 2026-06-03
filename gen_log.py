#!/usr/bin/env python3
"""Generate a fake SSH auth.log for testing brutewatch.py."""
from datetime import datetime, timedelta
import random

HOST = "mailserver"
SSHD = "sshd[23214]"
NOW = datetime.now().replace(year=2025, month=6, day=3, hour=8, minute=0, second=0)

USERS = ["root", "admin", "ubuntu", "deploy", "git", "nagios"]


def syslog_ts(dt: datetime) -> str:
    return dt.strftime("%b %d %H:%M:%S")


def failed(ts, user, ip):
    user_part = user if random.random() > 0.3 else f"invalid user {user}"
    return f"{syslog_ts(ts)} {HOST} {SSHD}: Failed password for {user_part} from {ip} port {random.randint(10000, 65000)} ssh2"


def accepted(ts, user, ip):
    return f"{syslog_ts(ts)} {HOST} {SSHD}: Accepted password for {user} from {ip} port {random.randint(10000, 65000)} ssh2"


def generate(path: str):
    lines: list[str] = []
    t = NOW

    # 3 IPs — normal failed logins (below threshold of 5)
    for ip_suffix in range(1, 4):
        ip = f"10.0.0.{ip_suffix}"
        attempts = random.randint(1, 3)
        for _ in range(attempts):
            lines.append(failed(t, random.choice(USERS), ip))
            t += timedelta(seconds=random.randint(15, 45))
        t += timedelta(seconds=10)

    # 2 IPs — brute force (10+ failures in < 60s)
    for ip_suffix in range(1, 3):
        ip = f"192.168.50.{ip_suffix}"
        count = random.randint(12, 18)
        for i in range(count):
            lines.append(failed(t, random.choice(USERS), ip))
            t += timedelta(seconds=random.randint(1, 4))

    # 1 IP — brute force then success (compromise)
    ip = "203.0.113.99"
    attacker_user = "admin"
    for _ in range(12):
        lines.append(failed(t, attacker_user, ip))
        t += timedelta(seconds=random.randint(1, 3))
    compromise_ts = t + timedelta(seconds=2)
    lines.append(accepted(compromise_ts, attacker_user, ip))
    t = compromise_ts + timedelta(seconds=5)

    # a few extra random logins afterwards to make it realistic
    for _ in range(5):
        lines.append(failed(t, random.choice(USERS), f"10.0.0.{random.randint(4, 10)}"))
        t += timedelta(seconds=random.randint(60, 300))

    # Interleave timestamps so output is in chronological order
    def sort_key(line: str) -> str:
        return line.split(" ", 3)[0] + " " + line.split(" ", 3)[1] + " " + line.split(" ", 3)[2]

    lines.sort(key=sort_key)

    with open(path, "w") as f:
        for line in lines:
            f.write(line + "\n")

    print(f"Generated {len(lines)} log entries -> {path}")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Generate fake SSH auth.log")
    parser.add_argument("path", nargs="?", default="/tmp/auth.log", help="Output path")
    args = parser.parse_args()
    generate(args.path)
