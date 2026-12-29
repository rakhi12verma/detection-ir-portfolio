"""Parse OpenSSH auth logs to count failed logins and unique usernames per IP."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Iterable

FAILED_SSH_RE = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\S+)"
)


def parse_failed_ssh_logins(
    lines: Iterable[str],
    min_failures: int = 1,
) -> list[dict[str, object]]:
    """Return failed SSH login counts and sorted unique usernames per IP.

    Malformed or non-matching lines (including Accepted password events) are
    safely ignored without raising exceptions.
    """
    fail_counts: Counter[str] = Counter()
    users_by_ip: dict[str, set[str]] = defaultdict(set)

    for line in lines:
        match = FAILED_SSH_RE.search(line)
        if not match:
            continue
        user, ip = match.groups()
        fail_counts[ip] += 1
        users_by_ip[ip].add(user)

    results: list[dict[str, object]] = []
    for ip, count in fail_counts.most_common():
        if count >= min_failures:
            results.append(
                {
                    "ip": ip,
                    "failures": count,
                    "unique_users": sorted(users_by_ip[ip]),
                }
            )
    return results


if __name__ == "__main__":
    sample_logs = [
        "Dec 29 02:10:01 web-01 sshd[101]: Failed password for invalid user admin from 198.51.100.14 port 44120 ssh2",
        "Dec 29 02:10:03 web-01 sshd[102]: Failed password for root from 198.51.100.14 port 44122 ssh2",
        "Dec 29 02:10:05 web-01 sshd[103]: Failed password for invalid user admin from 198.51.100.14 port 44125 ssh2",
        "CORRUPTED LOG LINE -- missing fields",
        "Dec 29 02:10:08 web-01 sshd[104]: Accepted password for deploy from 10.20.1.5 port 51200 ssh2",
        "Dec 29 02:10:12 web-01 sshd[105]: Failed password for root from 203.0.113.77 port 33910 ssh2",
    ]
    for entry in parse_failed_ssh_logins(sample_logs, min_failures=2):
        print(f"{entry['ip']} | failures={entry['failures']} | unique_users={entry['unique_users']}")
