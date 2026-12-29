"""Unit tests for soar-automation/ssh_fail_parser.py."""

import importlib.util
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "ssh_fail_parser.py"
SPEC = importlib.util.spec_from_file_location("ssh_fail_parser", MODULE_PATH)
assert SPEC and SPEC.loader
ssh_fail_parser = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ssh_fail_parser)

SAMPLE_LOGS = [
    "Dec 29 02:10:01 web-01 sshd[101]: Failed password for invalid user admin from 198.51.100.14 port 44120 ssh2",
    "Dec 29 02:10:03 web-01 sshd[102]: Failed password for root from 198.51.100.14 port 44122 ssh2",
    "Dec 29 02:10:05 web-01 sshd[103]: Failed password for invalid user admin from 198.51.100.14 port 44125 ssh2",
    "CORRUPTED LOG LINE -- missing fields",
    "Dec 29 02:10:08 web-01 sshd[104]: Accepted password for deploy from 10.20.1.5 port 51200 ssh2",
    "Dec 29 02:10:12 web-01 sshd[105]: Failed password for root from 203.0.113.77 port 33910 ssh2",
]


def test_counts_and_skips_malformed_lines():
    results = ssh_fail_parser.parse_failed_ssh_logins(SAMPLE_LOGS)
    assert results == [
        {"ip": "198.51.100.14", "failures": 3, "unique_users": ["admin", "root"]},
        {"ip": "203.0.113.77", "failures": 1, "unique_users": ["root"]},
    ]


def test_min_failures_filter():
    results = ssh_fail_parser.parse_failed_ssh_logins(SAMPLE_LOGS, min_failures=2)
    assert results == [
        {"ip": "198.51.100.14", "failures": 3, "unique_users": ["admin", "root"]},
    ]
