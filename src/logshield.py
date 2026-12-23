"""Rule-based SIEM log detector mapping suspicious patterns to MITRE ATT&CK IDs."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SQLI_RE = re.compile(r"(?i)(union\s+select|or\s+1\s*=\s*1|'--\s|drop\s+table)")
XSS_RE = re.compile(r"(?i)(<script|javascript:|onerror\s*=)")
TRAVERSAL_RE = re.compile(r"(?i)(\.\./|\.\.%2f|/etc/passwd)")
FAIL_AUTH_RE = re.compile(r"(?i)(failed password|401 unauthorized|invalid credentials|login failed)")


@dataclass(frozen=True)
class Alert:
    rule_id: str
    mitre_id: str
    severity: str
    source_ip: str
    line: int
    message: str


def analyze_log_lines(lines: List[str], brute_threshold: int = 5) -> List[Alert]:
    alerts: List[Alert] = []
    fail_counts: Dict[str, int] = defaultdict(int)
    brute_alerted: set[str] = set()

    for idx, line in enumerate(lines, start=1):
        ip_m = IP_RE.search(line)
        ip = ip_m.group(0) if ip_m else "unknown"

        if SQLI_RE.search(line):
            alerts.append(Alert("LS001", "T1190", "high", ip, idx, "Potential SQL injection probe detected"))
        if XSS_RE.search(line):
            alerts.append(Alert("LS002", "T1190", "medium", ip, idx, "Potential XSS payload detected"))
        if TRAVERSAL_RE.search(line):
            alerts.append(Alert("LS003", "T1083", "high", ip, idx, "Potential path traversal attempt detected"))
        if FAIL_AUTH_RE.search(line):
            fail_counts[ip] += 1
            if fail_counts[ip] >= brute_threshold and ip not in brute_alerted:
                brute_alerted.add(ip)
                alerts.append(
                    Alert("LS004", "T1110", "high", ip, idx, f"Brute-force threshold reached ({fail_counts[ip]} failed logins)")
                )
    return alerts


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Analyze auth/access logs and emit MITRE-tagged SIEM alerts.")
    parser.add_argument("logfile", type=Path)
    parser.add_argument("--threshold", type=int, default=5)
    args = parser.parse_args()
    lines = args.logfile.read_text(encoding="utf-8", errors="ignore").splitlines()
    alerts = analyze_log_lines(lines, brute_threshold=args.threshold)
    print(json.dumps([asdict(a) for a in alerts], indent=2))


if __name__ == "__main__":
    main()
