from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from logshield import analyze_log_lines


class TestLogShield(unittest.TestCase):
    def test_detects_mitre_attack_patterns(self) -> None:
        lines = [
            "2026-12-23 10:00:01 GET /search?q=1' UNION SELECT * FROM users -- from 203.0.113.10",
            "2026-12-23 10:00:02 GET /assets/../../etc/passwd from 203.0.113.11",
            "2026-12-23 10:00:03 GET /c?m=<script>alert(1)</script> from 203.0.113.12",
            *[f"2026-12-23 10:01:0{i} Failed password for admin from 198.51.100.7" for i in range(5)],
        ]
        alerts = analyze_log_lines(lines, brute_threshold=5)
        rules = {a.rule_id for a in alerts}
        self.assertEqual(rules, {"LS001", "LS002", "LS003", "LS004"})
        mitre = {a.mitre_id for a in alerts}
        self.assertEqual(mitre, {"T1190", "T1083", "T1110"})


if __name__ == "__main__":
    unittest.main()
