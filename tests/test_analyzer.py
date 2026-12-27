"""Tests unitaires de analyzer.py (bibliothèque standard unittest).

Lancement depuis la racine du projet :
    python3 -m unittest discover -s tests -v
"""

import sys
import unittest
from pathlib import Path

# Permet d'importer analyzer.py situé à la racine du projet.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer import detect_brute_force, parse_line, summarize  # noqa: E402


def failed_line(time, user="root", ip="203.0.113.45"):
    return (
        "Dec 27 {} serveur sshd[1301]: Failed password for {} "
        "from {} port 42001 ssh2".format(time, user, ip)
    )


class TestParsing(unittest.TestCase):
    def test_parse_failed_password(self):
        event = parse_line(failed_line("11:20:19", user="root"))
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, "failed")
        self.assertEqual(event.user, "root")
        self.assertEqual(event.ip, "203.0.113.45")
        self.assertEqual(event.timestamp, "Dec 27 11:20:19")

    def test_parse_failed_for_invalid_user(self):
        line = (
            "Dec 27 11:20:07 serveur sshd[1301]: Failed password for "
            "invalid user admin from 203.0.113.45 port 42001 ssh2"
        )
        event = parse_line(line)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, "failed")
        self.assertEqual(event.user, "admin")

    def test_parse_invalid_user(self):
        line = (
            "Dec 27 11:20:05 serveur sshd[1301]: Invalid user admin "
            "from 203.0.113.45 port 42001"
        )
        event = parse_line(line)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, "invalid_user")
        self.assertEqual(event.user, "admin")
        self.assertEqual(event.ip, "203.0.113.45")

    def test_parse_accepted_password(self):
        line = (
            "Dec 27 09:02:11 serveur sshd[1201]: Accepted password for "
            "moadh from 192.0.2.10 port 51022 ssh2"
        )
        event = parse_line(line)
        self.assertIsNotNone(event)
        self.assertEqual(event.event_type, "accepted")
        self.assertEqual(event.user, "moadh")
        self.assertEqual(event.ip, "192.0.2.10")

    def test_unrecognized_line_returns_none(self):
        self.assertIsNone(parse_line("ceci n'est pas une ligne de log"))
        self.assertIsNone(parse_line(""))
        self.assertIsNone(
            parse_line(
                "Dec 27 09:00:00 serveur CRON[999]: (root) CMD (run-parts)"
            )
        )


class TestBruteForceDetection(unittest.TestCase):
    def test_triggers_at_threshold(self):
        # 5 échecs en 4 minutes depuis la même IP, seuil par défaut = 5.
        times = ["11:20:00", "11:21:00", "11:22:00", "11:23:00", "11:24:00"]
        events = [parse_line(failed_line(t)) for t in times]
        alerts = detect_brute_force(events, threshold=5, window_minutes=10)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].ip, "203.0.113.45")
        self.assertEqual(alerts[0].count, 5)

    def test_does_not_trigger_below_threshold(self):
        # 4 échecs seulement : sous le seuil de 5, aucune alerte.
        times = ["11:20:00", "11:21:00", "11:22:00", "11:23:00"]
        events = [parse_line(failed_line(t)) for t in times]
        alerts = detect_brute_force(events, threshold=5, window_minutes=10)
        self.assertEqual(alerts, [])

    def test_does_not_trigger_when_spread_outside_window(self):
        # 5 échecs mais étalés sur 40 minutes : jamais 5 dans la même
        # fenêtre de 10 minutes.
        times = ["11:00:00", "11:10:01", "11:20:02", "11:30:03", "11:40:04"]
        events = [parse_line(failed_line(t)) for t in times]
        alerts = detect_brute_force(events, threshold=5, window_minutes=10)
        self.assertEqual(alerts, [])

    def test_counts_are_per_ip(self):
        # 3 échecs depuis une IP + 3 depuis une autre : aucune IP
        # n'atteint le seuil de 5.
        events = [
            parse_line(failed_line("11:20:0{}".format(i), ip="203.0.113.45"))
            for i in range(3)
        ] + [
            parse_line(failed_line("11:20:1{}".format(i), ip="203.0.113.99"))
            for i in range(3)
        ]
        alerts = detect_brute_force(events, threshold=5, window_minutes=10)
        self.assertEqual(alerts, [])


class TestSummary(unittest.TestCase):
    def test_top_ips_counting(self):
        lines = [
            failed_line("11:20:00", ip="203.0.113.45"),
            failed_line("11:20:10", ip="203.0.113.45"),
            failed_line("11:20:20", ip="203.0.113.45"),
            failed_line("11:20:30", ip="203.0.113.99"),
            (
                "Dec 27 09:02:11 serveur sshd[1201]: Accepted password "
                "for moadh from 192.0.2.10 port 51022 ssh2"
            ),
        ]
        events = [parse_line(line) for line in lines]
        summary = summarize(events, alerts=[])
        self.assertEqual(summary["total_events"], 5)
        self.assertEqual(summary["failed"], 4)
        self.assertEqual(summary["accepted"], 1)
        self.assertEqual(
            summary["top_ips"][0], {"ip": "203.0.113.45", "count": 3}
        )
        self.assertEqual(
            summary["top_targeted_users"][0], {"user": "root", "count": 4}
        )


if __name__ == "__main__":
    unittest.main()
