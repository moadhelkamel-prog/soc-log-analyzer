#!/usr/bin/env python3
"""Analyseur de logs d'authentification SSH (format Linux auth.log).

Projet personnel d'apprentissage : il lit les lignes sshd d'un fichier
auth.log, compte les réussites et les échecs de connexion, repère les
adresses IP et les comptes les plus ciblés, et signale les rafales
d'échecs qui ressemblent à une attaque par force brute.

Aucune dépendance externe : uniquement la bibliothèque standard Python.
"""

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

# Horodatage syslog au début de chaque ligne, par exemple :
# Dec 27 10:15:23 serveur sshd[1234]: Failed password for root from ...
# Le format syslog classique ne contient pas l'année ; on utilise donc
# l'année courante uniquement pour comparer les heures entre elles
# (fenêtre de détection). Voir la section "Limites" du README.
TIMESTAMP_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<message>.*)$"
)

FAILED_RE = re.compile(
    r"^Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+"
)
ACCEPTED_RE = re.compile(
    r"^Accepted password for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)
INVALID_USER_RE = re.compile(
    r"^Invalid user (?P<user>\S+) from (?P<ip>\S+) port \d+"
)

# (expression régulière, type d'événement) dans l'ordre à essayer.
PATTERNS = (
    (FAILED_RE, "failed"),
    (ACCEPTED_RE, "accepted"),
    (INVALID_USER_RE, "invalid_user"),
)


@dataclass
class Event:
    """Un événement d'authentification extrait d'une ligne de log."""

    timestamp: str  # tel qu'écrit dans le log, ex. "Dec 27 10:15:23"
    moment: datetime  # même instant, pour les calculs de fenêtre
    event_type: str  # "failed", "accepted" ou "invalid_user"
    user: str
    ip: str


@dataclass
class Alert:
    """Une rafale d'échecs dépassant le seuil pour une adresse IP."""

    ip: str
    count: int
    first_seen: str
    last_seen: str
    users: list = field(default_factory=list)


def parse_line(line):
    """Analyse une ligne de log.

    Renvoie un Event, ou None si la ligne n'est pas une ligne sshd
    reconnue (autre service, commentaire, ligne vide, etc.).
    """
    match = TIMESTAMP_RE.match(line.strip())
    if not match:
        return None

    message = match.group("message")
    for pattern, event_type in PATTERNS:
        found = pattern.match(message)
        if found:
            timestamp = "{} {} {}".format(
                match.group("month"), match.group("day"), match.group("time")
            )
            try:
                moment = datetime.strptime(
                    "{} {}".format(datetime.now().year, timestamp),
                    "%Y %b %d %H:%M:%S",
                )
            except ValueError:
                return None
            return Event(
                timestamp=timestamp,
                moment=moment,
                event_type=event_type,
                user=found.group("user"),
                ip=found.group("ip"),
            )
    return None


def parse_file(path):
    """Lit un fichier de log et renvoie la liste des événements reconnus."""
    events = []
    with open(path, encoding="utf-8", errors="replace") as log_file:
        for line in log_file:
            event = parse_line(line)
            if event is not None:
                events.append(event)
    return events


def detect_brute_force(events, threshold=5, window_minutes=10):
    """Détecte les rafales d'échecs de mot de passe par adresse IP.

    Pour chaque IP, on regarde uniquement les événements "failed",
    triés par heure. Si au moins `threshold` échecs tiennent dans une
    fenêtre de `window_minutes` minutes, on crée une alerte pour cette
    IP, avec la fenêtre la plus dense trouvée.

    Les lignes "Invalid user" ne sont pas comptées ici : dans un vrai
    auth.log, une tentative sur un compte inexistant produit souvent
    une ligne "Invalid user" PUIS une ligne "Failed password for
    invalid user ..." pour la même tentative. Compter les deux
    doublerait le nombre d'échecs.
    """
    failures_by_ip = defaultdict(list)
    for event in events:
        if event.event_type == "failed":
            failures_by_ip[event.ip].append(event)

    window_seconds = window_minutes * 60
    alerts = []
    for ip, failures in failures_by_ip.items():
        failures.sort(key=lambda event: event.moment)

        # Fenêtre glissante : pour chaque échec de départ, on avance
        # tant que les échecs suivants restent dans la fenêtre.
        best_start = 0
        best_count = 0
        end = 0
        for start in range(len(failures)):
            if end < start:
                end = start
            while (
                end + 1 < len(failures)
                and (failures[end + 1].moment - failures[start].moment).total_seconds()
                <= window_seconds
            ):
                end += 1
            count = end - start + 1
            if count > best_count:
                best_count = count
                best_start = start

        if best_count >= threshold:
            burst = failures[best_start : best_start + best_count]
            alerts.append(
                Alert(
                    ip=ip,
                    count=best_count,
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    users=sorted({event.user for event in burst}),
                )
            )

    # Alertes les plus grosses en premier, puis par IP pour un ordre stable.
    alerts.sort(key=lambda alert: (-alert.count, alert.ip))
    return alerts


def summarize(events, alerts, top=5):
    """Construit le résumé chiffré affiché et exporté en JSON."""
    failed = [e for e in events if e.event_type == "failed"]
    accepted = [e for e in events if e.event_type == "accepted"]
    invalid = [e for e in events if e.event_type == "invalid_user"]

    # "Ciblés" = comptes visés par un échec ou une tentative sur un
    # compte inexistant.
    targeted_users = Counter(e.user for e in failed + invalid)
    ip_counter = Counter(e.ip for e in events)

    return {
        "total_events": len(events),
        "failed": len(failed),
        "accepted": len(accepted),
        "invalid_user": len(invalid),
        "top_ips": [
            {"ip": ip, "count": count}
            for ip, count in ip_counter.most_common(top)
        ],
        "top_targeted_users": [
            {"user": user, "count": count}
            for user, count in targeted_users.most_common(top)
        ],
        "alerts": [
            {
                "ip": alert.ip,
                "failed_count": alert.count,
                "first_seen": alert.first_seen,
                "last_seen": alert.last_seen,
                "targeted_users": alert.users,
            }
            for alert in alerts
        ],
    }


def print_summary(summary, threshold, window_minutes):
    """Affiche le résumé dans le terminal."""
    print("=== Résumé ===")
    print("Événements analysés : {}".format(summary["total_events"]))
    print("Échecs de mot de passe (Failed) : {}".format(summary["failed"]))
    print("Connexions acceptées (Accepted) : {}".format(summary["accepted"]))
    print("Utilisateurs invalides (Invalid user) : {}".format(summary["invalid_user"]))

    print("\n=== Adresses IP les plus actives ===")
    if summary["top_ips"]:
        for entry in summary["top_ips"]:
            print("  {} : {}".format(entry["ip"], entry["count"]))
    else:
        print("  (aucune)")

    print("\n=== Comptes les plus ciblés ===")
    if summary["top_targeted_users"]:
        for entry in summary["top_targeted_users"]:
            print("  {} : {}".format(entry["user"], entry["count"]))
    else:
        print("  (aucun)")

    print(
        "\n=== Alertes force brute (>= {} échecs en {} min par IP) ===".format(
            threshold, window_minutes
        )
    )
    if summary["alerts"]:
        for alert in summary["alerts"]:
            print(
                "  [ALERTE] {} : {} échecs entre {} et {} (comptes visés : {})".format(
                    alert["ip"],
                    alert["failed_count"],
                    alert["first_seen"],
                    alert["last_seen"],
                    ", ".join(alert["targeted_users"]),
                )
            )
    else:
        print("  Aucune alerte.")


def write_json_report(summary, path):
    """Écrit le résumé complet dans un fichier JSON."""
    with open(path, "w", encoding="utf-8") as report:
        json.dump(summary, report, indent=2, ensure_ascii=False)
        report.write("\n")


def write_csv_report(events, path):
    """Écrit un fichier CSV avec une ligne par événement reconnu."""
    with open(path, "w", encoding="utf-8", newline="") as report:
        writer = csv.writer(report)
        writer.writerow(["timestamp", "event_type", "user", "source_ip"])
        for event in events:
            writer.writerow(
                [event.timestamp, event.event_type, event.user, event.ip]
            )


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Analyse un fichier auth.log (lignes sshd) et détecte les "
            "rafales d'échecs de connexion ressemblant à de la force brute."
        )
    )
    parser.add_argument("logfile", help="chemin du fichier de log à analyser")
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="nombre d'échecs déclenchant une alerte (défaut : 5)",
    )
    parser.add_argument(
        "--window",
        type=int,
        default=10,
        help="fenêtre de détection en minutes (défaut : 10)",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=5,
        help="nombre d'IP et de comptes affichés dans les classements (défaut : 5)",
    )
    parser.add_argument(
        "--json",
        metavar="FICHIER",
        help="écrire aussi le rapport complet au format JSON dans ce fichier",
    )
    parser.add_argument(
        "--csv",
        metavar="FICHIER",
        help="écrire aussi la liste des événements au format CSV dans ce fichier",
    )
    args = parser.parse_args(argv)

    if args.threshold < 1:
        parser.error("--threshold doit être supérieur ou égal à 1")
    if args.window < 1:
        parser.error("--window doit être supérieur ou égal à 1")
    if args.top < 1:
        parser.error("--top doit être supérieur ou égal à 1")

    if not Path(args.logfile).is_file():
        print(
            "Erreur : fichier introuvable : {}".format(args.logfile),
            file=sys.stderr,
        )
        return 2

    events = parse_file(args.logfile)
    alerts = detect_brute_force(events, args.threshold, args.window)
    summary = summarize(events, alerts, top=args.top)

    print_summary(summary, args.threshold, args.window)

    if args.json:
        write_json_report(summary, args.json)
        print("\nRapport JSON écrit dans {}".format(args.json))
    if args.csv:
        write_csv_report(events, args.csv)
        print("Rapport CSV écrit dans {}".format(args.csv))

    return 0


if __name__ == "__main__":
    sys.exit(main())
