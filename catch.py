#!/usr/bin/env python3
"""Authentication anomaly detector for Project 3.

Run:
    python3 catch.py code/auth_events.csv --truth code/ground_truth.csv
"""

from __future__ import annotations

import argparse
import csv
import math
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path


@dataclass(frozen=True)
class AuthEvent:
    ts: datetime
    user: str
    event: str
    result: str
    role: str
    country: str
    city: str
    lat: float
    lon: float
    src_ip: str

    @property
    def key(self) -> tuple[str, str]:
        return self.ts.isoformat(timespec="seconds"), self.user


@dataclass(frozen=True)
class Alert:
    ts: datetime
    user: str
    detector: str
    reason: str

    @property
    def key(self) -> tuple[str, str]:
        return self.ts.isoformat(timespec="seconds"), self.user


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


def load_events(path: Path) -> list[AuthEvent]:
    events: list[AuthEvent] = []
    with path.open(newline="") as fh:
        for line_no, row in enumerate(csv.DictReader(fh), start=2):
            try:
                events.append(
                    AuthEvent(
                        ts=parse_ts(row["ts"]),
                        user=row["user"].strip(),
                        event=row["event"].strip(),
                        result=row["result"].strip(),
                        role=row["role"].strip(),
                        country=row["country"].strip(),
                        city=row["city"].strip(),
                        lat=float(row["lat"]),
                        lon=float(row["lon"]),
                        src_ip=row["src_ip"].strip(),
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                print(f"Skipping malformed line {line_no}: {exc}")
    return sorted(events, key=lambda event: event.ts)


def load_truth(path: Path) -> dict[tuple[str, str], str]:
    truth: dict[tuple[str, str], str] = {}
    with path.open(newline="") as fh:
        for row in csv.DictReader(fh):
            if row.get("label") == "malicious":
                truth[(row["ts"], row["user"])] = row.get("attack_type", "malicious")
    return truth


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    radius_km = 6371.0
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = (
        math.sin(dphi / 2) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    )
    return 2 * radius_km * math.asin(math.sqrt(a))


def detect_impossible_travel(events: list[AuthEvent], max_kmh: float) -> list[Alert]:
    alerts: list[Alert] = []
    previous_login: dict[str, AuthEvent] = {}
    logins = [
        event
        for event in events
        if event.event == "login" and event.result == "success"
    ]

    for event in logins:
        previous = previous_login.get(event.user)
        if previous is not None:
            hours = (event.ts - previous.ts).total_seconds() / 3600.0
            if hours > 0:
                km = haversine_km(previous.lat, previous.lon, event.lat, event.lon)
                kmh = km / hours
                if kmh > max_kmh:
                    alerts.append(
                        Alert(
                            event.ts,
                            event.user,
                            "impossible_travel",
                            (
                                f"{previous.city}->{event.city} in "
                                f"{hours * 60:.0f} minutes, {kmh:.0f} km/h"
                            ),
                        )
                    )
        previous_login[event.user] = event
    return alerts


def detect_off_hours_privileged(
    events: list[AuthEvent],
    business_start: int,
    business_end: int,
) -> list[Alert]:
    alerts: list[Alert] = []
    service_users = {
        event.user
        for event in events
        if event.role == "service" or event.user.startswith("svc_")
    }

    for event in events:
        hour = event.ts.hour
        in_business_hours = business_start <= hour < business_end
        if (
            event.role == "admin"
            and event.result == "success"
            and not in_business_hours
            and event.user not in service_users
        ):
            alerts.append(
                Alert(
                    event.ts,
                    event.user,
                    "off_hours_admin",
                    f"successful admin {event.event} at {event.ts.strftime('%H:%M')}",
                )
            )
    return alerts


def detect_bruteforce_and_spray(
    events: list[AuthEvent],
    account_failure_threshold: int,
    spray_account_threshold: int,
    window_minutes: int,
) -> list[Alert]:
    failures = [
        event
        for event in events
        if event.event == "login" and event.result == "failure"
    ]
    window = timedelta(minutes=window_minutes)
    alerts: list[Alert] = []
    alerted_bruteforce_users: set[str] = set()

    failures_by_user: dict[str, list[AuthEvent]] = defaultdict(list)
    failures_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in failures:
        failures_by_user[event.user].append(event)
        failures_by_ip[event.src_ip].append(event)

    for user, user_failures in failures_by_user.items():
        user_failures.sort(key=lambda event: event.ts)
        for start_index, first_event in enumerate(user_failures):
            cluster = [
                event
                for event in user_failures[start_index:]
                if event.ts - first_event.ts <= window
            ]
            if len(cluster) >= account_failure_threshold and user not in alerted_bruteforce_users:
                alerts.append(
                    Alert(
                        first_event.ts,
                        user,
                        "brute_force",
                        (
                            f"{len(cluster)} failed logins for one user within "
                            f"{window_minutes} minutes from {first_event.src_ip}"
                        ),
                    )
                )
                alerted_bruteforce_users.add(user)
                break

    brute_force_keys = {alert.key for alert in alerts}
    for src_ip, ip_failures in failures_by_ip.items():
        ip_failures.sort(key=lambda event: event.ts)
        for start_index, first_event in enumerate(ip_failures):
            cluster = [
                event
                for event in ip_failures[start_index:]
                if event.ts - first_event.ts <= window
            ]
            users = {event.user for event in cluster}
            if len(users) >= spray_account_threshold:
                seen_users: set[str] = set()
                for event in cluster:
                    if event.user in seen_users or event.key in brute_force_keys:
                        continue
                    seen_users.add(event.user)
                    alerts.append(
                        Alert(
                            event.ts,
                            event.user,
                            "password_spray",
                            (
                                f"{len(users)} accounts had failures from {src_ip} "
                                f"within {window_minutes} minutes"
                            ),
                        )
                    )
                break
    return alerts


def detect_privilege_escalation(events: list[AuthEvent]) -> list[Alert]:
    alerts: list[Alert] = []
    prior_roles: dict[str, str] = {}

    for event in events:
        previous_role = prior_roles.get(event.user)
        if (
            event.event == "roleassign"
            and event.result == "success"
            and event.role == "admin"
            and previous_role == "user"
        ):
            alerts.append(
                Alert(
                    event.ts,
                    event.user,
                    "privilege_escalation",
                    "user account received admin role after prior user-level activity",
                )
            )
        if event.result == "success":
            prior_roles[event.user] = event.role
    return alerts


def deduplicate_alerts(alerts: list[Alert]) -> list[Alert]:
    best_by_key: dict[tuple[str, str], Alert] = {}
    priority = {
        "privilege_escalation": 0,
        "impossible_travel": 1,
        "off_hours_admin": 2,
        "brute_force": 3,
        "password_spray": 4,
    }
    for alert in alerts:
        existing = best_by_key.get(alert.key)
        if existing is None or priority[alert.detector] < priority[existing.detector]:
            best_by_key[alert.key] = alert
    return sorted(best_by_key.values(), key=lambda alert: (alert.ts, alert.user))


def write_alerts(path: Path, alerts: list[Alert], truth: dict[tuple[str, str], str]) -> None:
    with path.open("w", newline="") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=["ts", "user", "detector", "label", "truth_type", "reason"],
        )
        writer.writeheader()
        for alert in alerts:
            writer.writerow(
                {
                    "ts": alert.ts.isoformat(timespec="seconds"),
                    "user": alert.user,
                    "detector": alert.detector,
                    "label": "true_positive" if alert.key in truth else "false_positive",
                    "truth_type": truth.get(alert.key, ""),
                    "reason": alert.reason,
                }
            )


def score(alerts: list[Alert], truth: dict[tuple[str, str], str]) -> None:
    alert_keys = {alert.key for alert in alerts}
    truth_keys = set(truth)
    true_positives = alert_keys & truth_keys
    false_positives = alert_keys - truth_keys
    false_negatives = truth_keys - alert_keys

    precision = len(true_positives) / len(alert_keys) if alert_keys else 0.0
    recall = len(true_positives) / len(truth_keys) if truth_keys else 0.0

    print("Alerts")
    print("------")
    for alert in alerts:
        print(
            f"{alert.ts.isoformat(timespec='seconds')}  {alert.user:12}  "
            f"{alert.detector:20}  {alert.reason}"
        )
    print()
    print("Score")
    print("-----")
    print(f"precision: {precision:.3f} ({len(true_positives)}/{len(alert_keys)})")
    print(f"recall:    {recall:.3f} ({len(true_positives)}/{len(truth_keys)})")
    print()
    print_named("False positives", false_positives, {})
    print_named("False negatives", false_negatives, truth)


def print_named(
    title: str,
    keys: set[tuple[str, str]],
    truth: dict[tuple[str, str], str],
) -> None:
    print(title)
    print("-" * len(title))
    if not keys:
        print("none")
        return
    for ts, user in sorted(keys):
        suffix = f" ({truth[(ts, user)]})" if (ts, user) in truth else ""
        print(f"{ts}  {user}{suffix}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Project 3 auth anomaly detector")
    parser.add_argument("events_csv", type=Path)
    parser.add_argument("--truth", type=Path, required=True)
    parser.add_argument("--max-kmh", type=float, default=900.0)
    parser.add_argument("--business-start", type=int, default=8)
    parser.add_argument("--business-end", type=int, default=18)
    parser.add_argument("--account-failure-threshold", type=int, default=6)
    parser.add_argument("--spray-account-threshold", type=int, default=5)
    parser.add_argument("--failure-window-minutes", type=int, default=30)
    parser.add_argument("--alerts-out", type=Path, default=Path("labeled_output.csv"))
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    events = load_events(args.events_csv)
    truth = load_truth(args.truth)

    alerts: list[Alert] = []
    alerts.extend(detect_impossible_travel(events, args.max_kmh))
    alerts.extend(
        detect_off_hours_privileged(events, args.business_start, args.business_end)
    )
    alerts.extend(
        detect_bruteforce_and_spray(
            events,
            args.account_failure_threshold,
            args.spray_account_threshold,
            args.failure_window_minutes,
        )
    )
    alerts.extend(detect_privilege_escalation(events))
    alerts = deduplicate_alerts(alerts)

    score(alerts, truth)
    write_alerts(args.alerts_out, alerts, truth)
    print()
    print(f"wrote labeled alerts to {args.alerts_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
