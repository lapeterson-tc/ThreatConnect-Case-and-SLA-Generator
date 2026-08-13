#!/usr/bin/env python3
"""
ThreatConnect custom metric demo-data generator.

Ensures a set of custom metrics exists in the organization, then populates them
across a window of 1 to 90 days so reporting dashboards have realistic
data to graph.

Metrics are created as:
    dataType    Sum      (every posted value adds into the interval's bucket)
    interval    Daily
    keyedValues false
    description same as the metric name

Volume per metric per day is drawn randomly -- 1-10 on weekdays, 1-2 on
weekends -- and posted as that many increments of 1, each stamped at a
plausible time inside the day. Because the data type is Sum, the day's bucket
totals to the drawn count.

Uses the v2 REST API; custom metrics are not exposed in v3.

Usage:
    python tc_metric_generator.py --days 30 --dry-run
    python tc_metric_generator.py --days 30
    python tc_metric_generator.py --create-only
    python tc_metric_generator.py --days 7 --seed 42 --workers 6
    python tc_metric_generator.py --cleanup runs/metrics-20260812-101500.jsonl
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import random
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote, urlencode

try:
    import requests
except ImportError:  # pragma: no cover
    sys.exit("Missing dependency: pip install requests")


# --------------------------------------------------------------------------
# Static configuration
# --------------------------------------------------------------------------

# Accepted --days / TC_TIMEFRAME_DAYS range, ending today.
MIN_TIMEFRAME_DAYS = 1
MAX_TIMEFRAME_DAYS = 90
DEFAULT_TIMEFRAME_DAYS = 30

METRIC_NAMES: list[str] = [
    "CTI Reports Generated",
    "RFIs Answered",
    "ServiceNow Tickets Generated",
    "Threat Hunts Run",
    "CVEs Shared with Vulnerability Team",
]

# Per the API: dataType is one of Average, Count, First, Last, Max, Min, Sum;
# interval is one of Hourly, Daily, Weekly, Monthly, Yearly.
METRIC_DATA_TYPE = "Sum"
METRIC_INTERVAL = "Daily"
METRIC_KEYED_VALUES = False

VALID_DATA_TYPES = {"Average", "Count", "First", "Last", "Max", "Min", "Sum"}
VALID_INTERVALS = {"Hourly", "Daily", "Weekly", "Monthly", "Yearly"}

# API-enforced field limits.
NAME_MAX_LEN = 45
DESCRIPTION_MAX_LEN = 500

# Hour-of-day weights (UTC) for when a data point lands. Biased toward US
# business hours; tune via TC_PEAK_HOUR_START / TC_PEAK_HOUR_END.
DEFAULT_PEAK_HOUR_START = 13  # 13:00 UTC ~ 09:00 ET
DEFAULT_PEAK_HOUR_END = 23    # 23:00 UTC ~ 19:00 ET

API_BASE = "/api/v2/customMetrics"


# --------------------------------------------------------------------------
# Environment / config
# --------------------------------------------------------------------------

def _parse_env_value(value: str) -> str:
    """
    Parse the right-hand side of a .env assignment.

    A quoted value is taken verbatim and anything after the closing quote is
    discarded. An unquoted value is truncated at the first ' #', so trailing
    comments don't end up in the value. A '#' with no leading whitespace is
    kept, since it's legitimate inside secrets and tokens -- quote the value
    if it contains ' #'.
    """
    value = value.strip()
    if value[:1] in ("\"", "'"):
        quote_char = value[0]
        end = value.find(quote_char, 1)
        if end != -1:
            return value[1:end]
        return value[1:]
    for marker in (" #", "\t#"):
        idx = value.find(marker)
        if idx != -1:
            value = value[:idx]
    return value.strip()


def load_dotenv(path: Path) -> None:
    """Minimal .env loader. Real environment variables always win."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), _parse_env_value(value))


def env_list(name: str, default: list[str]) -> list[str]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        sys.exit(
            f"{name} must be a whole number, got {raw!r}. "
            f"If that came from your .env, quote the value or move the "
            f"comment onto its own line."
        )


def timeframe_days(raw: str | int) -> int:
    """argparse type for --days: any whole number of days in range."""
    try:
        days = int(raw)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"must be a whole number, got {raw!r}")
    if not MIN_TIMEFRAME_DAYS <= days <= MAX_TIMEFRAME_DAYS:
        raise argparse.ArgumentTypeError(
            f"must be between {MIN_TIMEFRAME_DAYS} and {MAX_TIMEFRAME_DAYS}, "
            f"got {days}"
        )
    return days


def env_timeframe_days() -> int:
    """Default for --days, taken from TC_TIMEFRAME_DAYS and range-checked."""
    days = env_int("TC_TIMEFRAME_DAYS", DEFAULT_TIMEFRAME_DAYS)
    try:
        return timeframe_days(days)
    except argparse.ArgumentTypeError as exc:
        sys.exit(f"TC_TIMEFRAME_DAYS {exc}.")


@dataclass
class Config:
    base_url: str
    api_token: str | None
    access_id: str | None
    secret_key: str | None
    verify_tls: bool
    weekday_min: int
    weekday_max: int
    weekend_min: int
    weekend_max: int
    peak_hour_start: int
    peak_hour_end: int
    metric_names: list[str] = field(default_factory=list)
    data_type: str = METRIC_DATA_TYPE
    interval: str = METRIC_INTERVAL

    @classmethod
    def from_env(cls) -> "Config":
        base_url = os.environ.get("TC_API_URL", "").strip().rstrip("/")
        if not base_url:
            sys.exit(
                "TC_API_URL is not set. Point it at your instance, "
                "e.g. TC_API_URL=https://app.threatconnect.com"
            )
        if not base_url.startswith("https://"):
            sys.exit("TC_API_URL must use https://")

        token = os.environ.get("TC_API_TOKEN", "").strip() or None
        access_id = os.environ.get("TC_API_ACCESS_ID", "").strip() or None
        secret_key = os.environ.get("TC_API_SECRET_KEY", "").strip() or None
        if not token and not (access_id and secret_key):
            sys.exit(
                "No credentials found. Set either TC_API_TOKEN, or both "
                "TC_API_ACCESS_ID and TC_API_SECRET_KEY."
            )

        data_type = os.environ.get("TC_METRIC_DATA_TYPE", "").strip() or METRIC_DATA_TYPE
        interval = os.environ.get("TC_METRIC_INTERVAL", "").strip() or METRIC_INTERVAL
        if data_type not in VALID_DATA_TYPES:
            sys.exit(
                f"TC_METRIC_DATA_TYPE must be one of "
                f"{', '.join(sorted(VALID_DATA_TYPES))}; got {data_type!r}."
            )
        if interval not in VALID_INTERVALS:
            sys.exit(
                f"TC_METRIC_INTERVAL must be one of "
                f"{', '.join(sorted(VALID_INTERVALS))}; got {interval!r}."
            )

        names = env_list("TC_METRIC_NAMES", METRIC_NAMES)
        seen: set[str] = set()
        unique: list[str] = []
        for name in names:
            if len(name) > NAME_MAX_LEN:
                sys.exit(
                    f"Metric name {name!r} is {len(name)} characters; the API "
                    f"limit is {NAME_MAX_LEN}."
                )
            key = name.lower()
            if key in seen:
                continue
            seen.add(key)
            unique.append(name)
        if not unique:
            sys.exit("TC_METRIC_NAMES resolved to an empty list.")

        return cls(
            base_url=base_url,
            api_token=token,
            access_id=access_id,
            secret_key=secret_key,
            verify_tls=os.environ.get("TC_VERIFY_TLS", "true").lower() != "false",
            weekday_min=env_int("TC_METRIC_WEEKDAY_MIN", 1),
            weekday_max=env_int("TC_METRIC_WEEKDAY_MAX", 10),
            weekend_min=env_int("TC_METRIC_WEEKEND_MIN", 1),
            weekend_max=env_int("TC_METRIC_WEEKEND_MAX", 2),
            peak_hour_start=env_int("TC_PEAK_HOUR_START", DEFAULT_PEAK_HOUR_START),
            peak_hour_end=env_int("TC_PEAK_HOUR_END", DEFAULT_PEAK_HOUR_END),
            metric_names=unique,
            data_type=data_type,
            interval=interval,
        )


# --------------------------------------------------------------------------
# API client
# --------------------------------------------------------------------------

class TCError(RuntimeError):
    def __init__(self, status: int, body: str, method: str, path: str):
        super().__init__(f"{method} {path} -> HTTP {status}: {body[:600]}")
        self.status = status
        self.body = body


class TCClient:
    """Thin ThreatConnect v2 client supporting TC-Token and HMAC auth."""

    MAX_ATTEMPTS = 5

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self._local = threading.local()

    @property
    def session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is None:
            session = requests.Session()
            session.headers.update({
                "Content-Type": "application/json",
                "Accept": "application/json",
            })
            self._local.session = session
        return session

    def _auth_headers(self, method: str, path_with_query: str) -> dict[str, str]:
        if self.cfg.api_token:
            return {"Authorization": f"TC-Token {self.cfg.api_token}"}
        timestamp = str(int(time.time()))
        to_sign = f"{path_with_query}:{method.upper()}:{timestamp}"
        digest = hmac.new(
            self.cfg.secret_key.encode("utf-8"),
            to_sign.encode("utf-8"),
            hashlib.sha256,
        ).digest()
        signature = base64.b64encode(digest).decode("utf-8")
        return {
            "Timestamp": timestamp,
            "Authorization": f"TC {self.cfg.access_id}:{signature}",
        }

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
        idempotent: bool = True,
    ) -> dict[str, Any]:
        """
        `path` is the API path below the host, already percent-encoded --
        e.g. /api/v2/customMetrics/RFIs%20Answered/data. It has to be encoded
        before signing, because the HMAC covers the exact path the server sees.

        Posting to a Sum metric is *not* idempotent: a replayed write adds a
        second time. Pass idempotent=False for those calls and the client only
        retries failures that provably never reached the server.
        """
        query = ""
        if params:
            query = "?" + urlencode(params)
        path_with_query = f"{path}{query}"
        url = f"{self.cfg.base_url}{path_with_query}"
        body = json.dumps(payload) if payload is not None else None

        last_error: Exception | None = None
        for attempt in range(1, self.MAX_ATTEMPTS + 1):
            headers = self._auth_headers(method, path_with_query)
            try:
                response = self.session.request(
                    method,
                    url,
                    headers=headers,
                    data=body,
                    timeout=45,
                    verify=self.cfg.verify_tls,
                )
            except requests.ConnectTimeout as exc:
                # Never established a connection, so nothing was applied.
                last_error = exc
                self._backoff(attempt)
                continue
            except requests.ReadTimeout as exc:
                # The request landed; we just didn't see the response. Replaying
                # a non-idempotent write here would double-count.
                if not idempotent:
                    raise
                last_error = exc
                self._backoff(attempt)
                continue
            except requests.ConnectionError as exc:
                last_error = exc
                self._backoff(attempt)
                continue
            except requests.RequestException as exc:
                if not idempotent:
                    raise
                last_error = exc
                self._backoff(attempt)
                continue

            # 429 means the request was rejected outright, so it's always safe
            # to retry. A 5xx may or may not have been applied.
            retryable = {429} if not idempotent else {429, 500, 502, 503, 504}
            if response.status_code in retryable:
                last_error = TCError(response.status_code, response.text, method, path)
                self._backoff(attempt, response.headers.get("Retry-After"))
                continue

            if not response.ok:
                raise TCError(response.status_code, response.text, method, path)

            if not response.content:
                return {}
            try:
                return response.json()
            except ValueError:
                return {"raw": response.text}

        raise last_error or RuntimeError("request failed with no error recorded")

    def v2(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
        idempotent: bool = True,
    ) -> dict[str, Any]:
        """
        Call a v2 endpoint and unwrap the envelope.

        v2 wraps successful results as {"status": "Success", "data": {...}},
        but some endpoints (the metric data POST with returnValue=true) reply
        with a bare object, so an unwrapped body is returned as-is.
        """
        result = self.request(
            method, path, params=params, payload=payload, idempotent=idempotent
        )
        status = result.get("status")
        if status is not None and str(status).lower() != "success":
            raise TCError(200, json.dumps(result), method, path)
        if "data" in result and isinstance(result["data"], dict):
            return result["data"]
        return result

    @staticmethod
    def _backoff(attempt: int, retry_after: str | None = None) -> None:
        if retry_after:
            try:
                time.sleep(min(float(retry_after), 60.0))
                return
            except ValueError:
                pass
        time.sleep(min(2 ** attempt, 30) + random.uniform(0, 0.75))


# --------------------------------------------------------------------------
# Time helpers
# --------------------------------------------------------------------------

def iso(dt: datetime) -> str:
    """ThreatConnect wants ISO 8601 UTC, e.g. 2021-04-30T00:00:00Z."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def hour_weights(peak_start: int, peak_end: int) -> list[float]:
    """80% of the mass inside the peak window, 20% spread over the rest."""
    peak_hours = {h % 24 for h in range(peak_start, peak_end)} or set(range(24))
    off_hours = 24 - len(peak_hours)
    peak_weight = 0.80 / len(peak_hours)
    off_weight = (0.20 / off_hours) if off_hours else 0.0
    return [peak_weight if h in peak_hours else off_weight for h in range(24)]


def elapsed_share(now: datetime, weights: list[float]) -> float:
    """
    How much of a normal day's activity would have happened by `now`, using the
    same hour weights the sampler uses. At 06:00 UTC that's a small fraction
    even though a quarter of the clock has run, because nothing much happens
    before the peak window opens.
    """
    share = sum(weights[: now.hour])
    share += weights[now.hour] * ((now.minute * 60 + now.second) / 3600.0)
    return min(max(share, 0.0), 1.0)


def sample_time(
    day_start: datetime,
    lo: datetime,
    hi: datetime,
    weights: list[float],
    rng: random.Random,
) -> datetime:
    """Pick a time in [lo, hi], biased toward peak hours where possible."""
    if hi <= lo:
        return lo
    for _ in range(12):
        hour = rng.choices(range(24), weights=weights, k=1)[0]
        candidate = day_start.replace(
            hour=hour, minute=0, second=0, microsecond=0
        ) + timedelta(seconds=rng.randint(0, 3599))
        if lo <= candidate <= hi:
            return candidate
    span = int((hi - lo).total_seconds())
    return lo + timedelta(seconds=rng.randint(0, max(span, 0)))


# --------------------------------------------------------------------------
# Planning
# --------------------------------------------------------------------------

@dataclass
class MetricDay:
    """One metric's worth of data points for one calendar day."""

    metric: str
    day: datetime          # UTC midnight of the day being populated
    is_weekend: bool
    timestamps: list[datetime]

    @property
    def date_key(self) -> str:
        return self.day.strftime("%Y-%m-%d")

    @property
    def total(self) -> int:
        return len(self.timestamps)


def build_plan(days: int, cfg: Config, rng: random.Random) -> list[MetricDay]:
    now = datetime.now(timezone.utc)
    weights = hour_weights(cfg.peak_hour_start, cfg.peak_hour_end)
    today_share = elapsed_share(now, weights)
    plan: list[MetricDay] = []

    # days=7 means today plus the previous 6 days.
    for offset in range(days - 1, -1, -1):
        day = (now - timedelta(days=offset)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        is_weekend = day.weekday() >= 5
        is_today = offset == 0
        hi = min(day + timedelta(days=1) - timedelta(seconds=1), now)

        for metric in cfg.metric_names:
            if is_weekend:
                count = rng.randint(cfg.weekend_min, cfg.weekend_max)
            else:
                count = rng.randint(cfg.weekday_min, cfg.weekday_max)

            # Today is still in progress: scale it down to the share of a
            # normal day that has actually elapsed, so the trailing bar on a
            # graph doesn't read as a full day's work.
            if is_today:
                count = max(1, round(count * today_share)) if count else 0

            timestamps = sorted(
                sample_time(day, day, hi, weights, rng) for _ in range(count)
            )
            plan.append(
                MetricDay(
                    metric=metric, day=day, is_weekend=is_weekend, timestamps=timestamps
                )
            )

    plan.sort(key=lambda unit: (unit.day, unit.metric))
    return plan


# --------------------------------------------------------------------------
# Metric creation
# --------------------------------------------------------------------------

def metric_path(name: str, suffix: str = "") -> str:
    return f"{API_BASE}/{quote(name, safe='')}{suffix}"


def list_metrics(client: TCClient) -> dict[str, dict[str, Any]]:
    """Every custom metric visible to this API user, keyed by lowercased name."""
    data = client.v2("GET", API_BASE)
    configs = data.get("customMetricConfig", [])
    if isinstance(configs, dict):
        configs = [configs]
    return {
        str(item.get("name", "")).lower(): item
        for item in configs
        if item.get("name")
    }


def create_metric(client: TCClient, cfg: Config, name: str) -> dict[str, Any]:
    payload = {
        "name": name,
        "description": name[:DESCRIPTION_MAX_LEN],
        "dataType": cfg.data_type,
        "interval": cfg.interval,
        "keyedValues": METRIC_KEYED_VALUES,
    }
    data = client.v2("POST", API_BASE, payload=payload)
    created = data.get("customMetricConfig", data)
    if isinstance(created, list):
        created = created[0] if created else {}
    return created if isinstance(created, dict) else {}


def config_problems(cfg: Config, existing: dict[str, Any]) -> tuple[list[str], list[str]]:
    """
    Compare a pre-existing metric against what this script expects.

    Returns (fatal, advisory). A keyed metric is fatal -- non-keyed data posts
    to it will be rejected. A different dataType or interval only changes how
    the numbers aggregate, so it's advisory.
    """
    fatal: list[str] = []
    advisory: list[str] = []

    if bool(existing.get("keyedValues")):
        fatal.append("keyedValues=true; this script only writes non-keyed data")

    data_type = str(existing.get("dataType", ""))
    if data_type and data_type.lower() != cfg.data_type.lower():
        advisory.append(f"dataType={data_type} (expected {cfg.data_type})")

    interval = str(existing.get("interval", ""))
    if interval and interval.lower() != cfg.interval.lower():
        advisory.append(f"interval={interval} (expected {cfg.interval})")

    return fatal, advisory


@dataclass
class MetricState:
    name: str
    metric_id: int | None
    created: bool
    config: dict[str, Any]
    usable: bool
    notes: list[str] = field(default_factory=list)


def ensure_metrics(
    client: TCClient, cfg: Config, allow_create: bool
) -> list[MetricState]:
    """Reconcile the configured metric list against what's in the org."""
    existing = list_metrics(client)
    print(f"  {len(existing)} custom metric(s) already in the organization")

    states: list[MetricState] = []
    for name in cfg.metric_names:
        found = existing.get(name.lower())
        if found:
            fatal, advisory = config_problems(cfg, found)
            for note in advisory:
                print(f"  note: '{name}' exists with {note}")
            for note in fatal:
                print(f"  SKIP  '{name}': {note}")
            states.append(
                MetricState(
                    name=found.get("name", name),
                    metric_id=found.get("id"),
                    created=False,
                    config=found,
                    usable=not fatal,
                    notes=advisory + fatal,
                )
            )
            print(f"  exists  {name} (id={found.get('id')})")
            continue

        if not allow_create:
            print(f"  MISSING {name} -- not created (--populate-only)")
            states.append(
                MetricState(
                    name=name, metric_id=None, created=False, config={},
                    usable=False, notes=["metric does not exist"],
                )
            )
            continue

        created = create_metric(client, cfg, name)
        print(f"  created {name} (id={created.get('id')})")
        states.append(
            MetricState(
                name=created.get("name", name),
                metric_id=created.get("id"),
                created=True,
                config=created,
                usable=True,
            )
        )

    return states


# --------------------------------------------------------------------------
# Data population
# --------------------------------------------------------------------------

def post_data_point(
    client: TCClient, metric: str, when: datetime, value: int = 1
) -> float | None:
    """
    Add one value into a metric's bucket. Returns the bucket total the server
    reports back, or None if it didn't report one.
    """
    result = client.v2(
        "POST",
        metric_path(metric, "/data"),
        params={"returnValue": "true"},
        payload={"value": value, "date": iso(when)},
        idempotent=False,
    )
    reported = result.get("value")
    try:
        return float(reported) if reported is not None else None
    except (TypeError, ValueError):
        return None


def populate_metric_day(client: TCClient, unit: MetricDay) -> dict[str, Any]:
    """
    Post every data point for one metric-day, in chronological order. The last
    response carries the bucket total, which is what the dashboard will graph.
    """
    posted = 0
    bucket_value: float | None = None
    try:
        for when in unit.timestamps:
            bucket_value = post_data_point(client, unit.metric, when)
            posted += 1
    except Exception as exc:  # noqa: BLE001 - reported per unit, run continues
        return {
            "posted": posted,
            "bucketValue": bucket_value,
            "error": str(exc),
        }
    return {"posted": posted, "bucketValue": bucket_value, "error": None}


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

def summarize(plan: Iterable[MetricDay], cfg: Config, days: int) -> None:
    units = list(plan)
    by_metric: dict[str, int] = {}
    weekday_points = weekend_points = 0
    for unit in units:
        by_metric[unit.metric] = by_metric.get(unit.metric, 0) + unit.total
        if unit.is_weekend:
            weekend_points += unit.total
        else:
            weekday_points += unit.total

    total_points = sum(by_metric.values())
    width = max((len(name) for name in by_metric), default=10)

    print(
        f"\nPlanned {total_points} data points across {len(cfg.metric_names)} "
        f"metric(s) over {days} days"
    )
    print(f"  weekday points: {weekday_points}   weekend points: {weekend_points}")
    print(f"  API calls to populate: {total_points}")
    print(f"\n  per metric total ({cfg.data_type} / {cfg.interval}):")
    for name in cfg.metric_names:
        print(f"    {name:<{width}} {by_metric.get(name, 0):>6}")


def unit_record(unit: MetricDay) -> dict[str, Any]:
    return {
        "kind": "data",
        "metric": unit.metric,
        "date": unit.date_key,
        "isWeekend": unit.is_weekend,
        "plannedTotal": unit.total,
        "timestamps": [iso(ts) for ts in unit.timestamps],
    }


def state_record(state: MetricState) -> dict[str, Any]:
    return {
        "kind": "metric",
        "name": state.name,
        "id": state.metric_id,
        "created": state.created,
        "usable": state.usable,
        "notes": state.notes,
        "config": state.config,
    }


# --------------------------------------------------------------------------
# Read-only check
# --------------------------------------------------------------------------

def check(client: TCClient, cfg: Config) -> int:
    """
    Prove the credentials work and report what's already in the org. Issues a
    single GET and writes nothing -- safe to run against a populated instance.
    """
    print(f"Instance: {cfg.base_url}")
    print(f"Auth:     {'TC-Token' if cfg.api_token else 'HMAC'}")
    try:
        existing = list_metrics(client)
    except TCError as exc:
        print(f"\nFAILED: {exc}")
        if exc.status in (401, 403):
            print("\nThat's an auth failure. Check TC_API_TOKEN, or "
                  "TC_API_ACCESS_ID / TC_API_SECRET_KEY.")
        return 1

    print(f"\nGET /api/v2/customMetrics ok -- {len(existing)} metric(s) visible.")
    width = max((len(name) for name in cfg.metric_names), default=10)
    missing = 0
    for name in cfg.metric_names:
        found = existing.get(name.lower())
        if not found:
            missing += 1
            print(f"  {name:<{width}}  missing")
            continue
        fatal, advisory = config_problems(cfg, found)
        detail = f"id={found.get('id')} {found.get('dataType')}/{found.get('interval')}"
        note = "; ".join(fatal + advisory)
        print(f"  {name:<{width}}  exists   {detail}{'  <- ' + note if note else ''}")

    print(f"\n{len(cfg.metric_names) - missing} of {len(cfg.metric_names)} "
          f"configured metric(s) exist.")
    if missing:
        print("Run with --create-only to create the missing ones.")
    print("Nothing was created or written.")
    return 0


# --------------------------------------------------------------------------
# Cleanup
# --------------------------------------------------------------------------

def cleanup(client: TCClient, manifest: Path, assume_yes: bool) -> int:
    """
    Delete the metrics a prior run created. Individual data points can't be
    removed through the API -- deleting the metric is the only way to drop its
    history -- so metrics that already existed before the run are left alone.
    """
    if not manifest.is_file():
        sys.exit(f"Manifest not found: {manifest}")

    targets: list[dict[str, Any]] = []
    skipped: list[str] = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        record = json.loads(line)
        if record.get("kind") != "metric":
            continue
        if record.get("created"):
            targets.append(record)
        else:
            skipped.append(record.get("name", "?"))

    if skipped:
        print(
            f"Leaving {len(skipped)} pre-existing metric(s) alone: "
            f"{', '.join(skipped)}"
        )
    if not targets:
        print("This run created no metrics; nothing to delete.")
        return 0

    print(f"\nAbout to DELETE {len(targets)} metric(s) created by {manifest}:")
    for record in targets:
        print(f"  {record['name']} (id={record.get('id')})")
    print("This also deletes all data those metrics hold, from every run.")
    if not assume_yes:
        answer = input("Type 'delete' to confirm: ").strip().lower()
        if answer != "delete":
            print("Aborted.")
            return 1

    failures = 0
    for record in targets:
        identifier = record.get("id") or record["name"]
        try:
            client.request("DELETE", metric_path(str(identifier)))
            print(f"  deleted {record['name']}")
        except TCError as exc:
            if exc.status in (401, 403):
                print(
                    f"\nThis API user can't delete custom metrics "
                    f"(HTTP {exc.status}).\nAsk an admin to grant the "
                    f"permission, or remove the metrics from the "
                    f"ThreatConnect UI.\n\nServer said: {exc}"
                )
                return 1
            failures += 1
            print(f"  failed {record['name']}: {exc}")
    print(f"Cleanup done. {len(targets) - failures} deleted, {failures} failed.")
    return 1 if failures else 0


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create and populate ThreatConnect custom metrics for dashboards.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--days", type=timeframe_days, default=env_timeframe_days(),
        help=(
            f"Timeframe to populate, ending today: "
            f"{MIN_TIMEFRAME_DAYS}-{MAX_TIMEFRAME_DAYS} days "
            f"(default: {DEFAULT_TIMEFRAME_DAYS})."
        ),
    )
    parser.add_argument("--dry-run", action="store_true",
                        help="Plan and summarize without calling the API.")
    parser.add_argument("--seed", type=int, help="RNG seed for reproducible runs.")
    parser.add_argument("--workers", type=int, default=env_int("TC_WORKERS", 4),
                        help="Parallel metric-days being populated (default: 4).")
    parser.add_argument("--env-file", default=".env", help="Path to a .env file.")
    parser.add_argument("--out-dir", default="runs", help="Where run manifests are written.")
    parser.add_argument("--check", action="store_true",
                        help="Read-only: verify credentials and report which metrics "
                             "exist. Creates and writes nothing.")
    parser.add_argument("--create-only", action="store_true",
                        help="Create any missing metrics, then stop without populating.")
    parser.add_argument("--populate-only", action="store_true",
                        help="Populate existing metrics only; never create one.")
    parser.add_argument("--cleanup", metavar="MANIFEST",
                        help="Delete the metrics a prior run created.")
    parser.add_argument("--yes", action="store_true",
                        help="Skip the interactive confirmation for --cleanup.")
    args = parser.parse_args()

    if args.create_only and args.populate_only:
        sys.exit("--create-only and --populate-only are mutually exclusive.")

    load_dotenv(Path(args.env_file))
    cfg = Config.from_env()

    if args.cleanup:
        return cleanup(TCClient(cfg), Path(args.cleanup), args.yes)

    if args.check:
        return check(TCClient(cfg), cfg)

    rng = random.Random(args.seed)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out_dir = Path(args.out_dir)

    print(f"Metrics ({cfg.data_type} / {cfg.interval}, keyedValues=false):")
    for name in cfg.metric_names:
        print(f"  {name}")

    print(f"\nPlanning {args.days} days of data (run {run_id})...")
    plan = build_plan(args.days, cfg, rng)
    summarize(plan, cfg, args.days)

    if args.dry_run:
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"metrics-dryrun-{run_id}.jsonl"
        with path.open("w", encoding="utf-8") as handle:
            for unit in plan:
                handle.write(json.dumps(unit_record(unit)) + "\n")
        print(f"\nDry run. Nothing was sent. Plan written to {path}")
        return 0

    client = TCClient(cfg)
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = out_dir / f"metrics-{run_id}.jsonl"

    print("\nReconciling metrics:")
    states = ensure_metrics(client, cfg, allow_create=not args.populate_only)
    usable = {state.name.lower() for state in states if state.usable}

    with manifest.open("w", encoding="utf-8") as handle:
        for state in states:
            handle.write(json.dumps(state_record(state)) + "\n")
        handle.flush()

        if args.create_only:
            created = sum(1 for state in states if state.created)
            print(f"\nDone. {created} metric(s) created, "
                  f"{len(states) - created} already existed.")
            print(f"Manifest: {manifest}")
            return 0

        unusable = [state for state in states if not state.usable]
        if unusable:
            print(f"\nSkipping {len(unusable)} unusable metric(s): "
                  f"{', '.join(state.name for state in unusable)}")

        work = [unit for unit in plan if unit.metric.lower() in usable]
        if not work:
            print("\nNo populatable metrics. Nothing was written.")
            return 1

        total_points = sum(unit.total for unit in work)
        print(
            f"\nPopulating {total_points} data points across {len(work)} "
            f"metric-days with {args.workers} workers..."
        )
        print(
            "  note: Sum metrics accumulate -- re-running the same timeframe "
            "adds to\n        whatever is already in those buckets."
        )

        lock = threading.Lock()
        done = 0
        posted_points = 0
        failed_units = 0

        from concurrent.futures import ThreadPoolExecutor, as_completed

        def record_result(unit: MetricDay, result: dict[str, Any]) -> None:
            nonlocal done, posted_points, failed_units
            posted_points += result["posted"]
            if result["error"]:
                failed_units += 1
                print(
                    f"  FAILED {unit.metric} {unit.date_key} after "
                    f"{result['posted']}/{unit.total} points: {result['error']}"
                )
            record = unit_record(unit) | {
                "posted": result["posted"],
                "bucketValue": result["bucketValue"],
                "error": result["error"],
            }
            handle.write(json.dumps(record) + "\n")
            handle.flush()
            done += 1
            if done % 25 == 0:
                print(f"  {done}/{len(work)} metric-days "
                      f"({posted_points}/{total_points} points)")

        def worker(unit: MetricDay) -> tuple[MetricDay, dict[str, Any]]:
            return unit, populate_metric_day(client, unit)

        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futures = [pool.submit(worker, unit) for unit in work]
            for future in as_completed(futures):
                unit, result = future.result()
                with lock:
                    record_result(unit, result)

    created = sum(1 for state in states if state.created)
    print(f"\nDone. {created} metric(s) created, {posted_points} data points posted.")
    if failed_units:
        print(f"{failed_units} metric-day(s) failed; see FAILED lines above.")
    print(f"Manifest: {manifest}")
    if created:
        print(f"To remove the metrics this run created:\n"
              f"  python {Path(sys.argv[0]).name} --cleanup {manifest}")
    return 1 if failed_units else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(130)
