#!/usr/bin/env python3
"""
ThreatConnect Workflow Case / SLA demo-data generator.

Creates Workflow Cases spread over a window of 1 to 90 days so that SLA
dashboards have realistic data to render.

SLA model (per ThreatConnect):
  detection duration = caseDetectionTime - caseOccurrenceTime
  response duration  = caseCloseTime     - caseOpenTime
Both are compared against per-severity thresholds (see SLA_LIMITS).

Every generated case gets exactly one "Case Type" attribute drawn from
CASE_TYPES, and is named "{Case Type} - {caseOpenTime}".

Usage:
    python tc_case_generator.py --days 30
    python tc_case_generator.py --days 7 --dry-run
    python tc_case_generator.py --days 90 --seed 42 --workers 6
    python tc_case_generator.py --cleanup runs/run-20260812-101500.jsonl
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
from urllib.parse import urlencode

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

# SLA thresholds in seconds, keyed by severity.
SLA_LIMITS: dict[str, dict[str, int]] = {
    "Low":      {"detection": 172800, "response": 172800},
    "Medium":   {"detection": 86400,  "response": 86400},
    "High":     {"detection": 7200,   "response": 7200},
    "Critical": {"detection": 1800,   "response": 1800},
}

CASE_TYPES: list[str] = [
    "Strategic Threat Hunt",
    "RFI Response",
    "Vulnerability Bulletin Review",
    "Tactical Threat Hunt",
    "Intelligence Import Review",
    "Domain Impersonation Investigation",
]

CASE_TYPE_ATTRIBUTE = "Case Type"

# Resolutions used when closing a case. These must exist in the target
# instance -- `resolution` allowable values are configurable per-instance.
# Override with TC_RESOLUTIONS_MET / TC_RESOLUTIONS_BREACHED.
DEFAULT_RESOLUTIONS_MET = [
    "Containment Achieved",
    "Restoration Achieved",
    "False Positive",
]
DEFAULT_RESOLUTIONS_BREACHED = [
    "Containment Achieved",
    "Restoration Achieved",
    "Escalated",
    "Deferred / Delayed",
]

# Outcome categories.
MET = "met"                            # detection + response both inside SLA, Closed
DETECTION_BREACH = "detection_breach"  # detection over, response inside, Closed
RESPONSE_BREACH = "response_breach"    # detection inside, response over, Closed (closed late)
BOTH_BREACH = "both_breach"            # both over, Closed
OVERDUE_OPEN = "overdue_open"          # still Open, response clock already blown
PENDING = "pending"                    # still Open, response clock still running

CLOSED_OUTCOMES = {MET, DETECTION_BREACH, RESPONSE_BREACH, BOTH_BREACH}

# Outcome mix for days in the past.
HISTORICAL_MIX = {
    MET: 0.62,
    DETECTION_BREACH: 0.14,
    RESPONSE_BREACH: 0.13,
    BOTH_BREACH: 0.05,
    OVERDUE_OPEN: 0.06,
}

# Outcome mix for today -- weighted toward in-flight work.
CURRENT_DAY_MIX = {
    MET: 0.30,
    DETECTION_BREACH: 0.07,
    RESPONSE_BREACH: 0.05,
    BOTH_BREACH: 0.03,
    OVERDUE_OPEN: 0.15,
    PENDING: 0.40,
}

SEVERITY_WEIGHTS = {"Low": 0.30, "Medium": 0.38, "High": 0.24, "Critical": 0.08}

# Hour-of-day weights (UTC) for when a case gets opened. Biased toward
# US business hours; tune via TC_PEAK_HOUR_START / TC_PEAK_HOUR_END.
DEFAULT_PEAK_HOUR_START = 13  # 13:00 UTC ~ 09:00 ET
DEFAULT_PEAK_HOUR_END = 23    # 23:00 UTC ~ 19:00 ET

XID_PREFIX = "slagen"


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
        quote = value[0]
        end = value.find(quote, 1)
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
    resolutions_met: list[str]
    resolutions_breached: list[str]
    case_types: list[str]
    case_type_attribute: str
    tags: list[str] = field(default_factory=list)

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

        return cls(
            base_url=base_url,
            api_token=token,
            access_id=access_id,
            secret_key=secret_key,
            verify_tls=os.environ.get("TC_VERIFY_TLS", "true").lower() != "false",
            weekday_min=env_int("TC_WEEKDAY_MIN_CASES", 10),
            weekday_max=env_int("TC_WEEKDAY_MAX_CASES", 30),
            weekend_min=env_int("TC_WEEKEND_MIN_CASES", 1),
            weekend_max=env_int("TC_WEEKEND_MAX_CASES", 3),
            peak_hour_start=env_int("TC_PEAK_HOUR_START", DEFAULT_PEAK_HOUR_START),
            peak_hour_end=env_int("TC_PEAK_HOUR_END", DEFAULT_PEAK_HOUR_END),
            resolutions_met=env_list("TC_RESOLUTIONS_MET", DEFAULT_RESOLUTIONS_MET),
            resolutions_breached=env_list("TC_RESOLUTIONS_BREACHED", DEFAULT_RESOLUTIONS_BREACHED),
            case_types=env_list("TC_CASE_TYPES", CASE_TYPES),
            case_type_attribute=(
                os.environ.get("TC_CASE_TYPE_ATTRIBUTE", "").strip() or CASE_TYPE_ATTRIBUTE
            ),
            tags=env_list("TC_TAGS", []),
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
    """Thin ThreatConnect v3 client supporting TC-Token and HMAC auth."""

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
    ) -> dict[str, Any]:
        """`path` is the API path below the host, e.g. /api/v3/cases."""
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
            except requests.RequestException as exc:
                last_error = exc
                self._backoff(attempt)
                continue

            if response.status_code in (429, 500, 502, 503, 504):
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


def parse_tc_time(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def hour_weights(peak_start: int, peak_end: int) -> list[float]:
    """80% of the mass inside the peak window, 20% spread over the rest."""
    peak_hours = {h % 24 for h in range(peak_start, peak_end)} or set(range(24))
    off_hours = 24 - len(peak_hours)
    peak_weight = 0.80 / len(peak_hours)
    off_weight = (0.20 / off_hours) if off_hours else 0.0
    return [peak_weight if h in peak_hours else off_weight for h in range(24)]


def sample_open_time(
    day: datetime,
    lo: datetime,
    hi: datetime,
    weights: list[float],
    rng: random.Random,
) -> datetime:
    """Pick an open time in [lo, hi], biased toward peak hours where possible."""
    if hi <= lo:
        return lo
    for _ in range(12):
        hour = rng.choices(range(24), weights=weights, k=1)[0]
        candidate = day.replace(hour=hour, minute=0, second=0, microsecond=0) + timedelta(
            seconds=rng.randint(0, 3599)
        )
        if lo <= candidate <= hi:
            return candidate
    span = int((hi - lo).total_seconds())
    return lo + timedelta(seconds=rng.randint(0, max(span, 0)))


# --------------------------------------------------------------------------
# Case planning
# --------------------------------------------------------------------------

@dataclass
class PlannedCase:
    xid: str
    name: str
    case_type: str
    severity: str
    outcome: str
    occurrence_time: datetime
    detection_time: datetime
    open_time: datetime
    close_time: datetime | None
    resolution: str | None
    detection_seconds: int
    response_seconds: int | None

    @property
    def status(self) -> str:
        return "Closed" if self.close_time else "Open"

    @property
    def detection_met(self) -> bool:
        return self.detection_seconds <= SLA_LIMITS[self.severity]["detection"]

    @property
    def response_met(self) -> bool | None:
        if self.response_seconds is None:
            return None
        return self.response_seconds <= SLA_LIMITS[self.severity]["response"]


def pick_weighted(mapping: dict[str, float], rng: random.Random) -> str:
    keys = list(mapping)
    return rng.choices(keys, weights=[mapping[k] for k in keys], k=1)[0]


def duration_within(limit: int, rng: random.Random) -> int:
    """A duration comfortably inside the SLA window."""
    return max(60, int(limit * rng.uniform(0.10, 0.88)))


def duration_over(limit: int, rng: random.Random) -> int:
    """A duration that clearly blows the SLA window."""
    return int(limit * rng.uniform(1.15, 3.5)) + 60


def plan_case(
    day: datetime,
    now: datetime,
    is_current_day: bool,
    cfg: Config,
    weights: list[float],
    run_id: str,
    index: int,
    rng: random.Random,
) -> PlannedCase | None:
    severity = pick_weighted(SEVERITY_WEIGHTS, rng)
    mix = CURRENT_DAY_MIX if is_current_day else HISTORICAL_MIX
    detection_limit = SLA_LIMITS[severity]["detection"]
    response_limit = SLA_LIMITS[severity]["response"]

    day_start = day.replace(hour=0, minute=0, second=0, microsecond=0)
    day_end = min(day_start + timedelta(days=1) - timedelta(seconds=1), now)
    if day_end <= day_start:
        return None

    # Try the drawn outcome; fall back through the mix if the day/severity
    # combination can't physically produce it (e.g. a Low-severity case can't
    # be 48h overdue if today only started 6h ago).
    candidates = [pick_weighted(mix, rng)] + list(mix.keys())
    plan: tuple[str, datetime, datetime | None, int, int | None] | None = None

    for outcome in candidates:
        detection_seconds = (
            duration_over(detection_limit, rng)
            if outcome in (DETECTION_BREACH, BOTH_BREACH)
            else duration_within(detection_limit, rng)
        )

        if outcome in CLOSED_OUTCOMES:
            response_seconds = (
                duration_over(response_limit, rng)
                if outcome in (RESPONSE_BREACH, BOTH_BREACH)
                else duration_within(response_limit, rng)
            )
            # The case must have closed by now.
            hi = min(day_end, now - timedelta(seconds=response_seconds))
            if hi <= day_start:
                continue
            open_time = sample_open_time(day_start, day_start, hi, weights, rng)
            close_time = open_time + timedelta(seconds=response_seconds)

        elif outcome == OVERDUE_OPEN:
            # Still open, and the response clock has already been blown.
            overdue_by = int(response_limit * rng.uniform(0.15, 1.6)) + 300
            hi = min(day_end, now - timedelta(seconds=response_limit + overdue_by))
            if hi <= day_start:
                continue
            open_time = sample_open_time(day_start, day_start, hi, weights, rng)
            close_time = None
            response_seconds = None

        elif outcome == PENDING:
            # Still open, still inside the response window.
            lo = max(day_start, now - timedelta(seconds=int(response_limit * 0.92)))
            hi = min(day_end, now - timedelta(seconds=60))
            if hi <= lo:
                continue
            open_time = sample_open_time(day_start, lo, hi, weights, rng)
            close_time = None
            response_seconds = None
        else:
            continue

        plan = (outcome, open_time, close_time, detection_seconds, response_seconds)
        break

    if plan is None:
        return None

    outcome, open_time, close_time, detection_seconds, response_seconds = plan

    # Detection lands just before the case is opened; occurrence precedes
    # detection by the detection SLA duration. Occurrence may fall on an
    # earlier day, which is realistic.
    detection_time = open_time - timedelta(seconds=rng.randint(30, 900))
    occurrence_time = detection_time - timedelta(seconds=detection_seconds)

    case_type = rng.choice(cfg.case_types)
    open_iso = iso(open_time)

    if close_time is None:
        resolution = None
    elif outcome == MET:
        resolution = rng.choice(cfg.resolutions_met)
    else:
        resolution = rng.choice(cfg.resolutions_breached)

    return PlannedCase(
        xid=f"{XID_PREFIX}-{run_id}-{index:05d}",
        name=f"{case_type} - {open_iso}",
        case_type=case_type,
        severity=severity,
        outcome=outcome,
        occurrence_time=occurrence_time,
        detection_time=detection_time,
        open_time=open_time,
        close_time=close_time,
        resolution=resolution,
        detection_seconds=detection_seconds,
        response_seconds=response_seconds,
    )


def build_plan(days: int, cfg: Config, rng: random.Random, run_id: str) -> list[PlannedCase]:
    now = datetime.now(timezone.utc)
    weights = hour_weights(cfg.peak_hour_start, cfg.peak_hour_end)
    plans: list[PlannedCase] = []
    index = 0

    # days=7 means today plus the previous 6 days.
    for offset in range(days - 1, -1, -1):
        day = (now - timedelta(days=offset)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        is_weekend = day.weekday() >= 5
        is_current_day = offset == 0
        if is_weekend:
            count = rng.randint(cfg.weekend_min, cfg.weekend_max)
        else:
            count = rng.randint(cfg.weekday_min, cfg.weekday_max)

        for _ in range(count):
            index += 1
            planned = plan_case(day, now, is_current_day, cfg, weights, run_id, index, rng)
            if planned is not None:
                plans.append(planned)

    plans.sort(key=lambda p: p.open_time)
    return plans


# --------------------------------------------------------------------------
# Case creation
# --------------------------------------------------------------------------

def case_payload(plan: PlannedCase, cfg: Config) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "xid": plan.xid,
        "name": plan.name,
        "severity": plan.severity,
        "status": "Open",
        "description": (
            f"Auto-generated demo case. Case Type: {plan.case_type}. "
            f"Severity: {plan.severity}. SLA scenario: {plan.outcome}."
        ),
        "caseOccurrenceTime": iso(plan.occurrence_time),
        "caseDetectionTime": iso(plan.detection_time),
        "caseOpenTime": iso(plan.open_time),
        "attributes": {
            "data": [{"type": cfg.case_type_attribute, "value": plan.case_type}]
        },
    }
    if cfg.tags:
        payload["tags"] = {"data": [{"name": tag} for tag in cfg.tags]}
    return payload


def close_payload(plan: PlannedCase) -> dict[str, Any]:
    """
    Re-send every timestamp on the close PUT. ThreatConnect stamps
    caseCloseTime with the server clock when status flips to Closed, so the
    explicit values have to ride along with the status change.
    """
    payload = {
        "status": "Closed",
        "caseOccurrenceTime": iso(plan.occurrence_time),
        "caseDetectionTime": iso(plan.detection_time),
        "caseOpenTime": iso(plan.open_time),
        "caseCloseTime": iso(plan.close_time),
    }
    if plan.resolution:
        payload["resolution"] = plan.resolution
    return payload


def timestamps_match(plan: PlannedCase, case: dict[str, Any]) -> list[str]:
    """Return the names of any timestamps the server did not honor."""
    expected = {
        "caseOccurrenceTime": plan.occurrence_time,
        "caseDetectionTime": plan.detection_time,
        "caseOpenTime": plan.open_time,
    }
    if plan.close_time:
        expected["caseCloseTime"] = plan.close_time

    drifted = []
    for key, want in expected.items():
        got = parse_tc_time(case.get(key))
        if got is None or abs((got - want).total_seconds()) > 90:
            drifted.append(key)
    return drifted


def read_case_type_attribute(client: TCClient, case_id: int, attribute_name: str) -> str | None:
    """Read back the Case Type attribute value actually stored on a case."""
    result = client.request(
        "GET", f"/api/v3/cases/{case_id}", params={"fields": "attributes"}
    )
    for attribute in result.get("data", {}).get("attributes", {}).get("data", []):
        if str(attribute.get("type", "")).strip().lower() == attribute_name.lower():
            return attribute.get("value")
    return None


def create_case(
    client: TCClient,
    plan: PlannedCase,
    cfg: Config,
    verify_attribute: bool = False,
) -> dict[str, Any]:
    created = client.request("POST", "/api/v3/cases", payload=case_payload(plan, cfg))
    case = created.get("data", {})
    case_id = case.get("id")
    if not case_id:
        raise TCError(0, json.dumps(created), "POST", "/api/v3/cases")

    # ThreatConnect accepts a case whose attribute type doesn't exist and
    # silently drops the attribute, so a 2xx on the POST proves nothing. Read
    # it back on the first case of a run before committing to the rest.
    if verify_attribute:
        stored = read_case_type_attribute(client, case_id, cfg.case_type_attribute)
        if stored != plan.case_type:
            raise AttributeTypeMissing(case_id, stored)

    if plan.close_time:
        updated = client.request(
            "PUT", f"/api/v3/cases/{case_id}", payload=close_payload(plan)
        )
        case = updated.get("data", case)

    # Verify the server kept our timestamps; correct them with one more PUT
    # if it overwrote any.
    drifted = timestamps_match(plan, case)
    if drifted:
        fix = {
            "caseOccurrenceTime": iso(plan.occurrence_time),
            "caseDetectionTime": iso(plan.detection_time),
            "caseOpenTime": iso(plan.open_time),
        }
        if plan.close_time:
            fix["caseCloseTime"] = iso(plan.close_time)
        repaired = client.request("PUT", f"/api/v3/cases/{case_id}", payload=fix)
        case = repaired.get("data", case)
        drifted = timestamps_match(plan, case)

    return {"id": case_id, "drifted": drifted}


ATTRIBUTE_SETUP_HELP = f"""
Create it in ThreatConnect first:
  System Settings -> Attribute Types -> Add
    Name:      {CASE_TYPE_ATTRIBUTE}
    Max Size:  100 or more
  Then add 'Case' (Workflow Case) to its allowed types, and confirm the
  attribute is enabled for the owner your API user writes to.

Already using a different attribute name? Point the script at it by setting
TC_CASE_TYPE_ATTRIBUTE to the existing name.
""".rstrip()


class AttributeTypeMissing(RuntimeError):
    """The Case Type attribute did not persist on a created case."""

    def __init__(self, case_id: int, stored: str | None):
        self.case_id = case_id
        self.stored = stored
        super().__init__(
            f"case {case_id} came back with Case Type = {stored!r}"
        )


def preflight(client: TCClient, cfg: Config) -> None:
    """
    Read-only checks. Nothing here creates or deletes anything -- the real
    proof that the attribute persists happens on the first case of the run,
    which is a case you wanted anyway.
    """
    client.request("GET", "/api/v3/cases", params={"resultLimit": 1})
    print("  auth ok")

    for name, values in (
        ("TC_RESOLUTIONS_MET", cfg.resolutions_met),
        ("TC_RESOLUTIONS_BREACHED", cfg.resolutions_breached),
    ):
        if not values:
            sys.exit(f"{name} resolved to an empty list.")

    # Listing attribute types is often admin-only, so treat a failure here as
    # inconclusive rather than fatal.
    try:
        found = client.request(
            "GET",
            "/api/v3/attributeTypes",
            params={"tql": f'name EQ "{cfg.case_type_attribute}"', "resultLimit": 5},
        )
    except TCError as exc:
        print(f"  attribute type check skipped (HTTP {exc.status}); "
              f"will verify on the first case")
        return

    if found.get("data"):
        print(f"  '{cfg.case_type_attribute}' attribute type exists")
    else:
        # Advisory only. This listing can be scoped by owner or role, so an
        # empty result doesn't prove the type is missing -- the read-back on
        # the first case is the authoritative check.
        print(f"  note: no attribute type named '{cfg.case_type_attribute}' was "
              f"visible to this API user;\n        verifying on the first case instead")


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

def summarize(plans: Iterable[PlannedCase]) -> None:
    plans = list(plans)
    by_outcome: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for plan in plans:
        by_outcome[plan.outcome] = by_outcome.get(plan.outcome, 0) + 1
        by_severity[plan.severity] = by_severity.get(plan.severity, 0) + 1
        by_type[plan.case_type] = by_type.get(plan.case_type, 0) + 1

    total = len(plans)
    closed = sum(1 for p in plans if p.close_time)
    det_breached = sum(1 for p in plans if not p.detection_met)
    resp_breached = sum(1 for p in plans if p.response_met is False)

    print(f"\nPlanned {total} cases  ({closed} closed / {total - closed} open)")
    print(f"  detection SLA breached: {det_breached}")
    print(f"  response  SLA breached: {resp_breached} (closed late)"
          f" + {by_outcome.get(OVERDUE_OPEN, 0)} overdue-open")
    print(f"  pending (clock running): {by_outcome.get(PENDING, 0)}")

    print("\n  by outcome:")
    for key in (MET, DETECTION_BREACH, RESPONSE_BREACH, BOTH_BREACH, OVERDUE_OPEN, PENDING):
        if key in by_outcome:
            print(f"    {key:<18} {by_outcome[key]:>5}")
    print("\n  by severity:")
    for key in ("Low", "Medium", "High", "Critical"):
        print(f"    {key:<18} {by_severity.get(key, 0):>5}")
    print("\n  by case type:")
    for key in sorted(by_type):
        print(f"    {key:<38} {by_type[key]:>5}")


def plan_record(plan: PlannedCase) -> dict[str, Any]:
    return {
        "xid": plan.xid,
        "name": plan.name,
        "caseType": plan.case_type,
        "severity": plan.severity,
        "status": plan.status,
        "outcome": plan.outcome,
        "resolution": plan.resolution,
        "caseOccurrenceTime": iso(plan.occurrence_time),
        "caseDetectionTime": iso(plan.detection_time),
        "caseOpenTime": iso(plan.open_time),
        "caseCloseTime": iso(plan.close_time) if plan.close_time else None,
        "detectionSeconds": plan.detection_seconds,
        "detectionSlaSeconds": SLA_LIMITS[plan.severity]["detection"],
        "detectionSlaMet": plan.detection_met,
        "responseSeconds": plan.response_seconds,
        "responseSlaSeconds": SLA_LIMITS[plan.severity]["response"],
        "responseSlaMet": plan.response_met,
    }


# --------------------------------------------------------------------------
# Cleanup
# --------------------------------------------------------------------------

def cleanup(client: TCClient, manifest: Path, assume_yes: bool) -> int:
    if not manifest.is_file():
        sys.exit(f"Manifest not found: {manifest}")

    records = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        record = json.loads(line)
        if record.get("id"):
            records.append(record)

    if not records:
        print("Manifest contains no created case IDs; nothing to delete.")
        return 0

    print(f"About to DELETE {len(records)} cases listed in {manifest}.")
    print(f"  first: id={records[0]['id']} {records[0]['name']}")
    print(f"  last:  id={records[-1]['id']} {records[-1]['name']}")
    if not assume_yes:
        answer = input("Type 'delete' to confirm: ").strip().lower()
        if answer != "delete":
            print("Aborted.")
            return 1

    failures = 0
    for i, record in enumerate(records, 1):
        try:
            client.request("DELETE", f"/api/v3/cases/{record['id']}")
        except TCError as exc:
            if exc.status in (401, 403):
                print(
                    f"\nThis API user can't delete cases (HTTP {exc.status}).\n"
                    f"Nothing was deleted. Ask an admin to grant the API user's org "
                    f"role delete\npermission on Workflow Cases, or remove them from "
                    f"the ThreatConnect UI.\n\n"
                    f"Tip: set TC_TAGS before a run so generated cases carry a tag you "
                    f"can filter\nand bulk-delete in the UI.\n\nServer said: {exc}"
                )
                return 1
            failures += 1
            print(f"  [{i}/{len(records)}] failed id={record['id']}: {exc}")
        if i % 25 == 0:
            print(f"  deleted {i}/{len(records)}")
    print(f"Cleanup done. {len(records) - failures} deleted, {failures} failed.")
    return 1 if failures else 0


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate ThreatConnect Workflow Cases with realistic SLA outcomes.",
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
                        help="Parallel case creations (default: 4).")
    parser.add_argument("--env-file", default=".env", help="Path to a .env file.")
    parser.add_argument("--out-dir", default="runs", help="Where run manifests are written.")
    parser.add_argument("--skip-preflight", action="store_true",
                        help="Skip the read-only auth / attribute-type checks.")
    parser.add_argument("--cleanup", metavar="MANIFEST",
                        help="Delete every case recorded in a prior run manifest.")
    parser.add_argument("--yes", action="store_true",
                        help="Skip the interactive confirmation for --cleanup.")
    args = parser.parse_args()

    load_dotenv(Path(args.env_file))
    cfg = Config.from_env()

    if args.cleanup:
        return cleanup(TCClient(cfg), Path(args.cleanup), args.yes)

    rng = random.Random(args.seed)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")

    print(f"Planning {args.days} days of cases (run {run_id})...")
    plans = build_plan(args.days, cfg, rng, run_id)
    summarize(plans)

    if args.dry_run:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"dryrun-{run_id}.jsonl"
        with path.open("w", encoding="utf-8") as handle:
            for plan in plans:
                handle.write(json.dumps(plan_record(plan)) + "\n")
        print(f"\nDry run. Nothing was sent. Plan written to {path}")
        return 0

    client = TCClient(cfg)
    if not args.skip_preflight:
        print("\nPreflight:")
        preflight(client, cfg)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = out_dir / f"run-{run_id}.jsonl"

    print(f"\nCreating {len(plans)} cases with {args.workers} workers...")
    lock = threading.Lock()
    created = 0
    failed = 0
    drift_warnings = 0

    from concurrent.futures import ThreadPoolExecutor, as_completed

    with manifest.open("w", encoding="utf-8") as handle:

        def record_result(
            plan: PlannedCase, result: dict[str, Any] | None, error: str | None
        ) -> None:
            nonlocal created, failed, drift_warnings
            if error:
                failed += 1
                print(f"  FAILED {plan.name}: {error}")
                record = plan_record(plan) | {"id": None, "error": error}
            else:
                created += 1
                if result["drifted"]:
                    drift_warnings += 1
                    print(f"  WARN  server overrode {', '.join(result['drifted'])} "
                          f"on {plan.name}")
                record = plan_record(plan) | {"id": result["id"]}
            handle.write(json.dumps(record) + "\n")
            handle.flush()
            done = created + failed
            if done % 25 == 0:
                print(f"  {done}/{len(plans)} ({created} ok, {failed} failed)")

        def worker(plan: PlannedCase) -> tuple[PlannedCase, dict[str, Any] | None, str | None]:
            try:
                return plan, create_case(client, plan, cfg), None
            except Exception as exc:  # noqa: BLE001 - report and continue
                return plan, None, str(exc)

        # The first case is created on its own so the Case Type attribute can
        # be read back before committing to the rest. It's a case we wanted
        # anyway -- nothing is thrown away, and no delete permission is needed.
        first = plans[0]
        try:
            first_result = create_case(client, first, cfg, verify_attribute=True)
            print(f"  verified: {cfg.case_type_attribute} = '{first.case_type}' "
                  f"persisted on case {first_result['id']}")
            record_result(first, first_result, None)
        except AttributeTypeMissing as exc:
            handle.write(json.dumps(plan_record(first) | {
                "id": exc.case_id,
                "error": f"{cfg.case_type_attribute} attribute not persisted",
            }) + "\n")
            print(
                f"\nCase {exc.case_id} was created, but reading it back gives "
                f"{cfg.case_type_attribute} = {exc.stored!r}.\n"
                f"ThreatConnect accepts a case carrying an unknown attribute type and "
                f"silently drops the\nattribute, so the remaining {len(plans) - 1} cases "
                f"would all be missing their {cfg.case_type_attribute}.\n"
                f"{ATTRIBUTE_SETUP_HELP}\n\n"
                f"Stopped after 1 case. Manifest: {manifest}"
            )
            return 2
        except Exception as exc:  # noqa: BLE001 - report and keep going
            record_result(first, None, str(exc))

        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futures = [pool.submit(worker, plan) for plan in plans[1:]]
            for future in as_completed(futures):
                plan, result, error = future.result()
                with lock:
                    record_result(plan, result, error)

    print(f"\nDone. {created} created, {failed} failed.")
    if drift_warnings:
        print(f"{drift_warnings} case(s) had timestamps the server would not accept; "
              f"see WARN lines above.")
    print(f"Manifest: {manifest}")
    print(f"To remove these cases later:\n"
          f"  python {Path(sys.argv[0]).name} --cleanup {manifest}")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(130)
