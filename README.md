# ThreatConnect Demo Data Generators

Two standalone scripts that populate a ThreatConnect instance with demo data
spread across a window of your choosing — any whole number of days from 1 to 90,
ending today:

| Script | What it creates |
|---|---|
| [`tc_case_generator.py`](tc_case_generator.py) | Workflow Cases with realistic SLA outcomes ([below](#workflow-cases--sla)) |
| [`tc_metric_generator.py`](tc_metric_generator.py) | Custom metrics and their daily counts ([below](#custom-metrics)) |

Both read the same `.env` and share `TC_API_URL`, credentials,
`TC_TIMEFRAME_DAYS`, `TC_PEAK_HOUR_START` / `TC_PEAK_HOUR_END`, `TC_WORKERS`,
and `TC_VERIFY_TLS`.

## Setup

### 1. Install dependencies

Python 3.10 or newer. The only dependency is `requests`:

```bash
pip install -r requirements.txt
```

### 2. Create your `.env`

The repo ships a template at [`.env.example`](.env.example). Copy it — don't
edit the template itself:

```bash
cp .env.example .env
```

`.env` is listed in [`.gitignore`](.gitignore), so your credentials stay out of
git. `.env.example` **is** committed, so never put a real secret in it.

### 3. Fill in the required values

Open `.env` and set two things: the instance and one set of credentials.

**Instance** — the base URL only, no path, and it must be `https://`:

```bash
TC_API_URL=https://yourinstance.threatconnect.com
```

**Credentials** — pick *one* of the two blocks. Both come from an API user that
an org administrator creates ([ThreatConnect docs: creating an API user
account](https://docs.threatconnect.com/en/latest/rest_api/quick_start.html#creating-an-api-user-account)).

*Option A — HMAC (recommended).* An API user has an **Access ID** and a **Secret
Key**. These are long-lived, so they're the better choice for repeat or
scheduled runs:

```bash
TC_API_ACCESS_ID=12345678901234567890
TC_API_SECRET_KEY=your-secret-key-here
```

*Option B — API token.* A `TC-Token`, which is generally short-lived. Fine for a
one-off run; expect to refresh it:

```bash
TC_API_TOKEN=your-token-here
```

Leave the unused block commented out. If both are present, the token wins.

The API user needs read and write access to the owner you're populating. For
`tc_case_generator.py` that's Workflow Cases; for `tc_metric_generator.py` it's
custom metrics. Neither script needs **delete** permission unless you plan to run
`--cleanup`.

### 4. Confirm it works

Dry runs plan everything and print the distribution without sending a single
write. Start here — they'll surface a bad URL or missing variable immediately:

```bash
python tc_case_generator.py --days 7 --dry-run
```

```bash
python tc_metric_generator.py --days 7 --dry-run
```

A dry run never touches the API, so it can't validate your credentials. For
that, use `--check` — a single `GET /api/v2/customMetrics` that creates and
writes nothing, safe against an already-populated instance:

```bash
python tc_metric_generator.py --check
```

It reports whether auth succeeded and which of your configured metrics already
exist. Once that's clean you're configured — see
[Workflow Cases / SLA](#workflow-cases--sla) and
[Custom metrics](#custom-metrics) for the real runs.

> Note that `--populate-only` is **not** a safe probe: it skips *creating*
> metrics but still writes data to the ones that exist.

## Configuration reference

Every variable is read from `.env`, and a **real environment variable always
wins** over the file — handy for overriding one value on a single run:

```bash
TC_TIMEFRAME_DAYS=7 python tc_metric_generator.py
```

### Timeframe

Both scripts populate the *N* days ending today, where *N* is any whole number
from **1 to 90**. Set it per run with `--days`, or as a default in `.env` with
`TC_TIMEFRAME_DAYS`; `--days` wins when both are present.

```bash
python tc_case_generator.py --days 60
```

A value outside 1–90 — or one that isn't a whole number — is rejected before any
API call, whichever way it was supplied:

```
tc_case_generator.py: error: argument --days: must be between 1 and 90, got 120
TC_TIMEFRAME_DAYS must be between 1 and 90, got 120.
```

Pick the window to match the dashboard you're demoing. Short windows (7–14) fill
in seconds and suit a quick walkthrough; 30 is the default and reads well on most
trend widgets; 60–90 gives month-over-month comparisons somewhere to look, at
proportionally more API calls — see the volume notes for
[cases](#caveats) and [metrics](#volume-1).

The 90-day ceiling is a guard against an accidental `--days 900`, not an API
limit. It's the `MAX_TIMEFRAME_DAYS` constant near the top of each script if you
ever need a longer window.

### Required

| Variable | Notes |
|---|---|
| `TC_API_URL` | Instance base URL. Must start with `https://`. |
| `TC_API_ACCESS_ID` + `TC_API_SECRET_KEY` | HMAC credentials. Use these **or** the token. |
| `TC_API_TOKEN` | `TC-Token` auth. Takes precedence if both are set. |

### Shared by both scripts

| Variable | Default | Purpose |
|---|---|---|
| `TC_TIMEFRAME_DAYS` | `30` | Days to populate, ending today. Any whole number from 1 to 90. `--days` overrides. |
| `TC_PEAK_HOUR_START` | `13` | Start of the busy window, hour of day **UTC**. 13 UTC ≈ 09:00 ET. |
| `TC_PEAK_HOUR_END` | `23` | End of the busy window. 80% of activity lands inside it. |
| `TC_WORKERS` | `4` | Parallel writes. `--workers` overrides. Lower it if you hit rate limits. |
| `TC_VERIFY_TLS` | `true` | Set `false` only for an instance with a self-signed certificate. |

### `tc_case_generator.py` only

| Variable | Default | Purpose |
|---|---|---|
| `TC_WEEKDAY_MIN_CASES` / `TC_WEEKDAY_MAX_CASES` | `10` / `30` | Cases per weekday. |
| `TC_WEEKEND_MIN_CASES` / `TC_WEEKEND_MAX_CASES` | `1` / `3` | Cases per weekend day. |
| `TC_CASE_TYPES` | six values | Comma-separated. Drawn uniformly per case. |
| `TC_CASE_TYPE_ATTRIBUTE` | `Case Type` | Attribute type the case type is written to. **Must already exist** — see [Case Type attribute](#case-type-attribute). |
| `TC_RESOLUTIONS_MET` | 3 values | Resolutions used when closing a case that met SLA. Instance-specific. |
| `TC_RESOLUTIONS_BREACHED` | 4 values | Resolutions used when closing a breached case. Instance-specific. |
| `TC_TAGS` | *(none)* | Tags applied to every case. Set one to make demo data easy to bulk-delete. |

### `tc_metric_generator.py` only

| Variable | Default | Purpose |
|---|---|---|
| `TC_METRIC_WEEKDAY_MIN` / `TC_METRIC_WEEKDAY_MAX` | `1` / `10` | Data points per metric per weekday. |
| `TC_METRIC_WEEKEND_MIN` / `TC_METRIC_WEEKEND_MAX` | `1` / `2` | Data points per metric per weekend day. |
| `TC_METRIC_NAMES` | five values | Comma-separated. 45 characters max per name (API limit). |
| `TC_METRIC_DATA_TYPE` | `Sum` | Only applied when creating a new metric. One of Average, Count, First, Last, Max, Min, Sum. |
| `TC_METRIC_INTERVAL` | `Daily` | Only applied when creating a new metric. One of Hourly, Daily, Weekly, Monthly, Yearly. |

### `.env` syntax

The loader is deliberately minimal, so two rules matter:

- A comment must be on its own line, or separated from the value by a space —
  `TC_WORKERS=4 # four` works, `TC_WORKERS=4# four` does not.
- If a value legitimately contains `" #"`, wrap the whole value in quotes.
  Secrets containing `#` with no leading space are fine unquoted.

Don't quote values that don't need it, and don't wrap comma-separated lists in
brackets — they're split on commas as-is.

## Workflow Cases / SLA

`tc_case_generator.py` populates Workflow Cases so SLA dashboards have data.

### Usage

Always dry-run first — it plans everything and prints the distribution without
touching the API:

```bash
python tc_case_generator.py --days 30 --dry-run
```

Then create for real:

```bash
python tc_case_generator.py --days 30
```

| Flag | Purpose |
|---|---|
| `--days N` | Timeframe ending today, 1–90 days. Default 30 (or `TC_TIMEFRAME_DAYS`). |
| `--dry-run` | Plan and summarize only; writes `runs/dryrun-*.jsonl`. |
| `--seed N` | Reproducible output. |
| `--workers N` | Parallel creations, default 4. |
| `--env-file PATH` | Alternate `.env` location. |
| `--skip-preflight` | Skip the auth / attribute-type probe. |
| `--cleanup MANIFEST` | Delete every case from a prior run. Prompts unless `--yes`. |

### Volume

Cases per day are drawn randomly: **10–30 on weekdays, 1–3 on weekends**. Open
times are biased toward business hours (80% inside `TC_PEAK_HOUR_START`–
`TC_PEAK_HOUR_END` UTC, 20% spread across the rest). All times are UTC.

### SLA model

ThreatConnect derives both SLAs from the four timestamp fields:

```
detection duration = caseDetectionTime - caseOccurrenceTime
response duration  = caseCloseTime     - caseOpenTime
```

Thresholds are per-severity, in seconds:

| Severity | Detection | Response |
|---|---|---|
| Low | 172,800 (48h) | 172,800 (48h) |
| Medium | 86,400 (24h) | 86,400 (24h) |
| High | 7,200 (2h) | 7,200 (2h) |
| Critical | 1,800 (30m) | 1,800 (30m) |

Severity is drawn at roughly Low 30% / Medium 38% / High 24% / Critical 8%, and
every duration is generated against *that* severity's threshold — so a Critical
case that meets SLA closes within 30 minutes while a Low one has 48 hours.

Timestamps are always ordered `occurrence ≤ detection ≤ open ≤ close`. Detection
lands 30s–15m before the case opens, and occurrence precedes detection by the
detection duration — so occurrence often falls on an earlier day, which is
realistic.

#### Outcomes

| Outcome | Detection | Response | Status |
|---|---|---|---|
| `met` | within | within | Closed |
| `detection_breach` | **over** | within | Closed |
| `response_breach` | within | **over** | Closed (late) |
| `both_breach` | **over** | **over** | Closed |
| `overdue_open` | either | clock already blown | **Open** |
| `pending` | within | clock still running | **Open** |

Prior days use a ~62/14/13/5/6 mix of met / detection-breach / response-breach /
both-breach / overdue-open. Today is weighted toward in-flight work (~40%
pending, 15% overdue). Anything not deliberately pending or breaching is closed
out automatically, per requirement.

Outcome selection is feasibility-checked against the clock. A Low-severity case
can't be 48h overdue if today only started six hours ago, so the generator falls
back through the mix — near midnight UTC today's cases are almost entirely
`pending`, which is what real data looks like at that hour. No case ever gets a
timestamp in the future.

### Case Type attribute

Every case gets exactly one attribute of type **`Case Type`**, drawn uniformly at
random from:

Strategic Threat Hunt · RFI Response · Vulnerability Bulletin Review · Tactical
Threat Hunt · Intelligence Import Review · Domain Impersonation Investigation

> **This attribute type must already exist in your instance**, with `Case` as an
> applicable type (System Settings → Attribute Types). If it's registered under
> a different name, set `TC_CASE_TYPE_ATTRIBUTE`.

ThreatConnect accepts a case carrying an unknown attribute type and **silently
drops the attribute** — the POST still returns 201. So the script doesn't trust
the status code:

1. Preflight does a read-only `GET /v3/attributeTypes` lookup. This listing can
   be role- or owner-scoped, so an empty result is only a note, never fatal.
2. The **first case of the run** is created on its own and read back with
   `?fields=attributes`. If the attribute didn't persist, the run stops after
   that one case rather than producing hundreds without it.

The first case is one you wanted anyway, so nothing is created just to be thrown
away — and **no delete permission is required** at any point during a run.

Cases are named `{Case Type} - {caseOpenTime}`, e.g.
`Tactical Threat Hunt - 2026-08-06T14:34:37Z`.

### How timestamps are written

ThreatConnect stamps `caseCloseTime` from the server clock when status flips to
`Closed`, so the script:

1. `POST /api/v3/cases` — creates the case **Open** with occurrence, detection,
   and open times plus the attribute.
2. `PUT /api/v3/cases/{id}` — flips to `Closed` and re-sends *all four*
   timestamps so the server value doesn't win.
3. Reads back the result and, if any timestamp drifted more than 90 seconds from
   what was requested, issues one corrective `PUT`. Anything still wrong after
   that is logged as a `WARN` line and recorded in the manifest.

### Run manifests & cleanup

Every run writes `runs/run-<timestamp>.jsonl` — one JSON object per case with
its ID, both durations, both SLA thresholds, and pass/fail booleans. Useful for
validating the dashboard independently of ThreatConnect.

To remove a run's cases:

```bash
python tc_case_generator.py --cleanup runs/run-20260812-155007.jsonl
```

This **deletes cases permanently** and prompts for confirmation. It only touches
IDs recorded in that manifest.

Cleanup is the one operation that needs delete permission on Workflow Cases —
generating never does. If the API user doesn't have it, cleanup stops on the
first 403 without deleting anything and tells you so. In that case, set
`TC_TAGS=SLA Demo Data` before your run and bulk-delete by tag in the UI. Cases
also carry an `xid` of `slagen-<runid>-<n>` for identification.

### Caveats

- `resolution` allowable values are **instance-specific**. The defaults are safe
  ThreatConnect stock values; confirm yours and override with
  `TC_RESOLUTIONS_MET` / `TC_RESOLUTIONS_BREACHED` if a case fails to close.
- Cases are created in the API user's owner/org — there's no owner field on the
  v3 case body.
- Volume scales with the window: roughly **15 cases per day**, at about two API
  calls each. A 7-day run is ~110 cases, 30 days ~450, 90 days ~1,300 (~2,700
  calls). Dry-run first to see the exact count. Tune `--workers` if you hit rate
  limits; 429s and 5xx are retried with exponential backoff.

## Custom metrics

`tc_metric_generator.py` creates the custom metrics a reporting dashboard graphs
and backfills their daily counts. Custom metrics live in the **v2** API — there's
no v3 equivalent.

### Usage

```bash
python tc_metric_generator.py --days 30 --dry-run   # plan only, no API calls
python tc_metric_generator.py --days 30             # create + populate
python tc_metric_generator.py --create-only         # create the metrics, no data
```

| Flag | Purpose |
|---|---|
| `--days N` | Timeframe ending today, 1–90 days. Default 30 (or `TC_TIMEFRAME_DAYS`). |
| `--dry-run` | Plan and summarize only; writes `runs/metrics-dryrun-*.jsonl`. |
| `--seed N` | Reproducible output. |
| `--workers N` | Parallel metric-days, default 4. |
| `--env-file PATH` | Alternate `.env` location. |
| `--check` | Read-only: verify credentials and report which metrics exist. |
| `--create-only` | Create missing metrics, then stop. |
| `--populate-only` | Only populate metrics that already exist; never create one. |
| `--cleanup MANIFEST` | Delete the metrics a prior run created. Prompts unless `--yes`. |

### Metrics

| Name | dataType | interval | keyedValues | description |
|---|---|---|---|---|
| CTI Reports Generated | Sum | Daily | false | *same as name* |
| RFIs Answered | Sum | Daily | false | *same as name* |
| ServiceNow Tickets Generated | Sum | Daily | false | *same as name* |
| Threat Hunts Run | Sum | Daily | false | *same as name* |
| CVEs Shared with Vulnerability Team | Sum | Daily | false | *same as name* |

Override the list with `TC_METRIC_NAMES` (comma-separated, 45 characters max per
name — the API limit, checked before anything is sent).

`GET /api/v2/customMetrics` runs first, so the script only creates what's
actually missing and never touches an existing metric's configuration. If a
metric already exists with a different `dataType` or `interval`, that's printed
as a note and data is still posted. If it exists with `keyedValues=true` it's
**skipped**, because non-keyed writes to a keyed metric are rejected.

### Volume

Data points per metric per day are drawn randomly: **1–10 on weekdays, 1–2 on
weekends** (`TC_METRIC_WEEKDAY_MIN`/`MAX`, `TC_METRIC_WEEKEND_MIN`/`MAX`). Each
point is posted as `value: 1` with a `date` biased toward business hours, the
same distribution the case generator uses — so with `dataType: Sum` the day's
bucket totals to the drawn count.

Today is scaled down to the share of a normal business day that has actually
elapsed, so the trailing point on a graph reads as in-progress rather than as a
suspiciously quiet full day. At 17:00 UTC that's about half. No point is ever
stamped in the future.

Each data point is one POST, so the call count tracks the window: with the five
default metrics that's roughly 150 points over 7 days, 640 over 30, and 1,900
over 90. Dry-run to see the exact plan before committing to a long window.

### How data is written

```
POST /api/v2/customMetrics/{name}/data?returnValue=true
{"value": 1, "date": "2026-08-12T14:44:00Z"}
```

Each metric-day is posted in chronological order by a single worker, and the
last response carries that bucket's running total, which is recorded in the
manifest as `bucketValue` — a cheap check that the day landed as planned.

> **Sum metrics accumulate.** Re-running the same timeframe *adds* to whatever is
> already in those buckets rather than replacing it. Populate a window once, or
> expect the numbers to stack.

Because of that, these writes are treated as non-idempotent: a 429 is retried
(the request was rejected, so nothing was applied), but a 5xx or a read timeout
fails the metric-day instead of risking a double count. Metric creation and the
listing call retry normally.

### Run manifests & cleanup

Every run writes `runs/metrics-<timestamp>.jsonl`: one `kind: "metric"` record
per metric (with `created: true|false`) followed by one `kind: "data"` record per
metric-day carrying its planned timestamps, points posted, and returned bucket
value.

```bash
python tc_metric_generator.py --cleanup runs/metrics-20260812-165834.jsonl
```

The API can't delete individual data points — dropping a metric's history means
deleting the metric. So cleanup only deletes metrics that **this run created**,
lists them for confirmation, and leaves pre-existing ones untouched.
