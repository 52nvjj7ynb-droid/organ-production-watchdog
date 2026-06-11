#!/usr/bin/env python3
"""
Production Watchdog Organ — extracted decision logic from discovery-engine.

A pure decider that pattern-matches a handed-in batch of production log
entries and classifies them into deduplicated *incidents* (crash / OOM /
db-connection-timeout / OAuth-expiry / sustained-5xx / unhandled-traceback),
returning a "page the operator vs surface an alert vs all-clear" verdict.

This is the pure core of discovery-engine's
``app/services/production_watchdog.py`` (``detect_incidents`` +
``_fingerprint`` + ``_parse_ts`` + the ``_PATTERNS`` catalogue). The impure
parts are the spine's job:
  * pulling the recent Railway logs (``fetch_recent_logs``) — the organ is
    *handed* the entries in ``state.log_entries``, it never fetches them,
  * dedup against already-alerted fingerprints (``_recent_fingerprints``,
    a DB read) — the organ emits *every* detected incident with its stable
    fingerprint; the spine decides which are new,
  * inserting the ``production_alert`` PendingWidgetAction + the Twilio
    escalation (``maybe_alert_production_incident``) — the organ only
    *advises* via ``has_critical`` / ``recommendation``,
  * reading the 5xx-spike thresholds from environment variables — passed
    in ``context``.

Contract (see CONTRACT.md):
  INPUT state: {
    "log_entries": [                                 # the handed-in log batch
      {"timestamp": "2026-05-20T03:14:00Z",          # ISO-8601 (best-effort)
       "message": "psycopg2.OperationalError: ...",  # the log line to match
       "severity": "error"},                         # Railway's own level (unused
      ...                                             #   for matching; informational)
    ]
  }

  INPUT context (all optional — organ works with context absent): {
    "fivexx_spike_threshold": 5,        # >this many 5xx in the window -> spike
    "fivexx_spike_window_seconds": 300  # sliding-window width for the spike
  }

  OUTPUT: {
    "output": {
      "incidents": [ {label, severity, suspected_cause, excerpt,
                      fingerprint, first_seen, last_seen, hit_count}, ... ],
      "incident_count": int,
      "critical_count": int,
      "warning_count": int,
      "has_critical": bool,       # gates the urgent (page-the-operator) path
      "recommendation": str       # page_operator / surface_alert / all_clear
    },
    "rationale": str,
    "self_metric": { "confidence": float, "decision_path": str,
                     "incident_count": int, "critical_count": int }
  }

The organ is pure: all inputs via JSON, no DB/network/clock calls,
deterministic, stdlib-only, fail-safe to ``all_clear`` (never a
confident-wrong "page the operator") on malformed / empty ``state``.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timedelta

# ---------------------------------------------------------------------
# Pattern catalogue — ported verbatim from
# app/services/production_watchdog.py::_PATTERNS. Order matters: the first
# matching pattern wins, so 'critical' patterns precede their 'warning'
# super-patterns where overlap exists.
# ---------------------------------------------------------------------

_PATTERNS: tuple[tuple[str, str, "re.Pattern[str]", str], ...] = (
    # Critical — service-down or near-down conditions.
    (
        "db_connection_timeout",
        "critical",
        re.compile(
            r"connection.*time(?:d?\s?out|out)|psycopg2\.OperationalError.*could not connect|postgres.*unreachable",
            re.IGNORECASE,
        ),
        "Database connection timing out. Last incident shape: "
        "postgres.railway.internal unreachable at gunicorn boot, "
        "crash-looped through _auto_migrate.",
    ),
    (
        "gunicorn_worker_exit",
        "critical",
        re.compile(
            r"gunicorn.*(?:worker|process).*(?:exited|killed|aborted|terminated)|"
            r"\[CRITICAL\] WORKER TIMEOUT",
            re.IGNORECASE,
        ),
        "Gunicorn worker process exited unexpectedly. Worker may "
        "be crash-looping; web service likely 502'ing requests.",
    ),
    (
        "oom_kill",
        "critical",
        re.compile(
            r"\bOOM\b|out of memory|MemoryError|oom-?killer|killed process \d+",
            re.IGNORECASE,
        ),
        "Out-of-memory kill. Either a runaway request handler or a "
        "background job exceeded the Railway plan's memory cap.",
    ),
    # Warning — degraded but not down.
    (
        "oauth_token_expired",
        "warning",
        re.compile(
            r"(?:OAuth|token).*(?:expired|revoked|invalid_grant)|"
            r"mailer.*(?:token|credentials).*(?:expired|invalid)|"
            r"google.*(?:RefreshError|invalid_grant)",
            re.IGNORECASE,
        ),
        "OAuth token expired (mailer / calendar / Google). User-"
        "visible symptoms appear when a login code fails to send "
        "or a calendar booking 500s. Refresh the token in "
        "/admin/settings.",
    ),
    (
        "python_traceback",
        "warning",
        re.compile(r"^Traceback \(most recent call last\):", re.MULTILINE),
        "Unhandled exception surfaced from a request handler or "
        "background job. Pull the full traceback from Railway logs "
        "for the line + frame.",
    ),
)

# Synthetic '5xx_rate_spike' pattern — a window-aggregate, not a single
# line match, so it lives out of band from _PATTERNS.
_5XX_SPIKE_LABEL = "5xx_rate_spike"
_5XX_SPIKE_SEVERITY = "critical"
_DEFAULT_5XX_SPIKE_THRESHOLD = 5
_DEFAULT_5XX_SPIKE_WINDOW_SECONDS = 5 * 60
_5XX_REGEX = re.compile(
    r"\b5\d{2}\b|HTTP/[0-9.]+\"\s+5\d{2}|status[=: ]+5\d{2}", re.IGNORECASE
)


def _int(value, default: int, floor: int = 0) -> int:
    """Coerce a context value to a floored int, falling back to ``default``
    on None/garbage. Mirrors the try/except int() pattern in the source's
    env-var readers."""
    try:
        if value is None:
            return int(default)
        return max(floor, int(value))
    except (TypeError, ValueError):
        return int(default)


def _parse_ts(raw):
    """Best-effort ISO-8601 parser. Returns None for empty / malformed so
    callers can drop the timestamp without raising. Mirrors the source
    ``_parse_ts`` exactly (naive UTC for window math)."""
    if not raw:
        return None
    try:
        s = raw.rstrip("Z")
        return datetime.fromisoformat(s).replace(tzinfo=None)
    except (TypeError, ValueError):
        return None


def _fingerprint(label: str, excerpt: str) -> str:
    """Stable signature for dedup. Hashes label + a normalised excerpt so
    two log lines with shifting timestamps / pids / request-ids collapse to
    one fingerprint while a genuinely different incident gets its own.
    Mirrors the source ``_fingerprint`` exactly."""
    norm = re.sub(r"\d{4}-\d{2}-\d{2}T[\d:.+-]+Z?", "", excerpt or "")
    norm = re.sub(r"\b\d{3,}\b", "", norm)  # PIDs, request ids, ports
    norm = re.sub(r"0x[0-9a-fA-F]+", "", norm)  # memory addresses
    norm = re.sub(r"\s+", " ", norm).strip().lower()[:200]
    payload = f"{label}|{norm}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _detect_incidents(log_entries, spike_threshold: int, spike_window: int):
    """Pattern-match a batch of log entries -> sorted list of incident dicts.

    Faithful port of ``app/services/production_watchdog.py::detect_incidents``,
    with the 5xx-spike threshold + window lifted to parameters (context knobs)
    rather than module constants. Empty input -> empty output; malformed
    entries are skipped silently."""
    if not log_entries:
        return []

    incidents_by_fp: dict = {}
    fivexx_timestamps: list = []
    fivexx_excerpt = None

    for entry in log_entries:
        if not isinstance(entry, dict):
            continue
        message = (entry.get("message") or "").strip()
        if not message:
            continue
        ts_raw = entry.get("timestamp") or ""
        ts = _parse_ts(ts_raw)

        # Per-pattern match — first matching pattern wins.
        for label, severity, regex, suspected_cause in _PATTERNS:
            if regex.search(message):
                fp = _fingerprint(label, message)
                cur = incidents_by_fp.get(fp)
                if cur is None:
                    incidents_by_fp[fp] = {
                        "fingerprint": fp,
                        "label": label,
                        "severity": severity,
                        "suspected_cause": suspected_cause,
                        "excerpt": message[:1000],
                        "first_seen": ts_raw,
                        "last_seen": ts_raw,
                        "hit_count": 1,
                    }
                else:
                    cur["hit_count"] += 1
                    cur["last_seen"] = ts_raw or cur["last_seen"]
                break

        # 5xx-spike accumulator — independent of the _PATTERNS loop so a
        # Traceback-bearing 500 hits both the python_traceback match AND
        # counts toward the rate spike.
        if _5XX_REGEX.search(message):
            if ts is not None:
                fivexx_timestamps.append(ts)
            if fivexx_excerpt is None:
                fivexx_excerpt = message[:1000]

    if len(fivexx_timestamps) > spike_threshold:
        fivexx_timestamps.sort()
        window = timedelta(seconds=spike_window)
        for i, anchor in enumerate(fivexx_timestamps):
            count = sum(
                1 for t in fivexx_timestamps[i:] if (t - anchor) <= window
            )
            if count > spike_threshold:
                fp = _fingerprint(
                    _5XX_SPIKE_LABEL, f"{count}@{anchor.isoformat()}"
                )
                incidents_by_fp[fp] = {
                    "fingerprint": fp,
                    "label": _5XX_SPIKE_LABEL,
                    "severity": _5XX_SPIKE_SEVERITY,
                    "suspected_cause": (
                        f"More than {spike_threshold} 5xx responses "
                        f"observed within {spike_window // 60}min. "
                        "Sustained server-error rate; users likely seeing "
                        "broken pages or failing requests."
                    ),
                    "excerpt": (fivexx_excerpt or "")[:1000],
                    "first_seen": fivexx_timestamps[0].isoformat(),
                    "last_seen": fivexx_timestamps[-1].isoformat(),
                    "hit_count": len(fivexx_timestamps),
                }
                break

    return sorted(
        incidents_by_fp.values(),
        key=lambda i: (0 if i["severity"] == "critical" else 1, i["label"]),
    )


def _result(incidents, *, confidence, decision_path, rationale):
    """Build the standard envelope. ``output`` always carries EXACTLY the
    six declared output ports so the ports-conformance writes-exactly check
    holds on every path (including skip / error)."""
    critical = sum(1 for i in incidents if i.get("severity") == "critical")
    warning = sum(1 for i in incidents if i.get("severity") == "warning")
    has_critical = critical > 0
    if has_critical:
        recommendation = "page_operator"
    elif incidents:
        recommendation = "surface_alert"
    else:
        recommendation = "all_clear"
    return {
        "output": {
            "incidents": incidents,
            "incident_count": len(incidents),
            "critical_count": critical,
            "warning_count": warning,
            "has_critical": has_critical,
            "recommendation": recommendation,
        },
        "rationale": rationale,
        "self_metric": {
            "confidence": confidence,
            "decision_path": decision_path,
            "incident_count": len(incidents),
            "critical_count": critical,
        },
    }


def decide(state: dict, context: dict | None = None) -> dict:
    """Classify a handed-in batch of production log entries into deduplicated
    incidents and advise whether to page the operator. Pure, deterministic,
    fail-safe to ``all_clear``."""
    context = context or {}
    try:
        spike_threshold = _int(
            context.get("fivexx_spike_threshold"), _DEFAULT_5XX_SPIKE_THRESHOLD
        )
        spike_window = _int(
            context.get("fivexx_spike_window_seconds"),
            _DEFAULT_5XX_SPIKE_WINDOW_SECONDS,
            floor=1,
        )

        if not isinstance(state, dict) or not state:
            return _result(
                [],
                confidence=0.3,
                decision_path="empty_state",
                rationale=(
                    "No state supplied — no log entries to evaluate, "
                    "all clear (no incident signal)."
                ),
            )

        log_entries = state.get("log_entries")
        if not isinstance(log_entries, list) or not log_entries:
            return _result(
                [],
                confidence=0.3,
                decision_path="no_log_entries",
                rationale=(
                    "No log entries in batch — nothing to pattern-match, "
                    "all clear."
                ),
            )

        incidents = _detect_incidents(log_entries, spike_threshold, spike_window)

        if not incidents:
            return _result(
                [],
                confidence=1.0,
                decision_path="evaluated_clean",
                rationale=(
                    f"Scanned {len(log_entries)} log entr"
                    f"{'y' if len(log_entries) == 1 else 'ies'} — no incident "
                    "pattern matched. Production looks healthy."
                ),
            )

        critical = sum(1 for i in incidents if i["severity"] == "critical")
        if critical:
            labels = ", ".join(
                sorted({i["label"] for i in incidents if i["severity"] == "critical"})
            )
            rationale = (
                f"{critical} critical incident(s) detected ({labels}) across "
                f"{len(incidents)} total — page the operator: a service-down "
                "or near-down condition is in the logs."
            )
        else:
            labels = ", ".join(sorted({i["label"] for i in incidents}))
            rationale = (
                f"{len(incidents)} warning-level incident(s) detected "
                f"({labels}) — surface an alert; degraded but not down."
            )

        return _result(
            incidents,
            confidence=1.0,
            decision_path="evaluated",
            rationale=rationale,
        )
    except Exception as e:  # noqa: BLE001 — fail-safe to the conservative verdict
        return _result(
            [],
            confidence=0.0,
            decision_path="decision_error",
            rationale=f"Organ error ({e}) — failing safe to all_clear (no page).",
        )


def main() -> int:
    path = os.environ.get("ORGAN_INPUT")
    raw = open(path).read() if path else sys.stdin.read()
    try:
        payload = json.loads(raw)
        state = payload["state"]
    except Exception as e:
        print(json.dumps({"error": f"invalid input: {e}"}), file=sys.stderr)
        return 1
    print(json.dumps(decide(state, payload.get("context")), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
