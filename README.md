# organ-production-watchdog

A **pure decider** that pattern-matches a handed-in batch of production log
entries and classifies them into deduplicated **incidents**, then advises
whether to **page the operator**, **surface an alert**, or stay **all-clear**.

This is the pure core of discovery-engine's
`app/services/production_watchdog.py` — specifically `detect_incidents` +
`_fingerprint` + `_parse_ts` + the `_PATTERNS` catalogue. The impure work
stays in the spine:

| Spine (effects) | Organ (decision) |
|---|---|
| pull recent Railway logs (`fetch_recent_logs`) | is *handed* the entries in `state.log_entries` |
| dedup against already-alerted fingerprints (DB read) | emits every incident with its stable `fingerprint`; spine decides which are new |
| insert the `production_alert` PendingWidgetAction + Twilio escalation | only advises via `has_critical` / `recommendation` |
| read 5xx-spike thresholds from env vars | reads them from `context` |

## Interface

Input (stdin or `ORGAN_INPUT=<file> python3 organ.py`):

```json
{
  "state": {
    "log_entries": [
      {"timestamp": "2026-05-20T03:14:00Z",
       "message": "psycopg2.OperationalError: could not connect ...",
       "severity": "error"}
    ]
  },
  "context": {
    "fivexx_spike_threshold": 5,
    "fivexx_spike_window_seconds": 300
  }
}
```

Output:

```json
{
  "output": {
    "incidents": [ {"label": "db_connection_timeout", "severity": "critical",
                    "suspected_cause": "...", "excerpt": "...",
                    "fingerprint": "ab12...", "first_seen": "...",
                    "last_seen": "...", "hit_count": 2} ],
    "incident_count": 1,
    "critical_count": 1,
    "warning_count": 0,
    "has_critical": true,
    "recommendation": "page_operator"
  },
  "rationale": "1 critical incident(s) detected ...",
  "self_metric": {"confidence": 1.0, "decision_path": "evaluated",
                  "incident_count": 1, "critical_count": 1}
}
```

`recommendation` ∈ `page_operator` (≥1 critical) / `surface_alert`
(warnings only) / `all_clear` (none). Fail-safe: malformed / empty `state`
returns `all_clear`, never a confident-wrong page.

## Run

```bash
python -m pytest -v             # unit tests
ORGAN_INPUT=samples/critical_db_outage.json python3 organ.py
```

Stdlib-only, deterministic, no side effects. See `CONTRACT.md`.
