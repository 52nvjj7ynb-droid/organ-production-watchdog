"""Tests for the production-watchdog organ + its ports-conformance check."""
import json
import os
import subprocess
import sys

import pytest

import organ

HERE = os.path.dirname(os.path.abspath(__file__))

DB_OUTAGE = {
    "log_entries": [
        {"timestamp": "2026-05-20T03:14:00Z", "message": "psycopg2.OperationalError: could not connect to server: connection timed out", "severity": "error"},
        {"timestamp": "2026-05-20T03:14:05Z", "message": "[CRITICAL] WORKER TIMEOUT (pid:42)", "severity": "critical"},
    ]
}


# --- envelope shape ---------------------------------------------------

def _assert_envelope(result):
    assert set(result) == {"output", "rationale", "self_metric"}
    out = result["output"]
    assert set(out) == {
        "incidents", "incident_count", "critical_count",
        "warning_count", "has_critical", "recommendation",
    }
    assert isinstance(result["rationale"], str) and result["rationale"]
    sm = result["self_metric"]
    assert 0.0 <= sm["confidence"] <= 1.0


def test_envelope_on_every_path():
    for state in (None, {}, {"log_entries": []}, DB_OUTAGE):
        _assert_envelope(organ.decide(state))


# --- detection behaviour ---------------------------------------------

def test_critical_incident_pages_operator():
    r = organ.decide(DB_OUTAGE)
    out = r["output"]
    assert out["has_critical"] is True
    assert out["critical_count"] >= 1
    assert out["recommendation"] == "page_operator"
    labels = {i["label"] for i in out["incidents"]}
    assert "db_connection_timeout" in labels
    assert "gunicorn_worker_exit" in labels


def test_warning_only_surfaces_alert():
    r = organ.decide({
        "log_entries": [
            {"timestamp": "2026-06-01T09:00:00Z", "message": "google.auth.exceptions.RefreshError: invalid_grant", "severity": "warning"},
        ]
    })
    out = r["output"]
    assert out["has_critical"] is False
    assert out["warning_count"] == 1
    assert out["recommendation"] == "surface_alert"
    assert out["incidents"][0]["label"] == "oauth_token_expired"


def test_clean_logs_all_clear():
    r = organ.decide({
        "log_entries": [
            {"timestamp": "2026-06-11T07:00:00Z", "message": "GET /healthz returned 200 OK", "severity": "info"},
        ]
    })
    out = r["output"]
    assert out["incident_count"] == 0
    assert out["recommendation"] == "all_clear"
    assert r["self_metric"]["decision_path"] == "evaluated_clean"


def test_empty_state_fail_safe():
    r = organ.decide({})
    assert r["output"]["recommendation"] == "all_clear"
    assert r["output"]["has_critical"] is False
    assert r["self_metric"]["decision_path"] == "empty_state"


def test_dedup_collapses_same_fingerprint():
    # Same db-timeout shape with shifting timestamp/pid -> one incident.
    r = organ.decide({
        "log_entries": [
            {"timestamp": "2026-05-20T03:14:00Z", "message": "psycopg2.OperationalError: could not connect to server: connection timed out (pid 100)", "severity": "error"},
            {"timestamp": "2026-05-20T03:14:09Z", "message": "psycopg2.OperationalError: could not connect to server: connection timed out (pid 205)", "severity": "error"},
        ]
    })
    incs = [i for i in r["output"]["incidents"] if i["label"] == "db_connection_timeout"]
    assert len(incs) == 1
    assert incs[0]["hit_count"] == 2


def test_5xx_spike_detected_and_threshold_tunable():
    entries = [
        {"timestamp": f"2026-06-11T07:0{i}:00Z", "message": f"GET /x status=500 req{i}", "severity": "error"}
        for i in range(8)
    ]
    r = organ.decide({"log_entries": entries})
    labels = {i["label"] for i in r["output"]["incidents"]}
    assert "5xx_rate_spike" in labels
    assert r["output"]["has_critical"] is True

    # Raise the threshold above the count -> no spike.
    r2 = organ.decide({"log_entries": entries}, {"fivexx_spike_threshold": 100})
    labels2 = {i["label"] for i in r2["output"]["incidents"]}
    assert "5xx_rate_spike" not in labels2


def test_incidents_sorted_critical_first():
    r = organ.decide({
        "log_entries": [
            {"timestamp": "2026-06-01T09:00:00Z", "message": "google OAuth invalid_grant expired", "severity": "warning"},
            {"timestamp": "2026-06-01T09:00:01Z", "message": "killed process 4242: out of memory", "severity": "error"},
        ]
    })
    sev = [i["severity"] for i in r["output"]["incidents"]]
    assert sev == sorted(sev, key=lambda s: 0 if s == "critical" else 1)
    assert sev[0] == "critical"


def test_malformed_entries_skipped():
    r = organ.decide({"log_entries": ["not a dict", {"message": ""}, {"no_message": 1}, 42]})
    assert r["output"]["incident_count"] == 0
    assert r["output"]["recommendation"] == "all_clear"


def test_deterministic():
    assert organ.decide(DB_OUTAGE) == organ.decide(DB_OUTAGE)


# --- stdin / ORGAN_INPUT entrypoint -----------------------------------

def test_main_via_stdin():
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, "organ.py")],
        input=json.dumps({"state": DB_OUTAGE}),
        capture_output=True, text=True,
    )
    assert proc.returncode == 0
    out = json.loads(proc.stdout)
    assert out["output"]["has_critical"] is True


def test_main_invalid_input_nonzero():
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, "organ.py")],
        input="not json", capture_output=True, text=True,
    )
    assert proc.returncode == 1


# --- samples conform --------------------------------------------------

def test_samples_run_clean():
    sample_dir = os.path.join(HERE, "samples")
    for s in os.listdir(sample_dir):
        if not s.endswith(".json"):
            continue
        with open(os.path.join(sample_dir, s)) as f:
            payload = json.load(f)
        r = organ.decide(payload["state"], payload.get("context"))
        _assert_envelope(r)


# --- ports.json conformance ------------------------------------------

def test_check_ports_passes():
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, "check_ports.py")],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr


def test_ports_types_in_vocabulary():
    with open(os.path.join(HERE, "ports.json")) as f:
        ports = json.load(f)
    with open(os.path.join(HERE, "types.json")) as f:
        vocab = json.load(f)["types"]
    for p in ports["inputs"] + ports["outputs"]:
        assert p["type"] in vocab


# --- negative tests: the ports check must actually catch drift --------

def _run_check_ports(tmp_path):
    """Copy organ.py + types.json + samples into tmp_path with whatever
    ports.json / organ.py the caller wrote, run check_ports.py there."""
    import shutil
    shutil.copy(os.path.join(HERE, "check_ports.py"), tmp_path / "check_ports.py")
    return subprocess.run(
        [sys.executable, str(tmp_path / "check_ports.py")],
        capture_output=True, text=True, cwd=str(tmp_path),
    )


def _scaffold(tmp_path):
    import shutil
    shutil.copy(os.path.join(HERE, "organ.py"), tmp_path / "organ.py")
    shutil.copy(os.path.join(HERE, "types.json"), tmp_path / "types.json")
    (tmp_path / "samples").mkdir()
    shutil.copy(
        os.path.join(HERE, "samples", "critical_db_outage.json"),
        tmp_path / "samples" / "critical_db_outage.json",
    )


def test_check_ports_rejects_undeclared_input(tmp_path):
    _scaffold(tmp_path)
    bad = {
        "inputs": [{"name": "wrong_key", "type": "array", "required": True}],
        "outputs": [
            {"name": "incidents", "type": "array"},
            {"name": "incident_count", "type": "integer"},
            {"name": "critical_count", "type": "integer"},
            {"name": "warning_count", "type": "integer"},
            {"name": "has_critical", "type": "boolean"},
            {"name": "recommendation", "type": "string"},
        ],
    }
    (tmp_path / "ports.json").write_text(json.dumps(bad))
    assert _run_check_ports(tmp_path).returncode == 1


def test_check_ports_rejects_missing_output(tmp_path):
    _scaffold(tmp_path)
    bad = {
        "inputs": [{"name": "log_entries", "type": "array", "required": True}],
        "outputs": [{"name": "incidents", "type": "array"}],
    }
    (tmp_path / "ports.json").write_text(json.dumps(bad))
    assert _run_check_ports(tmp_path).returncode == 1


def test_check_ports_rejects_unknown_type(tmp_path):
    _scaffold(tmp_path)
    bad = {
        "inputs": [{"name": "log_entries", "type": "list_of_logs", "required": True}],
        "outputs": [
            {"name": "incidents", "type": "array"},
            {"name": "incident_count", "type": "integer"},
            {"name": "critical_count", "type": "integer"},
            {"name": "warning_count", "type": "integer"},
            {"name": "has_critical", "type": "boolean"},
            {"name": "recommendation", "type": "string"},
        ],
    }
    (tmp_path / "ports.json").write_text(json.dumps(bad))
    assert _run_check_ports(tmp_path).returncode == 1
