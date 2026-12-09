"""
Tests for Milestone 7: Portable Sigma Detection Rules & Purple-Team IncidentBrief Alignment.
"""

from pathlib import Path

import pytest

from incident_triage_agent import (
    DEFAULT_RULES_DIR,
    DEFAULT_SYNTHETIC_STREAM,
    IncidentCorrelator,
    LogNormalizer,
    SigmaEngine,
    SigmaParseError,
    load_sigma_rules,
    main,
    parse_sigma_yaml,
)


def test_load_repo_sigma_rules_validates_all_three_chains() -> None:
    rules = load_sigma_rules(DEFAULT_RULES_DIR)
    assert len(rules) == 3

    all_techniques = {tech for rule in rules for tech in rule.mitre_techniques}
    assert {"T1110", "T1528", "T1048"}.issubset(all_techniques)
    assert all(rule.id and rule.title and rule.logsource.category for rule in rules)


def test_sigma_yaml_parser_rejects_empty_or_invalid_yaml() -> None:
    with pytest.raises(SigmaParseError):
        parse_sigma_yaml("")

    with pytest.raises(SigmaParseError):
        parse_sigma_yaml("title: Incomplete Rule\n")


def test_sigma_engine_detects_default_synthetic_attack_chain() -> None:
    normalizer = LogNormalizer()
    normalizer.ingest_dicts(DEFAULT_SYNTHETIC_STREAM)
    timeline = normalizer.sort_timeline()

    engine = SigmaEngine()
    report = engine.evaluate_events(timeline)

    assert report.rules_loaded == 3
    assert report.rules_triggered == 3
    assert report.total_hits == 4
    assert {"T1110", "T1528", "T1048"}.issubset(set(report.mitre_techniques))


def test_sigma_engine_zero_false_positives_on_benign_telemetry() -> None:
    benign_events = [
        {
            "category": "auth",
            "timestamp": "2026-12-08T10:00:00Z",
            "user_id": "alice@corp.example",
            "source_ip": "10.1.2.3",
            "action": "mfa_challenge",
            "success": True,
            "geo_location": "Austin, TX, US",
        },
        {
            "category": "api",
            "timestamp": "2026-12-08T10:01:00Z",
            "api_key_id": "key_healthcheck",
            "method": "GET",
            "endpoint": "/v1/health",
            "status_code": 200,
            "response_time_ms": 12.5,
            "payload_size_bytes": 256,
            "source_ip": "10.1.2.4",
        },
        {
            "category": "database",
            "timestamp": "2026-12-08T10:02:00Z",
            "service_account": "db-maintenance-svc",
            "query_text": "VACUUM ANALYZE archive.audit_logs;",
            "table_accessed": "archive.audit_logs",
            "rows_returned": 0,
            "duration_ms": 450.0,
            "source_ip": "10.1.2.5",
        },
    ]
    normalizer = LogNormalizer()
    normalizer.ingest_dicts(benign_events)
    timeline = normalizer.sort_timeline()

    report = SigmaEngine().evaluate_events(timeline)
    assert report.rules_triggered == 0
    assert report.total_hits == 0
    assert report.matches == []


def test_purple_team_sigma_to_incident_brief_alignment() -> None:
    normalizer = LogNormalizer()
    normalizer.ingest_dicts(DEFAULT_SYNTHETIC_STREAM)
    timeline = normalizer.sort_timeline()

    engine = SigmaEngine()
    report = engine.evaluate_events(timeline)
    brief, _ = IncidentCorrelator(normalizer=normalizer).generate_brief(strict_guardrails=True)

    alignment = SigmaEngine.map_to_incident_brief(report, brief)
    assert alignment.aligned is True
    assert "T1110.003" in alignment.aligned_techniques
    assert "T1530" in alignment.aligned_techniques
    assert "T1567" in alignment.aligned_techniques
    assert "198.51.100.7" in alignment.ioc_overlap
    assert "billing.payment_methods" in alignment.asset_overlap

    rendered = report.render_markdown()
    assert "VERIFIED" in rendered
    assert "Purple-Team IncidentBrief Alignment" in rendered


def test_cli_sigma_flag_outputs_report_and_writes_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out_file = tmp_path / "sigma_report.md"
    with pytest.raises(SystemExit) as exc_info:
        main(["--sigma", "--output", str(out_file)])
    assert exc_info.value.code == 0

    stdout = capsys.readouterr().out
    assert "Sigma Detection & Purple-Team Verification Report" in stdout
    assert "VERIFIED" in stdout
    assert out_file.exists()
    assert "T1110" in out_file.read_text(encoding="utf-8")
