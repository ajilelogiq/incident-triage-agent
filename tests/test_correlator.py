"""
Unit tests for IncidentCorrelator and heuristic reasoning engine.
"""

from datetime import UTC, datetime

import pytest

from incident_triage_agent.correlator import IncidentCorrelator
from incident_triage_agent.models import ActionPriority, IncidentBrief, IncidentSeverity
from incident_triage_agent.normalizer import LogNormalizer


@pytest.fixture
def multi_stage_normalizer():
    normalizer = LogNormalizer()
    normalizer.ingest_dicts(
        [
            {
                "category": "api",
                "timestamp": "2026-11-14T14:20:30Z",
                "api_key_id": "key_live_99482fa8",
                "method": "GET",
                "endpoint": "/v1/customers",
                "status_code": 200,
                "response_time_ms": 42.1,
                "payload_size_bytes": 1450200,
                "source_ip": "198.51.100.7",
            },
            {
                "category": "auth",
                "timestamp": "2026-11-14T14:15:10Z",
                "user_id": "svc-admin@corp.example",
                "source_ip": "203.0.113.42",
                "action": "mfa_challenge",
                "success": False,
                "geo_location": "São Paulo, BR",
                "failure_reason": "MFA denied",
            },
            {
                "category": "database",
                "timestamp": "2026-11-14T14:24:15Z",
                "service_account": "readonly-analytics",
                "query_text": "SELECT * FROM billing.payment_methods WHERE status = 'active';",
                "table_accessed": "billing.payment_methods",
                "rows_returned": 52400,
                "duration_ms": 3120.4,
                "source_ip": "10.0.4.15",
            },
            {
                "category": "auth",
                "timestamp": "2026-11-14T14:19:00Z",
                "user_id": "svc-admin@corp.example",
                "source_ip": "198.51.100.7",
                "action": "oauth_token_grant",
                "success": True,
                "geo_location": "Dallas, TX, US",
            },
        ]
    )
    return normalizer


def test_correlator_end_to_end_heuristic(multi_stage_normalizer):
    correlator = IncidentCorrelator(normalizer=multi_stage_normalizer, incident_id="INC-TEST-002")
    brief, audit = correlator.generate_brief(strict_guardrails=True)

    # IncidentBrief validation
    assert brief.incident_id == "INC-TEST-002"
    assert brief.severity == IncidentSeverity.CRITICAL
    assert len(brief.attack_timeline) == 4
    assert brief.confidence_score >= 0.90

    # Chronological Ordering Verification
    timestamps = [stage.timestamp for stage in brief.attack_timeline]
    assert timestamps == sorted(timestamps)

    # Stage 1: Auth Failure
    assert brief.attack_timeline[0].source_ip == "203.0.113.42"
    assert brief.attack_timeline[0].mitre.technique_id == "T1110.003"

    # Stage 2: Token Grant
    assert brief.attack_timeline[1].source_ip == "198.51.100.7"
    assert brief.attack_timeline[1].mitre.technique_id == "T1078.004"

    # Stage 3: API Abuse
    assert brief.attack_timeline[2].actor == "key_live_99482fa8"

    # Stage 4: DB Bulk Exfiltration
    assert brief.attack_timeline[3].actor == "readonly-analytics"
    assert "billing.payment_methods" in brief.attack_timeline[3].stage_title

    # Containment Action Prioritization
    p0_actions = [a for a in brief.containment_actions if a.priority == ActionPriority.P0_IMMEDIATE]
    assert len(p0_actions) >= 2  # Revoke OAuth token, Lock DB, Block IP

    # Guardrail Verification
    assert audit.passed is True
    assert len(audit.violations) == 0


def test_correlator_build_prompt(multi_stage_normalizer):
    correlator = IncidentCorrelator(normalizer=multi_stage_normalizer)
    prompt = correlator.build_prompt()

    assert "FORENSIC GROUND-TRUTH TELEMETRY STREAM" in prompt
    assert "STRICT ANTI-HALLUCINATION GUARDRAILS" in prompt
    assert "svc-admin@corp.example" in prompt
    assert "billing.payment_methods" in prompt


def test_correlator_custom_llm_caller(multi_stage_normalizer):
    # Mock LLM Caller returning a pre-built brief
    def mock_llm(prompt: str, schema: type[IncidentBrief]) -> IncidentBrief:
        return IncidentBrief(
            incident_id="INC-LLM-001",
            title="LLM Triaged Incident",
            severity=IncidentSeverity.HIGH,
            executive_summary="LLM analyzed summary.",
            root_cause_hypothesis="Compromised token.",
            blast_radius="Single customer route.",
            attack_timeline=[
                {
                    "stage_number": 1,
                    "timestamp": datetime(2026, 11, 14, 14, 15, 10, tzinfo=UTC),
                    "stage_title": "Auth Spike",
                    "description": "Observed auth denial.",
                    "evidence": "Raw log",
                    "source_ip": "203.0.113.42",
                    "actor": "svc-admin@corp.example",
                }
            ],
            observed_iocs=["203.0.113.42", "svc-admin@corp.example"],
            affected_assets=["svc-admin@corp.example"],
            containment_actions=[],
        )

    correlator = IncidentCorrelator(
        normalizer=multi_stage_normalizer,
        llm_caller=mock_llm,
        incident_id="INC-LLM-001",
    )
    brief, audit = correlator.generate_brief(strict_guardrails=True)

    assert brief.incident_id == "INC-LLM-001"
    assert brief.severity == IncidentSeverity.HIGH
    assert audit.passed is True


def test_correlator_multi_actor_auth_and_deduplicated_actions():
    normalizer = LogNormalizer()
    normalizer.ingest_dicts(
        [
            {
                "category": "auth",
                "timestamp": "2026-11-14T14:15:10Z",
                "user_id": "alice@corp.example",
                "source_ip": "203.0.113.10",
                "action": "mfa_challenge",
                "success": False,
                "geo_location": "São Paulo, BR",
            },
            {
                "category": "auth",
                "timestamp": "2026-11-14T14:16:10Z",
                "user_id": "bob@corp.example",
                "source_ip": "203.0.113.11",
                "action": "mfa_challenge",
                "success": False,
                "geo_location": "Frankfurt, DE",
            },
            {
                "category": "api",
                "timestamp": "2026-11-14T14:17:00Z",
                "api_key_id": "key_live_dup",
                "method": "GET",
                "endpoint": "/v1/customers",
                "status_code": 200,
                "response_time_ms": 12.0,
                "payload_size_bytes": 600000,
                "source_ip": "198.51.100.7",
            },
            {
                "category": "api",
                "timestamp": "2026-11-14T14:18:00Z",
                "api_key_id": "key_live_dup",
                "method": "GET",
                "endpoint": "/v1/customers",
                "status_code": 200,
                "response_time_ms": 14.0,
                "payload_size_bytes": 700000,
                "source_ip": "198.51.100.7",
            },
        ]
    )

    correlator = IncidentCorrelator(normalizer=normalizer, incident_id="INC-MULTI-001")
    brief, audit = correlator.generate_brief(strict_guardrails=True)

    assert audit.passed is True
    assert "alice@corp.example" in brief.observed_iocs
    assert "bob@corp.example" in brief.observed_iocs
    assert "alice@corp.example" in brief.affected_assets
    assert "bob@corp.example" in brief.affected_assets
    api_actions = [a for a in brief.containment_actions if a.target == "key_live_dup"]
    assert len(api_actions) == 1
