"""
Unit tests for DeterministicGuardrails in incident_triage_agent.
"""

from datetime import UTC, datetime

import pytest

from incident_triage_agent.guardrails import (
    DeterministicGuardrails,
    HallucinationViolationError,
)
from incident_triage_agent.models import (
    ActionPriority,
    AttackStage,
    IncidentBrief,
    IncidentSeverity,
    MitreAttackMapping,
    PrioritizedAction,
)
from incident_triage_agent.schemas import (
    ApiCallEvent,
    AuthAction,
    AuthEvent,
    DbQueryEvent,
    HttpMethod,
)


@pytest.fixture
def sample_telemetry():
    return [
        AuthEvent(
            timestamp=datetime(2026, 11, 14, 14, 15, 10, tzinfo=UTC),
            user_id="svc-admin@corp.example",
            source_ip="203.0.113.42",
            action=AuthAction.MFA_CHALLENGE,
            success=False,
            geo_location="São Paulo, BR",
            failure_reason="MFA timeout",
        ),
        AuthEvent(
            timestamp=datetime(2026, 11, 14, 14, 19, 0, tzinfo=UTC),
            user_id="svc-admin@corp.example",
            source_ip="198.51.100.7",
            action=AuthAction.OAUTH_TOKEN_GRANT,
            success=True,
            geo_location="Dallas, TX, US",
        ),
        ApiCallEvent(
            timestamp=datetime(2026, 11, 14, 14, 20, 30, tzinfo=UTC),
            api_key_id="key_live_99482fa8",
            method=HttpMethod.GET,
            endpoint="/v1/customers",
            status_code=200,
            response_time_ms=45.2,
            payload_size_bytes=1200000,
            source_ip="198.51.100.7",
        ),
        DbQueryEvent(
            timestamp=datetime(2026, 11, 14, 14, 24, 15, tzinfo=UTC),
            service_account="readonly-analytics",
            query_text="SELECT * FROM billing.payment_methods;",
            table_accessed="billing.payment_methods",
            rows_returned=52400,
            duration_ms=3200.0,
            source_ip="10.0.4.15",
        ),
    ]


@pytest.fixture
def valid_brief():
    return IncidentBrief(
        incident_id="INC-TEST-001",
        title="Test Valid Incident",
        severity=IncidentSeverity.CRITICAL,
        executive_summary="Executive summary of attack chain.",
        root_cause_hypothesis="Root cause is credential stuffing.",
        blast_radius="Exposed billing records.",
        attack_timeline=[
            AttackStage(
                stage_number=1,
                timestamp=datetime(2026, 11, 14, 14, 15, 10, tzinfo=UTC),
                stage_title="MFA Failure",
                description="MFA denied from São Paulo.",
                evidence="AuthEvent failure",
                source_ip="203.0.113.42",
                actor="svc-admin@corp.example",
                mitre=MitreAttackMapping(
                    tactic="Credential Access",
                    technique_id="T1110",
                    technique_name="Brute Force",
                ),
            ),
            AttackStage(
                stage_number=2,
                timestamp=datetime(2026, 11, 14, 14, 24, 15, tzinfo=UTC),
                stage_title="Database Query",
                description="Query on billing tables.",
                evidence="DbQueryEvent billing",
                source_ip="10.0.4.15",
                actor="readonly-analytics",
                mitre=MitreAttackMapping(
                    tactic="Exfiltration",
                    technique_id="T1567",
                    technique_name="Exfiltration Over Web Service",
                ),
            ),
        ],
        observed_iocs=[
            "203.0.113.42",
            "198.51.100.7",
            "svc-admin@corp.example",
            "readonly-analytics",
        ],
        affected_assets=[
            "svc-admin@corp.example",
            "/v1/customers",
            "billing.payment_methods",
        ],
        containment_actions=[
            PrioritizedAction(
                priority=ActionPriority.P0_IMMEDIATE,
                action="Revoke OAuth token",
                target="svc-admin@corp.example",
                owner="SecOps",
            )
        ],
    )


def test_ground_truth_extraction(sample_telemetry):
    guardrails = DeterministicGuardrails(sample_telemetry)
    gt = guardrails.ground_truth

    assert "203.0.113.42" in gt.ips
    assert "198.51.100.7" in gt.ips
    assert "10.0.4.15" in gt.ips
    assert "svc-admin@corp.example" in gt.user_ids
    assert "key_live_99482fa8" in gt.api_key_ids
    assert "readonly-analytics" in gt.service_accounts
    assert "/v1/customers" in gt.endpoints
    assert "billing.payment_methods" in gt.tables
    assert gt.earliest_timestamp == datetime(2026, 11, 14, 14, 15, 10, tzinfo=UTC)
    assert gt.latest_timestamp == datetime(2026, 11, 14, 14, 24, 15, tzinfo=UTC)


def test_valid_brief_passes_guardrails(sample_telemetry, valid_brief):
    guardrails = DeterministicGuardrails(sample_telemetry)
    audit = guardrails.audit(valid_brief, strict=True)

    assert audit.passed is True
    assert len(audit.violations) == 0
    assert len(audit.quarantined_iocs) == 0
    assert "203.0.113.42" in audit.verified_iocs


def test_hallucinated_ip_in_ioc_raises_in_strict_mode(sample_telemetry, valid_brief):
    guardrails = DeterministicGuardrails(sample_telemetry)
    bad_brief = valid_brief.model_copy(deep=True)
    bad_brief.observed_iocs.append("192.0.2.99")  # Fabricated IP not in telemetry

    with pytest.raises(HallucinationViolationError) as exc_info:
        guardrails.audit(bad_brief, strict=True)

    assert "192.0.2.99" in str(exc_info.value)
    assert "never observed in telemetry" in str(exc_info.value)


def test_hallucinated_ip_quarantined_in_lenient_mode(sample_telemetry, valid_brief):
    guardrails = DeterministicGuardrails(sample_telemetry)
    bad_brief = valid_brief.model_copy(deep=True)
    bad_brief.observed_iocs.append("192.0.2.99")

    audit = guardrails.audit(bad_brief, strict=False)
    assert audit.passed is False
    assert len(audit.violations) == 1
    assert "192.0.2.99" in audit.quarantined_iocs


def test_hallucinated_stage_ip_caught(sample_telemetry, valid_brief):
    guardrails = DeterministicGuardrails(sample_telemetry)
    bad_brief = valid_brief.model_copy(deep=True)
    bad_brief.attack_timeline[0].source_ip = "8.8.8.8"  # Fabricated origin IP

    with pytest.raises(HallucinationViolationError) as exc_info:
        guardrails.audit(bad_brief, strict=True)

    assert "cites fabricated source_ip: '8.8.8.8'" in str(exc_info.value)


def test_hallucinated_actor_caught(sample_telemetry, valid_brief):
    guardrails = DeterministicGuardrails(sample_telemetry)
    bad_brief = valid_brief.model_copy(deep=True)
    bad_brief.attack_timeline[0].actor = "phantom_admin@corp.example"

    with pytest.raises(HallucinationViolationError) as exc_info:
        guardrails.audit(bad_brief, strict=True)

    assert "cites unobserved actor: 'phantom_admin@corp.example'" in str(exc_info.value)


def test_timestamp_outside_window_caught(sample_telemetry, valid_brief):
    guardrails = DeterministicGuardrails(sample_telemetry)
    bad_brief = valid_brief.model_copy(deep=True)
    # Stage timestamp 2 hours before earliest log
    bad_brief.attack_timeline[0].timestamp = datetime(2026, 11, 14, 12, 0, 0, tzinfo=UTC)

    with pytest.raises(HallucinationViolationError) as exc_info:
        guardrails.audit(bad_brief, strict=True)

    assert "falls outside observed telemetry window" in str(exc_info.value)


def test_hallucinated_table_asset_caught(sample_telemetry, valid_brief):
    guardrails = DeterministicGuardrails(sample_telemetry)
    bad_brief = valid_brief.model_copy(deep=True)
    bad_brief.affected_assets.append("secret_passwords.hashes")

    with pytest.raises(HallucinationViolationError) as exc_info:
        guardrails.audit(bad_brief, strict=True)

    assert "secret_passwords.hashes" in str(exc_info.value)


def test_hallucinated_non_ip_ioc_caught_and_quarantined(sample_telemetry, valid_brief):
    guardrails = DeterministicGuardrails(sample_telemetry)
    bad_brief = valid_brief.model_copy(deep=True)
    bad_brief.observed_iocs.append("phantom_admin@corp.example")

    audit = guardrails.audit(bad_brief, strict=False)
    assert audit.passed is False
    assert "phantom_admin@corp.example" in audit.quarantined_iocs
    assert "phantom_admin@corp.example" not in audit.verified_iocs

    with pytest.raises(HallucinationViolationError) as exc_info:
        guardrails.audit(bad_brief, strict=True)
    assert "phantom_admin@corp.example" in str(exc_info.value)


def test_hallucinated_ipv6_ioc_caught(sample_telemetry, valid_brief):
    guardrails = DeterministicGuardrails(sample_telemetry)
    bad_brief = valid_brief.model_copy(deep=True)
    bad_brief.observed_iocs.append("2001:db8::99")

    with pytest.raises(HallucinationViolationError) as exc_info:
        guardrails.audit(bad_brief, strict=True)
    assert "2001:db8::99" in str(exc_info.value)


def test_naive_stage_timestamp_normalized_and_out_of_order_caught(sample_telemetry, valid_brief):
    guardrails = DeterministicGuardrails(sample_telemetry)
    naive_brief = valid_brief.model_copy(deep=True)
    naive_brief.attack_timeline[0].timestamp = datetime(2026, 11, 14, 14, 15, 10)  # naive
    audit = guardrails.audit(naive_brief, strict=True)
    assert audit.passed is True

    out_of_order = valid_brief.model_copy(deep=True)
    out_of_order.attack_timeline[0].timestamp = datetime(2026, 11, 14, 14, 24, 15, tzinfo=UTC)
    out_of_order.attack_timeline[1].timestamp = datetime(2026, 11, 14, 14, 15, 10, tzinfo=UTC)
    with pytest.raises(HallucinationViolationError) as exc_info:
        guardrails.audit(out_of_order, strict=True)
    assert "out of chronological order" in str(exc_info.value)


def test_hallucinated_containment_action_target_caught(sample_telemetry, valid_brief):
    guardrails = DeterministicGuardrails(sample_telemetry)
    bad_brief = valid_brief.model_copy(deep=True)
    bad_brief.containment_actions.append(
        PrioritizedAction(
            priority=ActionPriority.P0_IMMEDIATE,
            action="Block external DNS",
            target="1.1.1.1",
            owner="NetSec",
        )
    )
    bad_brief.containment_actions.append(
        PrioritizedAction(
            priority=ActionPriority.P0_IMMEDIATE,
            action="Lock executive account",
            target="cfo@corp.example",
            owner="IAM",
        )
    )

    audit = guardrails.audit(bad_brief, strict=False)
    assert audit.passed is False
    assert len(audit.violations) == 2
    assert any("1.1.1.1" in v for v in audit.violations)
    assert any("cfo@corp.example" in v for v in audit.violations)
