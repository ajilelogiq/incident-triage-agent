"""
Unit tests for ForensicReporter Markdown generation.
"""

from datetime import UTC, datetime

import pytest

from incident_triage_agent.guardrails import GuardrailAuditResult
from incident_triage_agent.models import (
    ActionPriority,
    AttackStage,
    IncidentBrief,
    IncidentSeverity,
    MitreAttackMapping,
    PrioritizedAction,
)
from incident_triage_agent.reporter import ForensicReporter


@pytest.fixture
def sample_brief():
    return IncidentBrief(
        incident_id="INC-REPORT-001",
        title="Administrative Account Takeover",
        severity=IncidentSeverity.CRITICAL,
        executive_summary="Executive narrative for C-suite.",
        root_cause_hypothesis="Compromised credentials allowed OAuth token generation.",
        blast_radius="52,400 billing records compromised.",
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
                    technique_id="T1110.003",
                    technique_name="Brute Force",
                ),
            )
        ],
        observed_iocs=["203.0.113.42", "svc-admin@corp.example"],
        affected_assets=["svc-admin@corp.example", "billing.payment_methods"],
        containment_actions=[
            PrioritizedAction(
                priority=ActionPriority.P0_IMMEDIATE,
                action="Revoke OAuth token",
                target="svc-admin@corp.example",
                owner="SecOps / IAM",
            )
        ],
        confidence_score=0.98,
    )


def test_render_markdown_contains_all_core_sections(sample_brief):
    audit = GuardrailAuditResult(
        passed=True,
        violations=[],
        verified_iocs=["203.0.113.42", "svc-admin@corp.example"],
    )
    summary = {
        "total_ingested": 10,
        "clean_events": 8,
        "quarantined_events": 2,
        "timeline_start": "2026-11-14T14:15:10Z",
        "timeline_end": "2026-11-14T14:24:15Z",
    }

    md = ForensicReporter.render_markdown(
        brief=sample_brief,
        audit_result=audit,
        telemetry_summary=summary,
    )

    # Validate Core Sections Exist
    assert "# FORENSIC INCIDENT BRIEF: INC-REPORT-001" in md
    assert "[SEV-0 / CRITICAL]" in md
    assert "## 1. Executive Summary & Blast Radius" in md
    assert "## 2. Reconstructed Attack Timeline" in md
    assert "## 3. Root Cause Hypothesis & Technical Attribution" in md
    assert "## 4. Verified Indicators of Compromise (IOCs)" in md
    assert "## 5. Prioritized Containment & Remediation Roadmap" in md
    assert "## 6. Telemetry Health & Guardrail Verification" in md

    # Validate Specific Content Items
    assert "203.0.113.42" in md
    assert "svc-admin@corp.example" in md
    assert "P0 (IMMEDIATE)" in md
    assert "Deterministic Guardrail Audit: 100% Passed" in md


def test_render_markdown_with_quarantined_ioc(sample_brief):
    sample_brief.observed_iocs.append("192.0.2.100")
    audit = GuardrailAuditResult(
        passed=False,
        violations=["Hallucinated IP in IOC: '192.0.2.100'"],
        verified_iocs=["203.0.113.42", "svc-admin@corp.example"],
        quarantined_iocs=["192.0.2.100"],
    )

    md = ForensicReporter.render_markdown(
        brief=sample_brief,
        audit_result=audit,
    )

    assert "FAILED (1 Violations Detected)" in md
    assert "QUARANTINED: Not observed in source telemetry" in md
    assert "~~`192.0.2.100`~~" in md


def test_render_markdown_without_audit_shows_not_audited(sample_brief):
    md = ForensicReporter.render_markdown(brief=sample_brief, audit_result=None)
    assert "`NOT AUDITED`" in md
    assert "PASSED (Zero Hallucinations)" not in md
