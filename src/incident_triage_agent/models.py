"""
Forensic Incident Brief and Correlation Models for Incident Triage Agent.

Defines Pydantic v2 schemas for structured triage outputs, MITRE ATT&CK mapping,
timeline stage reconstruction, and prioritized containment action plans.
"""

from datetime import UTC, datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, field_validator


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class IncidentSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ActionPriority(str, Enum):
    P0_IMMEDIATE = "P0_IMMEDIATE"
    P1_HIGH = "P1_HIGH"
    P2_MEDIUM = "P2_MEDIUM"


class MitreAttackMapping(BaseModel):
    """Mapping of forensic activity to MITRE ATT&CK framework."""

    tactic: str = Field(description="MITRE ATT&CK Tactic (e.g., 'Credential Access')")
    technique_id: str = Field(description="MITRE Technique ID (e.g., 'T1110')")
    technique_name: str = Field(description="MITRE Technique Name (e.g., 'Brute Force')")


class AttackStage(BaseModel):
    """Discrete forensic stage within a reconstructed attack timeline."""

    stage_number: int = Field(ge=1, description="Sequential stage index in chronological sequence")
    timestamp: datetime = Field(description="Timestamp of the observed event in UTC")
    stage_title: str = Field(description="Brief headline for the attack stage")
    description: str = Field(description="Forensic analysis of what the actor performed")
    evidence: str = Field(description="Raw log event citation supporting this stage")
    source_ip: str | None = Field(default=None, description="Observed origin IP for this stage")
    actor: str | None = Field(default=None, description="User, API key, or service account involved")
    mitre: MitreAttackMapping | None = Field(default=None, description="Associated MITRE technique")

    @field_validator("timestamp", mode="after")
    @classmethod
    def _normalize_timestamp_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class PrioritizedAction(BaseModel):
    """Actionable containment or remediation step for SecOps and Engineering teams."""

    priority: ActionPriority = Field(description="Urgency of containment action")
    action: str = Field(description="Specific containment task to execute")
    target: str = Field(description="Target entity (account, IP, API key, database table)")
    owner: str = Field(description="Responsible team (e.g., 'SecOps / IAM', 'Network Security')")


class IncidentBrief(BaseModel):
    """
    Standardized, executive-ready Forensic Incident Brief produced by
    agentic correlation and validated against deterministic guardrails.
    """

    incident_id: str = Field(description="Unique incident identifier (e.g., 'INC-20261114-01')")
    title: str = Field(description="Clear, descriptive incident headline")
    severity: IncidentSeverity = Field(description="Assessed incident severity level")
    status: Literal["TRIAGED", "ESCALATED", "CONTAINED"] = Field(
        default="TRIAGED", description="Lifecycle status of incident investigation"
    )
    executive_summary: str = Field(
        description="High-level narrative explaining what happened, how, and business impact"
    )
    root_cause_hypothesis: str = Field(
        description="Forensic hypothesis identifying the primary entry point and vulnerability"
    )
    blast_radius: str = Field(description="Assessment of compromised data, exposed records, and affected systems")
    attack_timeline: list[AttackStage] = Field(
        description="Chronologically reconstructed attack sequence with supporting evidence"
    )
    observed_iocs: list[str] = Field(
        description="Verified Indicators of Compromise (IPs, malicious tokens, tainted accounts)"
    )
    affected_assets: list[str] = Field(
        description="List of systems, databases, tables, endpoints, and credentials impacted"
    )
    containment_actions: list[PrioritizedAction] = Field(
        description="Prioritized, tactical containment roadmap for immediate execution"
    )
    confidence_score: float = Field(
        default=0.95,
        ge=0.0,
        le=1.0,
        description="Confidence score in the correlation analysis (0.0 to 1.0)",
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="Generation timestamp in UTC",
    )

    @field_validator("created_at", mode="after")
    @classmethod
    def _normalize_created_at_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)
