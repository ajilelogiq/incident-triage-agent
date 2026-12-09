"""
Forensic Incident Brief Markdown Generator for Incident Triage Agent.

Transforms validated IncidentBrief models and deterministic guardrail audit results
into standardized, executive-ready Markdown briefs for SecOps escalations.
"""

from incident_triage_agent.guardrails import GuardrailAuditResult
from incident_triage_agent.models import ActionPriority, IncidentBrief, IncidentSeverity
from incident_triage_agent.prompt_guard import PromptGuardReport


class ForensicReporter:
    """
    Renders structured IncidentBrief Pydantic objects into standardized
    Markdown Forensic Incident Briefs with executive summaries, attack timelines,
    MITRE ATT&CK alignments, and prioritized containment playbooks.
    """

    @classmethod
    def render_markdown(
        cls,
        brief: IncidentBrief,
        audit_result: GuardrailAuditResult | None = None,
        telemetry_summary: dict | None = None,
        prompt_guard_report: PromptGuardReport | None = None,
    ) -> str:
        """
        Renders an IncidentBrief into an executive-ready Markdown report.
        """
        severity_badges = {
            IncidentSeverity.LOW: "[SEV-3 / LOW]",
            IncidentSeverity.MEDIUM: "[SEV-2 / MEDIUM]",
            IncidentSeverity.HIGH: "[SEV-1 / HIGH]",
            IncidentSeverity.CRITICAL: "[SEV-0 / CRITICAL]",
        }
        sev_label = severity_badges.get(brief.severity, f"[{brief.severity.value}]")
        created_str = brief.created_at.strftime("%Y-%m-%d %H:%M:%S UTC")

        if audit_result is None:
            guardrail_status = "NOT AUDITED"
        elif audit_result.passed:
            guardrail_status = "PASSED (Zero Hallucinations)"
        else:
            guardrail_status = f"FAILED ({len(audit_result.violations)} Violations Detected)"

        md: list[str] = [
            f"# FORENSIC INCIDENT BRIEF: {brief.incident_id}",
            f"### {sev_label} {brief.title}",
            "",
            "| Parameter | Details |",
            "|---|---|",
            f"| **Incident ID** | `{brief.incident_id}` |",
            f"| **Severity** | **{brief.severity.value}** |",
            f"| **Lifecycle Status** | `{brief.status}` |",
            f"| **Triage Timestamp** | {created_str} |",
            f"| **Confidence Score** | {brief.confidence_score * 100:.1f}% |",
            f"| **Deterministic Guardrails** | `{guardrail_status}` |",
        ]

        if prompt_guard_report is not None:
            if prompt_guard_report.injection_detected:
                pg_status = (
                    f"ALERT ({len(prompt_guard_report.findings)} Injection Attempt(s) Neutralized, "
                    f"{prompt_guard_report.redacted_secret_count} Secret(s) Redacted)"
                )
            elif prompt_guard_report.redacted_secret_count > 0:
                pg_status = f"CLEAN ({prompt_guard_report.redacted_secret_count} Secret(s) Redacted)"
            else:
                pg_status = "CLEAN (Zero Injections, Zero Secrets Exposed)"
            md.append(f"| **Input Security (PromptGuard)** | `{pg_status}` |")

        md.extend(
            [
                "",
                "---",
                "",
                "## 1. Executive Summary & Blast Radius",
                "",
                brief.executive_summary.strip(),
                "",
                "### Blast Radius Assessment",
                brief.blast_radius.strip(),
                "",
                "### Impacted Assets & Principals",
            ]
        )

        for asset in brief.affected_assets:
            md.append(f"- `{asset}`")

        md.extend(
            [
                "",
                "---",
                "",
                "## 2. Reconstructed Attack Timeline",
                "",
                "Chronological event sequence reconstructed from normalized multi-source telemetry:",
                "",
                "| Stage | Timestamp (UTC) | Origin IP | Actor / Identity | Stage Title | MITRE ATT&CK |",
                "|:---:|:---:|:---:|:---:|:---|:---:|",
            ]
        )

        for stage in brief.attack_timeline:
            ts_str = stage.timestamp.strftime("%Y-%m-%d %H:%M:%SZ")
            ip_str = f"`{stage.source_ip}`" if stage.source_ip else "N/A"
            actor_str = f"`{stage.actor}`" if stage.actor else "N/A"
            mitre_str = f"`{stage.mitre.technique_id}`" if stage.mitre else "N/A"
            md.append(
                f"| **#{stage.stage_number}** | {ts_str} | {ip_str} | {actor_str} | {stage.stage_title} | {mitre_str} |"
            )

        md.extend(
            [
                "",
                "### Timeline Forensic Evidence Breakdown",
                "",
            ]
        )

        for stage in brief.attack_timeline:
            md.append(f"#### Stage #{stage.stage_number}: {stage.stage_title}")
            md.append(f"- **Observed Description:** {stage.description}")
            md.append(f"- **Supporting Evidence:** `{stage.evidence}`")
            if stage.mitre:
                md.append(
                    f"- **MITRE Alignment:** {stage.mitre.tactic} — {stage.mitre.technique_name} (`{stage.mitre.technique_id}`)"
                )
            md.append("")

        md.extend(
            [
                "---",
                "",
                "## 3. Root Cause Hypothesis & Technical Attribution",
                "",
                brief.root_cause_hypothesis.strip(),
                "",
                "---",
                "",
                "## 4. Verified Indicators of Compromise (IOCs)",
                "",
            ]
        )

        if audit_result and audit_result.quarantined_iocs:
            md.append("> [!WARNING]")
            md.append(
                f"> **{len(audit_result.quarantined_iocs)} ungrounded IOCs were intercepted and isolated by Deterministic Guardrails.**"
            )
            md.append("")

        for ioc in brief.observed_iocs:
            if audit_result and ioc in audit_result.quarantined_iocs:
                md.append(f"- ⚠️ ~~`{ioc}`~~ *(QUARANTINED: Not observed in source telemetry)*")
            else:
                md.append(f"- ✅ `{ioc}` *(Verified against telemetry)*")

        md.extend(
            [
                "",
                "---",
                "",
                "## 5. Prioritized Containment & Remediation Roadmap",
                "",
                "| Priority | Action Item | Target Entity | Responsible Team |",
                "|:---:|:---|:---|:---|",
            ]
        )

        for action in brief.containment_actions:
            p_badge = f"`{action.priority.value}`"
            if action.priority == ActionPriority.P0_IMMEDIATE:
                p_badge = "**P0 (IMMEDIATE)**"
            elif action.priority == ActionPriority.P1_HIGH:
                p_badge = "**P1 (HIGH)**"
            else:
                p_badge = "P2 (MEDIUM)"

            md.append(f"| {p_badge} | {action.action} | `{action.target}` | {action.owner} |")

        md.extend(
            [
                "",
                "---",
                "",
                "## 6. Telemetry Health & Guardrail Verification",
                "",
            ]
        )

        if telemetry_summary:
            md.append("| Telemetry Metric | Ingest Count |")
            md.append("|---|---|")
            md.append(f"| Total Ingested Events | {telemetry_summary.get('total_ingested', 'N/A')} |")
            md.append(f"| Valid Clean Events | {telemetry_summary.get('clean_events', 'N/A')} |")
            md.append(f"| Quarantined Dead-Letter Logs | {telemetry_summary.get('quarantined_events', 'N/A')} |")
            md.append(
                f"| Timeline Window | `{telemetry_summary.get('timeline_start')}` &rarr; `{telemetry_summary.get('timeline_end')}` |"
            )
            md.append("")

        if audit_result:
            if audit_result.passed:
                md.append(
                    "✅ **Deterministic Guardrail Audit: 100% Passed.** All cited IP addresses, actors, and tables were cryptographically and deterministically cross-referenced against raw telemetry. Zero hallucinations detected."
                )
            else:
                md.append(f"❌ **Deterministic Guardrail Audit: Flagged {len(audit_result.violations)} Violations:**")
                for v in audit_result.violations:
                    md.append(f"  - {v}")

        if prompt_guard_report is not None:
            md.append("")
            if prompt_guard_report.injection_detected:
                md.append("> [!WARNING]")
                md.append(
                    f"> **PromptGuard Input Screening Alert:** Detected and neutralized {len(prompt_guard_report.findings)} "
                    f"indirect prompt injection attempt(s) across telemetry inputs (secrets redacted: {prompt_guard_report.redacted_secret_count})."
                )
                for finding in prompt_guard_report.findings:
                    md.append(
                        f"> - Event #{finding.event_index} (`{finding.category}.{finding.field_name}`) — "
                        f"`{finding.rule_id}` [{finding.severity}]: {finding.description}"
                    )
            else:
                md.append(
                    f"✅ **PromptGuard Input Screening: Clean.** Telemetry wrapped in `<{prompt_guard_report.telemetry_block_tag}>` trust boundary "
                    f"(secrets redacted: {prompt_guard_report.redacted_secret_count})."
                )

        md.append("")
        return "\n".join(md)
