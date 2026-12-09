"""
Incident Triage Agent: Automated Security Telemetry Correlation & Triage Engine.
"""

import argparse
import json
import sys
from pathlib import Path

from incident_triage_agent.correlator import IncidentCorrelator, LLMCallable
from incident_triage_agent.evals import (
    ALL_SCENARIOS,
    AggregateScorecard,
    IncidentEvaluator,
    ScenarioEvalResult,
)
from incident_triage_agent.guardrails import (
    DeterministicGuardrails,
    GroundTruthEntities,
    GuardrailAuditResult,
    HallucinationViolationError,
)
from incident_triage_agent.llm import (
    DEFAULT_GEMINI_MODEL,
    GeminiAPIError,
    GeminiLLMCaller,
    MissingApiKeyError,
)
from incident_triage_agent.models import (
    ActionPriority,
    AttackStage,
    IncidentBrief,
    IncidentSeverity,
    MitreAttackMapping,
    PrioritizedAction,
)
from incident_triage_agent.normalizer import LogNormalizer
from incident_triage_agent.pqc_audit import (
    CryptoAssetKind,
    CryptoAssetMetadata,
    MigrationPriority,
    PqcAuditError,
    PQCAuditor,
    PqcAuditReport,
    PqcFinding,
    PqcReadinessStatus,
    QuantumThreatVector,
)
from incident_triage_agent.prompt_guard import (
    PromptGuard,
    PromptGuardReport,
    PromptInjectionError,
    PromptInjectionFinding,
    SecretRedaction,
)
from incident_triage_agent.reporter import ForensicReporter
from incident_triage_agent.schemas import (
    ApiCallEvent,
    AuthAction,
    AuthEvent,
    DbQueryEvent,
    EventCategory,
    HttpMethod,
    TelemetryEvent,
    parse_and_validate_telemetry,
)
from incident_triage_agent.sigma import (
    DEFAULT_RULES_DIR,
    SigmaBriefAlignment,
    SigmaEngine,
    SigmaLogSource,
    SigmaParseError,
    SigmaRule,
    SigmaRuleMatch,
    SigmaScanReport,
    load_sigma_rules,
    parse_sigma_yaml,
)

__all__ = [
    # Milestone 1: Ingestion, Schemas & Normalization
    "LogNormalizer",
    "AuthEvent",
    "ApiCallEvent",
    "DbQueryEvent",
    "EventCategory",
    "AuthAction",
    "HttpMethod",
    "TelemetryEvent",
    "parse_and_validate_telemetry",
    # Milestone 2: Correlation, Guardrails & Reporting
    "IncidentCorrelator",
    "LLMCallable",
    "DeterministicGuardrails",
    "GroundTruthEntities",
    "GuardrailAuditResult",
    "HallucinationViolationError",
    "IncidentBrief",
    "AttackStage",
    "MitreAttackMapping",
    "PrioritizedAction",
    "IncidentSeverity",
    "ActionPriority",
    "ForensicReporter",
    # Milestone 3: Automated Verification & Evals
    "IncidentEvaluator",
    "AggregateScorecard",
    "ScenarioEvalResult",
    "ALL_SCENARIOS",
    # Milestone 4: Live Gemini Adapter & CLI
    "GeminiAPIError",
    "GeminiLLMCaller",
    "MissingApiKeyError",
    "DEFAULT_GEMINI_MODEL",
    "build_parser",
    "main",
    # Milestone 5: Input-Side PromptGuard Defense (OWASP LLM01 / LLM06)
    "PromptGuard",
    "PromptGuardReport",
    "PromptInjectionError",
    "PromptInjectionFinding",
    "SecretRedaction",
    # Milestone 6: Post-Quantum Cryptography (PQC) & Crypto-Agility Audit
    "PQCAuditor",
    "PqcAuditError",
    "CryptoAssetKind",
    "CryptoAssetMetadata",
    "MigrationPriority",
    "PqcAuditReport",
    "PqcFinding",
    "PqcReadinessStatus",
    "QuantumThreatVector",
    # Milestone 7: Sigma Detection Rules & Purple-Team Alignment
    "DEFAULT_RULES_DIR",
    "SigmaEngine",
    "SigmaRule",
    "SigmaLogSource",
    "SigmaRuleMatch",
    "SigmaScanReport",
    "SigmaBriefAlignment",
    "SigmaParseError",
    "load_sigma_rules",
    "parse_sigma_yaml",
]

DEFAULT_SYNTHETIC_STREAM: list[dict] = [
    {
        # Stage 3: API Customer Data Harvest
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
        # Dirty Record 1: Malformed Auth Event (Invalid ISO timestamp and illegal action)
        "category": "auth",
        "timestamp": "INVALID-TIMESTAMP-STRING",
        "user_id": "svc-admin@corp.example",
        "source_ip": "203.0.113.42",
        "action": "NON_EXISTENT_ACTION",
        "success": True,
        "geo_location": "São Paulo, BR",
    },
    {
        # Stage 1: MFA Challenge Failure from São Paulo
        "category": "auth",
        "timestamp": "2026-11-14T14:15:10Z",
        "user_id": "svc-admin@corp.example",
        "source_ip": "203.0.113.42",
        "action": "mfa_challenge",
        "success": False,
        "geo_location": "São Paulo, BR",
        "mfa_method": "push",
        "failure_reason": "MFA prompt timed out / denied",
    },
    {
        # Stage 4: DB Bulk Exfiltration of Billing Data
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
        # Dirty Record 2: Malformed DB Query (Missing required service_account)
        "category": "database",
        "timestamp": "2026-11-14T14:26:00Z",
        "query_text": "DROP TABLE audit_trail;",
        "table_accessed": "audit_trail",
        "rows_returned": 0,
        "duration_ms": "not-a-number",
        "source_ip": "10.0.4.15",
    },
    {
        # Stage 2: Suspicious OAuth Token Grant from Dallas
        "category": "auth",
        "timestamp": "2026-11-14T14:19:00Z",
        "user_id": "svc-admin@corp.example",
        "source_ip": "198.51.100.7",
        "action": "oauth_token_grant",
        "success": True,
        "geo_location": "Dallas, TX, US",
    },
]


def build_parser() -> argparse.ArgumentParser:
    """Builds the CLI argument parser for incident-triage-agent."""
    parser = argparse.ArgumentParser(
        prog="incident-triage-agent",
        description="Automated security telemetry correlation, deterministic guardrails, and forensic evaluation CLI.",
    )
    parser.add_argument(
        "--eval",
        action="store_true",
        help="Run the 10-scenario synthetic evaluation battery and emit the Accuracy Scorecard.",
    )
    parser.add_argument(
        "--file",
        type=Path,
        default=None,
        help="Path to a .json or .jsonl telemetry file to ingest and triage instead of the built-in demo stream.",
    )
    parser.add_argument(
        "--incident-id",
        default="INC-20261114-01",
        help="Incident identifier for the generated Forensic Incident Brief (default: INC-20261114-01).",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Use the live Gemini Interactions API adapter (requires GEMINI_API_KEY) instead of offline heuristics.",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_GEMINI_MODEL,
        help=f"Gemini model ID to use with --live (default: {DEFAULT_GEMINI_MODEL}).",
    )
    parser.add_argument(
        "--lenient",
        action="store_true",
        help="Quarantine hallucinated IOCs in the Markdown brief instead of raising HallucinationViolationError.",
    )
    parser.add_argument(
        "--simulate-hallucination",
        action="store_true",
        help="Inject a phantom IP ('185.220.101.5') before guardrail audit to compare strict vs. --lenient.",
    )
    parser.add_argument(
        "--block-injections",
        action="store_true",
        help="Abort triage with PromptInjectionError if PromptGuard detects indirect prompt injection in telemetry.",
    )
    parser.add_argument(
        "--pqc-audit",
        action="store_true",
        help="Run the Post-Quantum Cryptography (PQC) & Crypto-Agility Readiness Audit (uses --file JSON/PEM/XML/JWT/PUB if provided, else built-in sample inventory).",
    )
    parser.add_argument(
        "--pqc-target",
        default=None,
        help="Optional live TLS target (host or host:port) to probe and audit with --pqc-audit.",
    )
    parser.add_argument(
        "--normalize-only",
        action="store_true",
        help="Run Milestone 1 ingestion/normalization only and emit normalized timeline + quarantine JSON.",
    )
    parser.add_argument(
        "--dedup",
        action="store_true",
        help="Deduplicate identical telemetry events during normalization.",
    )
    parser.add_argument(
        "--sigma",
        action="store_true",
        help="Evaluate portable Sigma YAML rules against telemetry and verify alignment with IncidentBrief.",
    )
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=None,
        help="Optional directory containing Sigma .yml/.yaml rules (default: repo rules/ directory).",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Optional output file path to write the rendered Markdown brief or scorecard.",
    )
    return parser


def _write_optional_output(
    output_path: Path | None,
    content: str,
    *,
    label: str = "Markdown report",
    stream: object | None = None,
) -> None:
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(content, encoding="utf-8")
        print(f"\n[OUTPUT] Wrote {label} to {output_path}", file=stream or sys.stdout)


def main(argv: list[str] | None = None) -> None:
    """
    Executes the Incident Triage Agent CLI:
    - Default: built-in multi-stage demo pipeline + guardrail injection verification.
    - --file: ingests a .json or .jsonl telemetry file from disk and renders a brief.
    - --eval: executes the 10-scenario evaluation battery and emits the Accuracy Scorecard.
    - --live: routes correlation through the live Google Gemini Interactions API adapter.
    """
    args = build_parser().parse_args(argv)

    if args.pqc_audit or args.pqc_target is not None:
        print("================================================================================")
        print("  INCIDENT TRIAGE AGENT - PQC & CRYPTO-AGILITY READINESS AUDIT")
        print("================================================================================\n")
        try:
            if args.pqc_target is not None:
                host, _, port_str = args.pqc_target.partition(":")
                port = int(port_str) if port_str else 443
                report = PQCAuditor.audit_inventory([PQCAuditor.probe_tls_endpoint(host, port=port)])
            elif args.file is not None:
                report = PQCAuditor.audit_file(args.file)
            else:
                report = PQCAuditor.audit_inventory(PQCAuditor.DEFAULT_SAMPLE_ASSETS)
        except (FileNotFoundError, PqcAuditError, ValueError, OSError, UnicodeDecodeError) as err:
            print(f"[ERROR] {err}", file=sys.stderr)
            sys.exit(2)
        markdown_pqc = PQCAuditor.render_markdown(report)
        print(markdown_pqc)
        _write_optional_output(args.output, markdown_pqc)
        sys.exit(0)

    llm_caller: LLMCallable | None = None
    engine_label = "Deterministic Heuristic Fallback"
    if args.live:
        try:
            llm_caller = GeminiLLMCaller(model=args.model)
            engine_label = f"Live Gemini ({args.model})"
        except MissingApiKeyError as err:
            print(f"[ERROR] {err}", file=sys.stderr)
            sys.exit(2)

    if args.eval:
        print("================================================================================")
        print(f"  INCIDENT TRIAGE AGENT - AUTOMATED EVALUATION BATTERY ({engine_label})")
        print("================================================================================\n")
        print("Executing 10-scenario synthetic evaluation battery...")
        evaluator = IncidentEvaluator()
        try:
            scorecard = evaluator.evaluate_all(llm_caller=llm_caller)
        except (GeminiAPIError, ValueError) as err:
            print(f"[ERROR] {err}", file=sys.stderr)
            sys.exit(1)
        markdown_scorecard = evaluator.render_markdown_scorecard(scorecard, engine_label=engine_label)
        print("\n" + markdown_scorecard)
        _write_optional_output(args.output, markdown_scorecard)
        if scorecard.passed_scenarios == scorecard.total_scenarios:
            print("\n[SUCCESS] All 10 evaluation scenarios passed benchmark targets.\n")
            sys.exit(0)
        print(f"\n[FAILURE] {scorecard.total_scenarios - scorecard.passed_scenarios} scenario(s) failed.\n")
        sys.exit(1)

    if not args.normalize_only:
        print("================================================================================")
        print(f"  INCIDENT TRIAGE AGENT - TELEMETRY TRIAGE ({engine_label})")
        print("================================================================================")

    normalizer = LogNormalizer(deduplicate=args.dedup)
    if args.file is not None:
        try:
            normalizer.ingest_file(args.file)
        except (FileNotFoundError, OSError, UnicodeDecodeError) as err:
            print(f"[ERROR] {err}", file=sys.stderr)
            sys.exit(2)
        if not args.normalize_only:
            print(f"\n[1] Ingested telemetry from {args.file}...")
    else:
        if not args.normalize_only:
            print(f"\n[1] Ingesting {len(DEFAULT_SYNTHETIC_STREAM)} raw telemetry events (multi-source + noise)...")
        normalizer.ingest_dicts(DEFAULT_SYNTHETIC_STREAM)

    normalizer.sort_timeline()
    summary = normalizer.summary()

    if args.normalize_only:
        payload = json.dumps(
            {
                "summary": summary,
                "timeline": normalizer.to_timeline_dicts(),
                "quarantine": normalizer.to_quarantine_dicts(),
            },
            indent=2,
            default=str,
        )
        print(payload)
        _write_optional_output(args.output, payload, label="JSON report", stream=sys.stderr)
        sys.exit(0)

    print(f"    - Clean Valid Events:        {summary['clean_events']}")
    print(f"    - Quarantined Dead-Letter:   {summary['quarantined_events']}")
    print(f"    - Timeline Window:           {summary['timeline_start']} -> {summary['timeline_end']}")

    if summary["clean_events"] == 0:
        print("[ERROR] No valid telemetry events remained after normalization.", file=sys.stderr)
        sys.exit(1)

    if args.sigma:
        try:
            sigma_engine = SigmaEngine(rules_dir=args.rules_dir)
            sigma_report = sigma_engine.evaluate_events(normalizer.timeline)
            sigma_correlator = IncidentCorrelator(
                normalizer=normalizer,
                llm_caller=llm_caller,
                incident_id=args.incident_id,
                block_prompt_injections=args.block_injections,
            )
            brief, _ = sigma_correlator.generate_brief(strict_guardrails=not args.lenient)
            SigmaEngine.map_to_incident_brief(sigma_report, brief)
        except (FileNotFoundError, SigmaParseError, ValueError, OSError) as err:
            print(f"[ERROR] {err}", file=sys.stderr)
            sys.exit(2)
        markdown_sigma = sigma_report.render_markdown()
        print("\n" + markdown_sigma)
        _write_optional_output(args.output, markdown_sigma)
        sys.exit(0)

    print(f"\n[2] Executing Correlation Engine ({engine_label}) across normalized timeline...")
    active_caller = llm_caller
    if args.simulate_hallucination:
        base_caller = llm_caller

        def _inject_phantom_ioc(prompt: str, schema: type[IncidentBrief]) -> IncidentBrief:
            if base_caller is not None:
                base_brief = base_caller(prompt, schema)
            else:
                base_brief = IncidentCorrelator(
                    normalizer=normalizer,
                    incident_id=args.incident_id,
                )._correlate_heuristically()
            tainted = base_brief.model_copy(deep=True)
            tainted.observed_iocs.append("185.220.101.5")
            return tainted

        active_caller = _inject_phantom_ioc

    correlator = IncidentCorrelator(
        normalizer=normalizer,
        llm_caller=active_caller,
        incident_id=args.incident_id,
        block_prompt_injections=args.block_injections,
    )
    try:
        brief, audit = correlator.generate_brief(strict_guardrails=not args.lenient)
    except PromptInjectionError as err:
        print(f"\n[PROMPTGUARD BLOCKED] {err}", file=sys.stderr)
        sys.exit(1)
    except HallucinationViolationError as err:
        print(f"\n[GUARDRAIL BLOCKED] {err}", file=sys.stderr)
        sys.exit(1)
    except (GeminiAPIError, ValueError) as err:
        print(f"\n[ERROR] {err}", file=sys.stderr)
        sys.exit(1)

    print(f"    - Correlated Severity:       {brief.severity.value}")
    print(f"    - Attack Stages Identified:  {len(brief.attack_timeline)}")
    print(f"    - Confidence Score:          {brief.confidence_score * 100:.1f}%")
    print(f"    - Verified IOCs:             {len(brief.observed_iocs)}")

    print("\n[3] Auditing Forensic Brief against Deterministic Guardrails...")
    print(f"    - Guardrail Verdict:         {'PASSED' if audit.passed else 'FAILED'}")
    print(f"    - Ground Truth IPs:          {sorted(list(correlator.guardrails.ground_truth.ips))}")
    print(f"    - Ground Truth Actors:       {sorted(list(correlator.guardrails.ground_truth.all_actors))}")
    print(f"    - Ground Truth Tables:       {sorted(list(correlator.guardrails.ground_truth.tables))}")
    print(f"    - Violations Detected:       {len(audit.violations)}")
    if correlator.prompt_guard_report is not None:
        pg = correlator.prompt_guard_report
        print(f"    - PromptGuard Injections:    {len(pg.findings)} (secrets redacted: {pg.redacted_secret_count})")

    print("\n[4] Generating Standardized Markdown Forensic Incident Brief:\n")
    markdown_report = ForensicReporter.render_markdown(
        brief=brief,
        audit_result=audit,
        telemetry_summary=summary,
        prompt_guard_report=correlator.prompt_guard_report,
    )
    print(markdown_report)
    _write_optional_output(args.output, markdown_report)

    if args.file is None and not args.live and not args.simulate_hallucination:
        print("--------------------------------------------------------------------------------")
        print("  DETERMINISTIC GUARDRAIL TEST: INJECTING HALLUCINATED IOC")
        print("--------------------------------------------------------------------------------")
        fabricated_brief = brief.model_copy(deep=True)
        fabricated_brief.observed_iocs.append("185.220.101.5")

        fabricated_audit = correlator.guardrails.audit(fabricated_brief, strict=False)
        print("Injected Phantom IP: '185.220.101.5' (not in telemetry stream)")
        print(f"Guardrail Verdict:   {'PASSED' if fabricated_audit.passed else 'CAUGHT & REJECTED'}")
        print(f"Violations Logged:   {fabricated_audit.violations[0]}")
        print(f"Quarantined IOCs:    {fabricated_audit.quarantined_iocs}")

    print("\n[SUCCESS] Pipeline executed and verified successfully.\n")
