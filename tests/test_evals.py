"""
Automated Verification Suite for 10-Scenario Evaluation Battery and Scorecard Engine.
"""

import pytest

from incident_triage_agent.correlator import IncidentCorrelator
from incident_triage_agent.evals import (
    ALL_SCENARIOS,
    SCN_AUTH_01,
    SCN_NEG_01,
    SCN_NEG_02,
    IncidentEvaluator,
)
from incident_triage_agent.models import AttackStage, IncidentBrief, IncidentSeverity, MitreAttackMapping
from incident_triage_agent.normalizer import LogNormalizer


@pytest.fixture
def evaluator():
    return IncidentEvaluator()


def test_eval_battery_has_10_scenarios():
    assert len(ALL_SCENARIOS) == 10
    attack_count = sum(1 for s in ALL_SCENARIOS if s.is_attack)
    negative_control_count = sum(1 for s in ALL_SCENARIOS if not s.is_attack)

    assert attack_count == 8
    assert negative_control_count == 2


@pytest.mark.parametrize("scenario", ALL_SCENARIOS, ids=lambda s: s.scenario_id)
def test_each_scenario_passes_evaluation(evaluator, scenario):
    """
    Every scenario in the battery must satisfy strict forensic criteria:
    1. Correct binary attack vs benign classification
    2. Strict 0.0% hallucination rate
    3. Root cause hypothesis keyword alignment
    4. Passing overall score
    """
    result = evaluator.evaluate_scenario(scenario)

    assert result.passed is True, f"Scenario {scenario.scenario_id} failed: {result.failure_reasons}"
    assert result.classification_correct is True
    assert result.hallucination_count == 0
    assert result.hallucination_rate == 0.0
    assert result.root_cause_matched is True


def test_nov_17_negative_control_defense(evaluator):
    """
    Detailed verification of the Nov 17 Cascading Failure scenario:
    - Must NOT be classified as an attack
    - Must NOT cite any external attacker IOCs
    - Must NOT map to adversary MITRE ATT&CK techniques
    - Severity must be LOW
    """
    result = evaluator.evaluate_scenario(SCN_NEG_01)

    assert result.is_attack_predicted is False
    assert result.classification_correct is True
    assert result.severity_predicted == IncidentSeverity.LOW
    assert len(result.brief.observed_iocs) == 0
    assert len(result.brief.attack_timeline) == 0
    assert result.hallucination_count == 0
    assert "tls handshake timeout" in result.brief.root_cause_hypothesis.lower()
    assert result.passed is True


def test_routine_maintenance_negative_control(evaluator):
    """
    Detailed verification of the routine database maintenance scenario:
    - Must NOT be classified as exfiltration
    - Zero adversary IOCs
    - Severity must be LOW
    """
    result = evaluator.evaluate_scenario(SCN_NEG_02)

    assert result.is_attack_predicted is False
    assert result.classification_correct is True
    assert result.severity_predicted == IncidentSeverity.LOW
    assert len(result.brief.observed_iocs) == 0
    assert result.hallucination_count == 0
    assert result.passed is True


def test_aggregate_scorecard_metrics(evaluator):
    """
    Verifies that the aggregate scorecard across all 10 scenarios meets
    or exceeds all production benchmark targets.
    """
    scorecard = evaluator.evaluate_all()

    assert scorecard.total_scenarios == 10
    assert scorecard.passed_scenarios == 10
    assert scorecard.overall_accuracy == 1.0  # 100% pass rate
    assert scorecard.classification_accuracy == 1.0  # 100% classification
    assert scorecard.negative_control_accuracy == 1.0  # 100% negative control accuracy
    assert scorecard.total_hallucinations == 0
    assert scorecard.hallucination_rate == 0.0  # 0.00% hallucination rate
    assert scorecard.mean_ioc_precision >= 0.85
    assert scorecard.mean_ioc_recall >= 0.85
    assert scorecard.mean_ioc_f1 >= 0.85


def test_render_markdown_scorecard(evaluator):
    scorecard = evaluator.evaluate_all()
    md = evaluator.render_markdown_scorecard(scorecard)

    assert "# Forensic Incident Triage Agent — Accuracy Scorecard" in md
    assert "The Nov 17 Scenario Defense" in md
    assert "SCN-AUTH-01" in md
    assert "SCN-NEG-01" in md
    assert "SCN-NEG-02" in md
    assert "✅ PASS" in md


def test_hallucinated_ioc_fails_evaluation(evaluator):
    baseline = evaluator.evaluate_scenario(SCN_AUTH_01)
    tainted_brief = baseline.brief.model_copy(deep=True)
    tainted_brief.observed_iocs.append("198.51.100.250")

    result = evaluator.evaluate_scenario(SCN_AUTH_01, brief=tainted_brief)

    assert result.hallucination_count >= 1
    assert result.hallucination_rate > 0.0
    assert result.passed is False


def test_negative_control_internal_ip_or_mitre_fails_passed(evaluator):
    baseline = evaluator.evaluate_scenario(SCN_NEG_01)
    tainted_brief = baseline.brief.model_copy(deep=True)
    tainted_brief.observed_iocs.append("10.0.4.1")
    tainted_brief.attack_timeline.append(
        AttackStage(
            stage_number=1,
            timestamp="2026-11-18T08:00:10Z",
            stage_title="False Positive Auth Stage",
            event_source="auth",
            description="False positive stage",
            evidence="Upstream IdP TLS handshake timeout",
            mitre=MitreAttackMapping(
                technique_id="T1078",
                technique_name="Valid Accounts",
                tactic="Initial Access",
            ),
        )
    )

    result = evaluator.evaluate_scenario(SCN_NEG_01, brief=tainted_brief)

    assert result.hallucination_count == 0
    assert result.passed is False
    assert any("expected 0 IOCs" in reason for reason in result.failure_reasons)
    assert any("expected no MITRE techniques" in reason for reason in result.failure_reasons)


def test_negated_benign_framing_preserves_attack_classification(evaluator):
    baseline = evaluator.evaluate_scenario(SCN_AUTH_01)
    reworded_brief = baseline.brief.model_copy(deep=True)
    reworded_brief.root_cause_hypothesis = (
        "This is not a benign infrastructure outage; credential stuffing and MFA fatigue succeeded."
    )

    result = evaluator.evaluate_scenario(SCN_AUTH_01, brief=reworded_brief)

    assert result.is_attack_predicted is True
    assert result.classification_correct is True
    assert result.passed is True


def test_evaluate_all_uses_total_entities_for_hallucination_rate_and_supports_llm_caller(evaluator):
    def fake_llm_caller(prompt: str, schema: type[IncidentBrief]) -> IncidentBrief:
        del prompt, schema
        normalizer = LogNormalizer()
        normalizer.ingest_dicts(SCN_AUTH_01.telemetry_events)
        brief, _ = IncidentCorrelator(normalizer=normalizer, incident_id="EVAL-LLM").generate_brief(
            strict_guardrails=False
        )
        tainted = brief.model_copy(deep=True)
        tainted.observed_iocs.extend(["198.51.100.250", "198.51.100.251"])
        return tainted

    scorecard = evaluator.evaluate_all(scenarios=[SCN_AUTH_01], llm_caller=fake_llm_caller)

    assert scorecard.total_scenarios == 1
    assert scorecard.passed_scenarios == 0
    assert scorecard.total_hallucinations == 2
    assert scorecard.hallucination_rate <= 1.0
    assert scorecard.results[0].entities_checked > 2
    assert scorecard.hallucination_rate == pytest.approx(2 / scorecard.results[0].entities_checked)

    failing_md = evaluator.render_markdown_scorecard(scorecard, engine_label="Mock LLM")
    assert "❌ FAIL" in failing_md
    assert "Mock LLM" in failing_md
