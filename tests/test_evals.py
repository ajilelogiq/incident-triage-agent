"""
Automated Verification Suite for 10-Scenario Evaluation Battery and Scorecard Engine.
"""

import pytest

from incident_triage_agent.evals import (
    ALL_SCENARIOS,
    SCN_NEG_01,
    SCN_NEG_02,
    IncidentEvaluator,
)
from incident_triage_agent.models import IncidentSeverity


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
