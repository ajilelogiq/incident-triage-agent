"""
Unit tests for the live Gemini LLM adapter, API key resolution, and CLI flags (--file, --live, --eval).
"""

import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from incident_triage_agent import (
    DEFAULT_GEMINI_MODEL,
    GeminiAPIError,
    GeminiLLMCaller,
    HallucinationViolationError,
    IncidentBrief,
    IncidentCorrelator,
    IncidentSeverity,
    LogNormalizer,
    MissingApiKeyError,
    main,
)
from incident_triage_agent.llm import resolve_gemini_api_key


def _make_sample_brief(observed_iocs: list[str] | None = None) -> IncidentBrief:
    return IncidentBrief(
        incident_id="INC-GEMINI-01",
        title="Credential Stuffing & MFA Fatigue Attack",
        severity=IncidentSeverity.HIGH,
        executive_summary="Detected multi-stage credential abuse.",
        root_cause_hypothesis="Adversary performed credential stuffing and MFA fatigue.",
        blast_radius="Compromised admin account.",
        attack_timeline=[
            {
                "stage_number": 1,
                "timestamp": datetime(2026, 11, 14, 14, 15, 10, tzinfo=UTC),
                "stage_title": "MFA Denial",
                "description": "Denied MFA push from external IP.",
                "evidence": "mfa_challenge success=False",
                "source_ip": "203.0.113.42",
                "actor": "svc-admin@corp.example",
            }
        ],
        observed_iocs=observed_iocs if observed_iocs is not None else ["203.0.113.42", "svc-admin@corp.example"],
        affected_assets=["svc-admin@corp.example"],
        containment_actions=[],
    )


class FakeInteractions:
    def __init__(self, payload: IncidentBrief) -> None:
        self.payload = payload
        self.last_kwargs: dict = {}

    def create(self, **kwargs):
        self.last_kwargs = kwargs
        return SimpleNamespace(output_text=self.payload.model_dump_json())


class FakeGenAIClient:
    def __init__(self, payload: IncidentBrief) -> None:
        self.interactions = FakeInteractions(payload)


def test_resolve_api_key_from_dotenv_and_missing(tmp_path, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    empty_env = tmp_path / ".env"
    empty_env.write_text("# comment\nGEMINI_API_KEY=your-google-ai-studio-api-key-here\n", encoding="utf-8")
    with pytest.raises(MissingApiKeyError):
        resolve_gemini_api_key(dotenv_path=empty_env)

    valid_env = tmp_path / ".env.valid"
    valid_env.write_text('GEMINI_API_KEY="test-key-123"\n', encoding="utf-8")
    assert resolve_gemini_api_key(dotenv_path=valid_env) == "test-key-123"


def test_gemini_llm_caller_uses_interactions_structured_output():
    expected_brief = _make_sample_brief()
    fake_client = FakeGenAIClient(expected_brief)
    caller = GeminiLLMCaller(model=DEFAULT_GEMINI_MODEL, client=fake_client)

    result = caller("Analyze telemetry", IncidentBrief)

    assert result.incident_id == "INC-GEMINI-01"
    assert fake_client.interactions.last_kwargs["model"] == DEFAULT_GEMINI_MODEL
    assert fake_client.interactions.last_kwargs["response_format"]["mime_type"] == "application/json"
    assert fake_client.interactions.last_kwargs["response_format"]["schema"] == IncidentBrief.model_json_schema()


def test_gemini_hallucination_intercepted_by_guardrails():
    normalizer = LogNormalizer()
    normalizer.ingest_dicts(
        [
            {
                "category": "auth",
                "timestamp": "2026-11-14T14:15:10Z",
                "user_id": "svc-admin@corp.example",
                "source_ip": "203.0.113.42",
                "action": "mfa_challenge",
                "success": False,
                "geo_location": "São Paulo, BR",
            }
        ]
    )
    hallucinating_client = FakeGenAIClient(_make_sample_brief(observed_iocs=["203.0.113.42", "198.18.0.99"]))
    caller = GeminiLLMCaller(client=hallucinating_client)
    correlator = IncidentCorrelator(normalizer=normalizer, llm_caller=caller)

    with pytest.raises(HallucinationViolationError):
        correlator.generate_brief(strict_guardrails=True)


def test_cli_file_mode_writes_markdown_output(tmp_path, capsys):
    telemetry_file = tmp_path / "sample.jsonl"
    events = [
        {
            "category": "auth",
            "timestamp": "2026-11-14T14:15:10Z",
            "user_id": "svc-admin@corp.example",
            "source_ip": "203.0.113.42",
            "action": "mfa_challenge",
            "success": False,
            "geo_location": "São Paulo, BR",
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
    telemetry_file.write_text("\n".join(json.dumps(ev) for ev in events), encoding="utf-8")
    out_md = tmp_path / "brief.md"

    main(["--file", str(telemetry_file), "--incident-id", "INC-FILE-99", "--output", str(out_md)])

    captured = capsys.readouterr()
    assert "INC-FILE-99" in captured.out
    assert out_md.is_file()
    assert "# FORENSIC INCIDENT BRIEF: INC-FILE-99" in out_md.read_text(encoding="utf-8")


def test_cli_live_mode_fails_cleanly_without_api_key(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as exc:
        main(["--live"])

    assert exc.value.code == 2
    assert "GEMINI_API_KEY is not set" in capsys.readouterr().err


def test_cli_simulate_hallucination_strict_aborts(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--simulate-hallucination"])

    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "[GUARDRAIL BLOCKED]" in err
    assert "185.220.101.5" in err


def test_cli_simulate_hallucination_lenient_strikes_through(capsys):
    main(["--simulate-hallucination", "--lenient"])

    out = capsys.readouterr().out
    assert "✅ `198.51.100.7`" in out
    assert "⚠️ ~~`185.220.101.5`~~" in out


def test_cli_normalize_only_and_dedup(tmp_path, capsys):
    telemetry_file = tmp_path / "dup.jsonl"
    event = {
        "category": "auth",
        "timestamp": "2026-11-14T14:15:10Z",
        "user_id": "svc-admin@corp.example",
        "source_ip": "203.0.113.42",
        "action": "mfa_challenge",
        "success": False,
        "geo_location": "São Paulo, BR",
    }
    telemetry_file.write_text(f"{json.dumps(event)}\n{json.dumps(event)}\n{{bad json}}\n", encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        main(["--file", str(telemetry_file), "--normalize-only", "--dedup"])

    assert exc.value.code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["clean_events"] == 1
    assert payload["summary"]["quarantined_events"] == 1
    assert len(payload["timeline"]) == 1
    assert len(payload["quarantine"]) == 1


def test_resolve_api_key_strips_whitespace_and_export_prefix(tmp_path, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "   ")
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    dotenv = tmp_path / ".env"
    dotenv.write_text('export GOOGLE_API_KEY="exported-key-456"\n', encoding="utf-8")

    assert resolve_gemini_api_key(api_key="   ", dotenv_path=dotenv) == "exported-key-456"


def test_gemini_llm_caller_strips_json_fences_and_wraps_errors():
    expected_brief = _make_sample_brief()
    fenced_client = SimpleNamespace(
        interactions=SimpleNamespace(
            create=lambda **kwargs: SimpleNamespace(output_text=f"```json\n{expected_brief.model_dump_json()}\n```")
        )
    )
    caller = GeminiLLMCaller(client=fenced_client)
    assert caller("Analyze telemetry", IncidentBrief).incident_id == "INC-GEMINI-01"

    with pytest.raises(ValueError, match="non-empty"):
        caller("   ", IncidentBrief)

    empty_client = SimpleNamespace(
        interactions=SimpleNamespace(create=lambda **kwargs: SimpleNamespace(output_text="   "))
    )
    with pytest.raises(GeminiAPIError, match="empty output_text"):
        GeminiLLMCaller(client=empty_client)("Analyze telemetry", IncidentBrief)

    bad_json_client = SimpleNamespace(
        interactions=SimpleNamespace(create=lambda **kwargs: SimpleNamespace(output_text="{not-valid-json}"))
    )
    with pytest.raises(GeminiAPIError, match="schema validation"):
        GeminiLLMCaller(client=bad_json_client)("Analyze telemetry", IncidentBrief)

    def _boom(**kwargs):
        raise RuntimeError("upstream 503")

    failing_client = SimpleNamespace(interactions=SimpleNamespace(create=_boom))
    with pytest.raises(GeminiAPIError, match="upstream 503"):
        GeminiLLMCaller(client=failing_client)("Analyze telemetry", IncidentBrief)


def test_cli_normalize_only_output_keeps_stdout_pure_json(tmp_path, capsys):
    telemetry_file = tmp_path / "single.jsonl"
    telemetry_file.write_text(
        json.dumps(
            {
                "category": "auth",
                "timestamp": "2026-11-14T14:15:10Z",
                "user_id": "svc-admin@corp.example",
                "source_ip": "203.0.113.42",
                "action": "mfa_challenge",
                "success": False,
                "geo_location": "São Paulo, BR",
            }
        ),
        encoding="utf-8",
    )
    out_json = tmp_path / "normalized.json"

    with pytest.raises(SystemExit) as exc:
        main(["--file", str(telemetry_file), "--normalize-only", "--output", str(out_json)])

    assert exc.value.code == 0
    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert parsed["summary"]["clean_events"] == 1
    assert "[OUTPUT] Wrote JSON report" in captured.err
    assert json.loads(out_json.read_text(encoding="utf-8")) == parsed


def test_cli_error_paths_exit_cleanly(tmp_path, monkeypatch, capsys):
    bad_pqc = tmp_path / "bad_pqc.json"
    bad_pqc.write_text("{invalid json", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        main(["--pqc-audit", "--file", str(bad_pqc)])
    assert exc.value.code == 2
    assert "[ERROR]" in capsys.readouterr().err

    bad_utf8 = tmp_path / "bad.jsonl"
    bad_utf8.write_bytes(b"\xff\xfe\x00\x00")
    with pytest.raises(SystemExit) as exc:
        main(["--file", str(bad_utf8)])
    assert exc.value.code == 2
    assert "[ERROR]" in capsys.readouterr().err

    monkeypatch.setenv("GEMINI_API_KEY", "dummy-key")
    monkeypatch.setattr(
        "incident_triage_agent.GeminiLLMCaller",
        lambda model: lambda prompt, schema: (_ for _ in ()).throw(GeminiAPIError("simulated API failure")),
    )
    with pytest.raises(SystemExit) as exc:
        main(["--live"])
    assert exc.value.code == 1
    assert "[ERROR] simulated API failure" in capsys.readouterr().err
