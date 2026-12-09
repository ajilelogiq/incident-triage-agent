"""
Unit tests for LogNormalizer stream ingestion, chronological timeline sorting,
and dead-letter quarantine isolation.
"""

import json
from pathlib import Path

import pytest

from incident_triage_agent.normalizer import LogNormalizer
from incident_triage_agent.schemas import ApiCallEvent, AuthEvent, DbQueryEvent


@pytest.fixture
def sample_auth_raw():
    return {
        "category": "auth",
        "timestamp": "2026-11-14T14:15:10Z",
        "user_id": "svc-admin@corp.example",
        "source_ip": "203.0.113.42",
        "action": "mfa_challenge",
        "success": False,
        "geo_location": "São Paulo, BR",
        "mfa_method": "push",
        "failure_reason": "MFA denied",
    }


@pytest.fixture
def sample_api_raw():
    return {
        "category": "api",
        "timestamp": "2026-11-14T14:20:30Z",
        "api_key_id": "key_live_99482fa8",
        "method": "GET",
        "endpoint": "/v1/customers",
        "status_code": 200,
        "response_time_ms": 42.1,
        "payload_size_bytes": 1450200,
        "source_ip": "198.51.100.7",
    }


@pytest.fixture
def sample_db_raw():
    return {
        "category": "database",
        "timestamp": "2026-11-14T14:24:15Z",
        "service_account": "readonly-analytics",
        "query_text": "SELECT * FROM billing.payment_methods WHERE status = 'active';",
        "table_accessed": "billing.payment_methods",
        "rows_returned": 52400,
        "duration_ms": 3120.4,
        "source_ip": "10.0.4.15",
    }


class TestLogNormalizerIngestion:
    def test_ingest_dicts(self, sample_auth_raw, sample_api_raw):
        normalizer = LogNormalizer()
        normalizer.ingest_dicts([sample_auth_raw, sample_api_raw])

        assert len(normalizer.timeline) == 2
        assert len(normalizer.quarantine) == 0
        assert isinstance(normalizer.timeline[0], AuthEvent)
        assert isinstance(normalizer.timeline[1], ApiCallEvent)

    def test_ingest_json_array(self, sample_auth_raw, sample_api_raw):
        normalizer = LogNormalizer()
        payload_str = json.dumps([sample_auth_raw, sample_api_raw])
        normalizer.ingest_json(payload_str)

        assert len(normalizer.timeline) == 2
        assert len(normalizer.quarantine) == 0

    def test_ingest_json_single_object(self, sample_auth_raw):
        normalizer = LogNormalizer()
        payload_str = json.dumps(sample_auth_raw)
        normalizer.ingest_json(payload_str)

        assert len(normalizer.timeline) == 1
        assert len(normalizer.quarantine) == 0

    def test_ingest_json_syntax_error_quarantined(self):
        normalizer = LogNormalizer()
        normalizer.ingest_json("{ this is malformed json }")

        assert len(normalizer.timeline) == 0
        assert len(normalizer.quarantine) == 1
        assert "Invalid JSON syntax" in normalizer.quarantine[0]["error_details"]

    def test_ingest_file_json(self, tmp_path: Path, sample_auth_raw, sample_api_raw):
        test_file = tmp_path / "telemetry.json"
        test_file.write_text(json.dumps([sample_auth_raw, sample_api_raw]), encoding="utf-8")

        normalizer = LogNormalizer()
        normalizer.ingest_file(test_file)

        assert len(normalizer.timeline) == 2
        assert len(normalizer.quarantine) == 0

    def test_ingest_file_jsonl(self, tmp_path: Path, sample_auth_raw, sample_api_raw):
        test_file = tmp_path / "telemetry.jsonl"
        lines = [
            json.dumps(sample_auth_raw),
            "",  # empty line should be ignored cleanly
            "{ broken json on this line }",  # syntax error should be quarantined
            json.dumps(sample_api_raw),
        ]
        test_file.write_text("\n".join(lines), encoding="utf-8")

        normalizer = LogNormalizer()
        normalizer.ingest_file(test_file)

        assert len(normalizer.timeline) == 2
        assert len(normalizer.quarantine) == 1
        assert "JSON parse error" in normalizer.quarantine[0]["error_details"]

    def test_ingest_file_not_found(self):
        normalizer = LogNormalizer()
        with pytest.raises(FileNotFoundError):
            normalizer.ingest_file("non_existent_file.json")


class TestLogNormalizerTimelineAndSummary:
    def test_sort_timeline_chronological(self, sample_auth_raw, sample_api_raw, sample_db_raw):
        # Ingest in reverse/shuffled chronological order
        normalizer = LogNormalizer()
        normalizer.ingest_dicts([sample_db_raw, sample_auth_raw, sample_api_raw])

        # Initially out of order: DB (14:24), Auth (14:15), API (14:20)
        assert normalizer.timeline[0].timestamp > normalizer.timeline[1].timestamp

        # Sort
        normalizer.sort_timeline()

        # Chronological order: Auth (14:15), API (14:20), DB (14:24)
        assert isinstance(normalizer.timeline[0], AuthEvent)
        assert isinstance(normalizer.timeline[1], ApiCallEvent)
        assert isinstance(normalizer.timeline[2], DbQueryEvent)
        assert normalizer.timeline[0].timestamp < normalizer.timeline[1].timestamp < normalizer.timeline[2].timestamp

    def test_serialization_methods(self, sample_auth_raw, sample_api_raw):
        normalizer = LogNormalizer()
        normalizer.ingest_dicts([sample_auth_raw, sample_api_raw])
        normalizer.sort_timeline()

        dicts = normalizer.to_timeline_dicts()
        assert len(dicts) == 2
        assert isinstance(dicts[0]["timestamp"], str)
        assert dicts[0]["category"] == "auth"

        json_output = normalizer.to_timeline_json()
        assert isinstance(json_output, str)
        parsed = json.loads(json_output)
        assert len(parsed) == 2

    def test_summary_metrics(self, sample_auth_raw, sample_api_raw):
        normalizer = LogNormalizer()
        bad_record = {"category": "auth", "timestamp": "not-valid"}
        normalizer.ingest_dicts([sample_auth_raw, bad_record, sample_api_raw])

        summary = normalizer.summary()
        assert summary["total_ingested"] == 3
        assert summary["clean_events"] == 2
        assert summary["quarantined_events"] == 1
        assert summary["by_category"]["auth"] == 1
        assert summary["by_category"]["api"] == 1
        assert summary["timeline_start"] == "2026-11-14T14:15:10+00:00"
        assert summary["timeline_end"] == "2026-11-14T14:20:30+00:00"

    def test_clear_buffer(self, sample_auth_raw):
        normalizer = LogNormalizer()
        normalizer.ingest_dicts([sample_auth_raw])
        assert len(normalizer.timeline) == 1

        normalizer.clear()
        assert len(normalizer.timeline) == 0
        assert len(normalizer.quarantine) == 0

    def test_mixed_naive_and_aware_timestamps_sort_without_error(self, sample_auth_raw, sample_api_raw):
        naive_auth = {**sample_auth_raw, "timestamp": "2026-11-14T14:15:10"}
        offset_api = {**sample_api_raw, "timestamp": "2026-11-14T08:20:30-06:00"}  # 14:20:30Z

        normalizer = LogNormalizer()
        normalizer.ingest_dicts([offset_api, naive_auth])
        normalizer.sort_timeline()

        assert isinstance(normalizer.timeline[0], AuthEvent)
        assert isinstance(normalizer.timeline[1], ApiCallEvent)
        assert normalizer.timeline[0].timestamp < normalizer.timeline[1].timestamp
        assert normalizer.summary()["timeline_start"] == "2026-11-14T14:15:10+00:00"

    def test_quarantine_export_and_deduplication(self, sample_auth_raw, sample_api_raw):
        bad_record = {"category": "auth", "timestamp": "not-valid"}
        normalizer = LogNormalizer(deduplicate=True)
        normalizer.ingest_dicts([sample_auth_raw, sample_auth_raw, bad_record, sample_api_raw])

        assert len(normalizer.timeline) == 2
        assert len(normalizer.quarantine) == 1

        quarantine_json = normalizer.to_quarantine_json()
        parsed_q = json.loads(quarantine_json)
        assert len(parsed_q) == 1
        assert parsed_q[0]["category"] == "auth"

        # Also verify explicit deduplicate_timeline() on non-dedup normalizer
        dup_norm = LogNormalizer()
        dup_norm.ingest_dicts([sample_auth_raw, sample_auth_raw, sample_api_raw])
        assert len(dup_norm.timeline) == 3
        removed = dup_norm.deduplicate_timeline()
        assert removed == 1
        assert len(dup_norm.timeline) == 2
