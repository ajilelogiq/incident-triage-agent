"""
Unit tests for telemetry event schemas and resilient validation.
"""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from incident_triage_agent.schemas import (
    ApiCallEvent,
    AuthAction,
    AuthEvent,
    DbQueryEvent,
    EventCategory,
    HttpMethod,
    parse_and_validate_telemetry,
)


class TestAuthEventSchema:
    def test_valid_auth_event(self):
        payload = {
            "timestamp": "2026-11-14T14:15:10Z",
            "user_id": "svc-admin@corp.example",
            "source_ip": "203.0.113.42",
            "action": "mfa_challenge",
            "success": False,
            "geo_location": "São Paulo, BR",
            "mfa_method": "push",
            "failure_reason": "Timed out",
        }
        event = AuthEvent.model_validate(payload)
        assert event.category == EventCategory.AUTH
        assert event.action == AuthAction.MFA_CHALLENGE
        assert event.success is False
        assert event.mfa_method == "push"
        assert event.timestamp == datetime(2026, 11, 14, 14, 15, 10, tzinfo=UTC)

    def test_invalid_auth_timestamp_raises(self):
        payload = {
            "timestamp": "not-a-timestamp",
            "user_id": "user@example.com",
            "source_ip": "1.2.3.4",
            "action": "login",
            "success": True,
            "geo_location": "US",
        }
        with pytest.raises(ValidationError):
            AuthEvent.model_validate(payload)

    def test_invalid_auth_action_raises(self):
        payload = {
            "timestamp": "2026-11-14T14:15:10Z",
            "user_id": "user@example.com",
            "source_ip": "1.2.3.4",
            "action": "UNAUTHORIZED_ACTION",
            "success": True,
            "geo_location": "US",
        }
        with pytest.raises(ValidationError):
            AuthEvent.model_validate(payload)


class TestApiCallEventSchema:
    def test_valid_api_call_event(self):
        payload = {
            "timestamp": "2026-11-14T14:20:30Z",
            "api_key_id": "key_live_99482fa8",
            "method": "GET",
            "endpoint": "/v1/customers",
            "status_code": 200,
            "response_time_ms": 42.1,
            "payload_size_bytes": 1450200,
            "source_ip": "198.51.100.7",
        }
        event = ApiCallEvent.model_validate(payload)
        assert event.category == EventCategory.API
        assert event.method == HttpMethod.GET
        assert event.status_code == 200
        assert event.payload_size_bytes == 1450200

    def test_invalid_http_method_raises(self):
        payload = {
            "timestamp": "2026-11-14T14:20:30Z",
            "api_key_id": "key_live_99482fa8",
            "method": "BREW_COFFEE",
            "endpoint": "/v1/customers",
            "status_code": 200,
            "response_time_ms": 42.1,
            "payload_size_bytes": 100,
            "source_ip": "1.1.1.1",
        }
        with pytest.raises(ValidationError):
            ApiCallEvent.model_validate(payload)


class TestDbQueryEventSchema:
    def test_valid_db_query_event(self):
        payload = {
            "timestamp": "2026-11-14T14:24:15Z",
            "service_account": "readonly-analytics",
            "query_text": "SELECT * FROM billing.payment_methods WHERE status = 'active';",
            "table_accessed": "billing.payment_methods",
            "rows_returned": 52400,
            "duration_ms": 3120.4,
            "source_ip": "10.0.4.15",
        }
        event = DbQueryEvent.model_validate(payload)
        assert event.category == EventCategory.DATABASE
        assert event.service_account == "readonly-analytics"
        assert event.rows_returned == 52400
        assert event.duration_ms == 3120.4

    def test_missing_required_fields_raises(self):
        payload = {
            "timestamp": "2026-11-14T14:24:15Z",
            # service_account missing!
            "query_text": "SELECT 1;",
            "table_accessed": "dual",
            "rows_returned": 1,
            "duration_ms": 1.0,
            "source_ip": "10.0.4.15",
        }
        with pytest.raises(ValidationError):
            DbQueryEvent.model_validate(payload)


class TestTelemetryQuarantineLoop:
    def test_parse_and_validate_telemetry_resilience(self):
        raw_events = [
            # 1. Clean Auth
            {
                "category": "auth",
                "timestamp": "2026-11-14T14:15:10Z",
                "user_id": "admin@example.com",
                "source_ip": "1.1.1.1",
                "action": "login",
                "success": True,
                "geo_location": "US",
            },
            # 2. Malformed Category
            {
                "category": "alien_telemetry",
                "data": 123,
            },
            # 3. Clean API
            {
                "category": "api",
                "timestamp": "2026-11-14T14:16:00Z",
                "api_key_id": "key_123",
                "method": "POST",
                "endpoint": "/v1/auth",
                "status_code": 200,
                "response_time_ms": 15.0,
                "payload_size_bytes": 256,
                "source_ip": "1.1.1.1",
            },
            # 4. Malformed API (invalid method)
            {
                "category": "api",
                "timestamp": "2026-11-14T14:17:00Z",
                "api_key_id": "key_123",
                "method": "INVALID",
                "endpoint": "/v1/auth",
                "status_code": 200,
                "response_time_ms": 15.0,
                "payload_size_bytes": 256,
                "source_ip": "1.1.1.1",
            },
        ]

        clean, quarantined = parse_and_validate_telemetry(raw_events)

        assert len(clean) == 2
        assert len(quarantined) == 2
        assert isinstance(clean[0], AuthEvent)
        assert isinstance(clean[1], ApiCallEvent)

        assert quarantined[0]["event_index"] == 2
        assert "Unrecognized or missing event category" in quarantined[0]["error_details"]

        assert quarantined[1]["event_index"] == 4
        assert "validation error" in quarantined[1]["error_details"].lower()

    def test_non_dict_elements_in_stream_are_quarantined(self):
        raw_events = [
            "bare-string-entry",
            12345,
            {
                "category": "auth",
                "timestamp": "2026-11-14T14:15:10",  # naive timestamp
                "user_id": "admin@example.com",
                "source_ip": "2001:db8::1",
                "action": "login",
                "success": True,
                "geo_location": "US",
            },
        ]
        clean, quarantined = parse_and_validate_telemetry(raw_events)  # type: ignore[arg-type]

        assert len(clean) == 1
        assert clean[0].timestamp.tzinfo == UTC
        assert clean[0].source_ip == "2001:db8::1"
        assert len(quarantined) == 2
        assert "Expected event dict, got str" in quarantined[0]["error_details"]
        assert "Expected event dict, got int" in quarantined[1]["error_details"]


class TestSchemaHardeningBounds:
    def test_invalid_ip_address_raises(self):
        with pytest.raises(ValidationError):
            AuthEvent.model_validate(
                {
                    "timestamp": "2026-11-14T14:15:10Z",
                    "user_id": "user@example.com",
                    "source_ip": "not-an-ip",
                    "action": "login",
                    "success": True,
                    "geo_location": "US",
                }
            )

    def test_whitespace_only_identifier_raises(self):
        with pytest.raises(ValidationError):
            DbQueryEvent.model_validate(
                {
                    "timestamp": "2026-11-14T14:24:15Z",
                    "service_account": "   ",
                    "query_text": "SELECT 1;",
                    "table_accessed": "dual",
                    "rows_returned": 1,
                    "duration_ms": 1.0,
                    "source_ip": "10.0.4.15",
                }
            )

    def test_api_status_code_and_negative_metrics_raise(self):
        base = {
            "timestamp": "2026-11-14T14:20:30Z",
            "api_key_id": "key_live_99482fa8",
            "method": "GET",
            "endpoint": "/v1/customers",
            "status_code": 200,
            "response_time_ms": 10.0,
            "payload_size_bytes": 100,
            "source_ip": "198.51.100.7",
        }
        with pytest.raises(ValidationError):
            ApiCallEvent.model_validate({**base, "status_code": 99})
        with pytest.raises(ValidationError):
            ApiCallEvent.model_validate({**base, "status_code": 600})
        with pytest.raises(ValidationError):
            ApiCallEvent.model_validate({**base, "response_time_ms": -1.0})
        with pytest.raises(ValidationError):
            ApiCallEvent.model_validate({**base, "payload_size_bytes": -5})
