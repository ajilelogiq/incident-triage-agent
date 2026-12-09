"""
Telemetry Event Schemas for Incident Triage Agent.

Enforces strict data types and validation using Pydantic v2 for:
1. Identity & Authentication Events (AuthEvent)
2. REST API Traffic (ApiCallEvent)
3. Database Query Logs (DbQueryEvent)
"""

import ipaddress
from datetime import UTC, datetime
from enum import Enum
from typing import Annotated, Literal

from pydantic import BaseModel, Field, StringConstraints, ValidationError, field_validator

NonEmptyStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class EventCategory(str, Enum):
    AUTH = "auth"
    API = "api"
    DATABASE = "database"


# ==============================================================================
# 1. Identity & Authentication Events (IAM / SSO / MFA)
# ==============================================================================


class AuthAction(str, Enum):
    LOGIN = "login"
    SAML_ASSERTION = "saml_assertion"
    OAUTH_TOKEN_GRANT = "oauth_token_grant"
    OAUTH_TOKEN_REVOKE = "oauth_token_revoke"
    MFA_CHALLENGE = "mfa_challenge"
    PASSWORD_RESET = "password_reset"


class _BaseTelemetryEvent(BaseModel):
    """Shared UTC timestamp and IP address normalization for all telemetry schemas."""

    timestamp: datetime = Field(description="ISO 8601 timestamp of the event (normalized to UTC)")
    source_ip: str = Field(description="Originating IPv4 or IPv6 address")

    @field_validator("timestamp", mode="after")
    @classmethod
    def _normalize_timestamp_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    @field_validator("source_ip", mode="after")
    @classmethod
    def _validate_ip_address(cls, value: str) -> str:
        ip_obj = ipaddress.ip_address(value.strip())
        return str(ip_obj)


class AuthEvent(_BaseTelemetryEvent):
    """
    Tracks authentication attempts, SAML federation assertions,
    MFA challenges, and credential activity across enterprise IdPs.
    """

    category: Literal[EventCategory.AUTH] = EventCategory.AUTH
    user_id: NonEmptyStr = Field(description="User or principal identifier (e.g., admin@corp.example)")
    action: AuthAction = Field(description="Specific auth action performed")
    success: bool = Field(description="Whether the auth attempt succeeded")
    geo_location: NonEmptyStr = Field(description="Geographic location of origin (e.g., 'Dallas, TX, US')")
    mfa_method: str | None = Field(default=None, description="MFA method used (e.g., 'push', 'totp', 'sms')")
    failure_reason: str | None = Field(default=None, description="Reason for failure if success is False")


# ==============================================================================
# 2. REST API Traffic Anomalies
# ==============================================================================


class HttpMethod(str, Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"


class ApiCallEvent(_BaseTelemetryEvent):
    """
    Tracks REST API traffic for abuse detection, rate-limit evasion,
    enumeration attempts, and unauthorized data access.
    """

    category: Literal[EventCategory.API] = EventCategory.API
    api_key_id: NonEmptyStr = Field(description="Hashed or masked identifier of the API key used")
    method: HttpMethod = Field(description="HTTP method (GET, POST, etc.)")
    endpoint: NonEmptyStr = Field(description="API route accessed (e.g., '/v1/customers')")
    status_code: int = Field(ge=100, le=599, description="HTTP status code (100-599)")
    response_time_ms: float = Field(ge=0.0, description="Server processing time in milliseconds")
    payload_size_bytes: int = Field(ge=0, description="Size of payload in bytes")


# ==============================================================================
# 3. Database Query Anomalies
# ==============================================================================


class DbQueryEvent(_BaseTelemetryEvent):
    """
    Tracks SQL queries for exfiltration detection, off-hours access,
    and anomalous service-account activity.
    """

    category: Literal[EventCategory.DATABASE] = EventCategory.DATABASE
    service_account: NonEmptyStr = Field(description="Database user or service account executing the query")
    query_text: NonEmptyStr = Field(description="Sanitized SQL query string")
    table_accessed: NonEmptyStr = Field(description="Primary table or view queried")
    rows_returned: int = Field(ge=0, description="Count of rows returned by query")
    duration_ms: float = Field(ge=0.0, description="Query execution duration in milliseconds")


# Discriminated union of all telemetry event types
TelemetryEvent = AuthEvent | ApiCallEvent | DbQueryEvent


def parse_and_validate_telemetry(raw_events: list[dict]) -> tuple[list[TelemetryEvent], list[dict]]:
    """
    Ingests a stream of raw telemetry events, validates each against its Pydantic schema,
    and isolates malformed data into a dead-letter quarantine queue so a single bad log
    never halts the entire investigation pipeline.

    Returns:
        tuple[list[TelemetryEvent], list[dict]]:
            - clean_events: Successfully validated and typed models.
            - quarantined_events: Malformed raw records with error details.
    """
    clean_events: list[TelemetryEvent] = []
    quarantined_events: list[dict] = []

    for idx, raw in enumerate(raw_events, 1):
        if not isinstance(raw, dict):
            quarantined_events.append(
                {
                    "event_index": idx,
                    "category": "unknown",
                    "raw_payload": raw,
                    "error_details": f"Expected event dict, got {type(raw).__name__}",
                }
            )
            continue

        cat = raw.get("category")
        try:
            if cat == EventCategory.AUTH or cat == "auth":
                event = AuthEvent.model_validate(raw)
            elif cat == EventCategory.API or cat == "api":
                event = ApiCallEvent.model_validate(raw)
            elif cat == EventCategory.DATABASE or cat == "database":
                event = DbQueryEvent.model_validate(raw)
            else:
                raise ValueError(f"Unrecognized or missing event category: '{cat}'")

            clean_events.append(event)
        except (ValidationError, ValueError) as err:
            # Factory conveyor belt logic: catch bad box, route to quarantine, keep belt rolling
            quarantined_events.append(
                {"event_index": idx, "category": cat, "raw_payload": raw, "error_details": str(err)}
            )

    return clean_events, quarantined_events


if __name__ == "__main__":
    # Test Stream: 4 events (Event 1 and 4 are deliberate garbage; Events 2 and 3 are valid)
    mixed_incoming_stream = [
        {
            # EVENT 1: Deliberate Malformed Auth Event (bad timestamp & invalid action)
            "category": "auth",
            "timestamp": "bad-timestamp-string",
            "user_id": "svc-admin@corp.example",
            "source_ip": "203.0.113.42",
            "action": "UNAUTHORIZED_ACTION",
            "success": "not-a-boolean",
            "geo_location": "São Paulo, BR",
        },
        {
            # EVENT 2: Valid API Rate-Limit Event
            "category": "api",
            "timestamp": "2026-11-08T14:19:10Z",
            "api_key_id": "key_live_99482fa8",
            "method": "GET",
            "endpoint": "/v1/customers",
            "status_code": 429,
            "response_time_ms": 12.4,
            "payload_size_bytes": 104,
            "source_ip": "203.0.113.42",
        },
        {
            # EVENT 3: Valid Database Exfiltration Query
            "category": "database",
            "timestamp": "2026-11-08T14:21:45Z",
            "service_account": "readonly-analytics",
            "query_text": "SELECT * FROM billing.payment_methods WHERE status = 'active';",
            "table_accessed": "billing.payment_methods",
            "rows_returned": 52400,
            "duration_ms": 3410.5,
            "source_ip": "10.0.4.15",
        },
        {
            # EVENT 4: Deliberate Malformed Database Event (missing service_account, string duration)
            "category": "database",
            "timestamp": "2026-11-08T14:25:00Z",
            # service_account missing!
            "query_text": "DROP TABLE audit_logs;",
            "table_accessed": "audit_logs",
            "rows_returned": 0,
            "duration_ms": "super-fast",
            "source_ip": "10.0.4.15",
        },
    ]

    print("==========================================================")
    print("  RESILIENT TELEMETRY INGESTION: QUARANTINE LOOP TEST")
    print("==========================================================")

    clean, quarantined = parse_and_validate_telemetry(mixed_incoming_stream)

    print(f"\nTotal Ingested:   {len(mixed_incoming_stream)}")
    print(f"Clean Events:     {len(clean)} (Passed to Investigation)")
    print(f"Quarantined Logs: {len(quarantined)} (Routed to Dead-Letter Queue)")

    print("\n--- [1. CLEAN INVESTIGATION TIMELINE] ---")
    for event in clean:
        if isinstance(event, ApiCallEvent):
            print(
                f"[CLEAN API] {event.timestamp.isoformat()} | {event.method.value} {event.endpoint} ({event.status_code}) from {event.source_ip}"
            )
        elif isinstance(event, DbQueryEvent):
            print(
                f"[CLEAN DB]  {event.timestamp.isoformat()} | Query by '{event.service_account}' on '{event.table_accessed}' ({event.rows_returned:,} rows)"
            )

    print("\n--- [2. QUARANTINED DEAD-LETTER LOGS (Factory Kept Rolling!)] ---")
    for bad in quarantined:
        print(f"[QUARANTINE - Event #{bad['event_index']}] Category: '{bad['category']}'")
        first_error_line = bad["error_details"].split("\n")[0]
        print(f"  Reason: {first_error_line}")

    print("\n[VERDICT] Pipeline successfully processed Event 2 & 3 despite Event 1 & 4 being garbage!")
