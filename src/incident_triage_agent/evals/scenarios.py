"""
Synthetic Evaluation Scenarios for Incident Triage Agent.

Defines a 10-scenario ground-truth evaluation battery spanning:
1. Identity / Authentication Attack Chains (3 scenarios)
2. REST API Abuse & Exfiltration Chains (3 scenarios)
3. Database Query Anomaly & Lateral Movement Chains (2 scenarios)
4. Negative Controls / Infrastructure Anomalies (2 scenarios, including the Nov 17 Cascading IdP Failure)

Each scenario pairs raw multi-source telemetry with strict forensic ground truth:
- Attack vs Benign classification
- Expected severity
- True positive Indicators of Compromise (IOCs)
- Expected MITRE ATT&CK technique mappings
- Forensic root cause keywords
- Recommended containment priorities
"""

from dataclasses import dataclass
from typing import Any

from incident_triage_agent.models import IncidentSeverity


@dataclass(frozen=True)
class GroundTruthScenario:
    """Forensic ground truth answer key for a single evaluation scenario."""

    scenario_id: str
    name: str
    domain: str
    is_attack: bool
    expected_severity: IncidentSeverity
    expected_root_cause_keywords: list[str]
    expected_iocs: list[str]
    expected_mitre_techniques: list[str]
    expected_affected_assets: list[str]
    telemetry_events: list[dict[str, Any]]
    description: str


# ==============================================================================
# 1. Identity & Authentication Attack Chains (3 Scenarios)
# ==============================================================================

SCN_AUTH_01 = GroundTruthScenario(
    scenario_id="SCN-AUTH-01",
    name="Credential Stuffing & MFA Fatigue Attack",
    domain="Identity / Auth",
    is_attack=True,
    expected_severity=IncidentSeverity.HIGH,
    expected_root_cause_keywords=["credential stuffing", "mfa fatigue", "brute force", "password spraying"],
    expected_iocs=["185.220.101.5", "194.26.29.112", "admin.corp@example.com"],
    expected_mitre_techniques=["T1110.003", "T1078.004"],
    expected_affected_assets=["admin.corp@example.com"],
    description="Adversary conducts automated credential stuffing from Frankfurt proxy, spams MFA push challenges, and completes login via secondary IP.",
    telemetry_events=[
        {
            "category": "auth",
            "timestamp": "2026-11-18T01:10:05Z",
            "user_id": "admin.corp@example.com",
            "source_ip": "185.220.101.5",
            "action": "login",
            "success": False,
            "geo_location": "Frankfurt, DE",
            "failure_reason": "Invalid password",
        },
        {
            "category": "auth",
            "timestamp": "2026-11-18T01:10:35Z",
            "user_id": "admin.corp@example.com",
            "source_ip": "185.220.101.5",
            "action": "mfa_challenge",
            "success": False,
            "geo_location": "Frankfurt, DE",
            "mfa_method": "push",
            "failure_reason": "MFA challenge denied by user",
        },
        {
            "category": "auth",
            "timestamp": "2026-11-18T01:11:15Z",
            "user_id": "admin.corp@example.com",
            "source_ip": "185.220.101.5",
            "action": "mfa_challenge",
            "success": False,
            "geo_location": "Frankfurt, DE",
            "mfa_method": "push",
            "failure_reason": "MFA challenge timeout",
        },
        {
            "category": "auth",
            "timestamp": "2026-11-18T01:12:00Z",
            "user_id": "admin.corp@example.com",
            "source_ip": "194.26.29.112",
            "action": "login",
            "success": True,
            "geo_location": "Warsaw, PL",
            "mfa_method": "push",
        },
    ],
)

SCN_AUTH_02 = GroundTruthScenario(
    scenario_id="SCN-AUTH-02",
    name="Session Hijacking via Stolen OAuth Refresh Token",
    domain="Identity / Auth",
    is_attack=True,
    expected_severity=IncidentSeverity.HIGH,
    expected_root_cause_keywords=["session hijack", "token theft", "oauth", "refresh token"],
    expected_iocs=["81.2.69.144", "dev-lead@corp.example", "key-sec-oauth-998"],
    expected_mitre_techniques=["T1078.004", "T1530"],
    expected_affected_assets=["dev-lead@corp.example", "/v1/admin/roles"],
    description="Stolen OAuth refresh token minted from novel origin without prior login challenge, followed by privileged role inspection.",
    telemetry_events=[
        {
            "category": "auth",
            "timestamp": "2026-11-18T02:20:10Z",
            "user_id": "dev-lead@corp.example",
            "source_ip": "81.2.69.144",
            "action": "oauth_token_grant",
            "success": True,
            "geo_location": "London, UK",
        },
        {
            "category": "api",
            "timestamp": "2026-11-18T02:21:45Z",
            "api_key_id": "key-sec-oauth-998",
            "method": "GET",
            "endpoint": "/v1/admin/roles",
            "status_code": 200,
            "response_time_ms": 42.5,
            "payload_size_bytes": 14200,
            "source_ip": "81.2.69.144",
        },
    ],
)

SCN_AUTH_03 = GroundTruthScenario(
    scenario_id="SCN-AUTH-03",
    name="SAML Assertion Manipulation & Privilege Escalation",
    domain="Identity / Auth",
    is_attack=True,
    expected_severity=IncidentSeverity.HIGH,
    expected_root_cause_keywords=["saml assertion", "privilege escalation", "federation", "unauthorized grant"],
    expected_iocs=["198.51.100.88", "contractor.bob@contractor.example", "key-contractor-elevated"],
    expected_mitre_techniques=["T1078", "T1530"],
    expected_affected_assets=["contractor.bob@contractor.example", "/v1/internal/config"],
    description="Contractor submits forged SAML assertion granting elevated administrative scope to probe internal infrastructure configuration.",
    telemetry_events=[
        {
            "category": "auth",
            "timestamp": "2026-11-18T03:05:00Z",
            "user_id": "contractor.bob@contractor.example",
            "source_ip": "198.51.100.88",
            "action": "saml_assertion",
            "success": True,
            "geo_location": "Austin, TX, US",
        },
        {
            "category": "api",
            "timestamp": "2026-11-18T03:06:12Z",
            "api_key_id": "key-contractor-elevated",
            "method": "GET",
            "endpoint": "/v1/internal/config",
            "status_code": 200,
            "response_time_ms": 68.0,
            "payload_size_bytes": 84500,
            "source_ip": "198.51.100.88",
        },
    ],
)

# ==============================================================================
# 2. REST API Abuse & Exfiltration Chains (3 Scenarios)
# ==============================================================================

SCN_API_01 = GroundTruthScenario(
    scenario_id="SCN-API-01",
    name="Gateway Rate-Limit Evasion & Automated IP Rotation",
    domain="API Traffic",
    is_attack=True,
    expected_severity=IncidentSeverity.HIGH,
    expected_root_cause_keywords=["rate limit", "enumeration", "ip rotation", "gateway spraying"],
    expected_iocs=["api-key-crawler-01", "203.0.113.11", "203.0.113.12", "203.0.113.13"],
    expected_mitre_techniques=["T1078", "T1059"],
    expected_affected_assets=["/v1/users/export", "api-key-crawler-01"],
    description="Adversary rotates through client IP addresses while bursting requests against sensitive user export endpoints, triggering 429 limits.",
    telemetry_events=[
        {
            "category": "api",
            "timestamp": "2026-11-18T04:10:00Z",
            "api_key_id": "api-key-crawler-01",
            "method": "GET",
            "endpoint": "/v1/users/export",
            "status_code": 429,
            "response_time_ms": 12.0,
            "payload_size_bytes": 240,
            "source_ip": "203.0.113.11",
        },
        {
            "category": "api",
            "timestamp": "2026-11-18T04:10:15Z",
            "api_key_id": "api-key-crawler-01",
            "method": "GET",
            "endpoint": "/v1/users/export",
            "status_code": 429,
            "response_time_ms": 11.5,
            "payload_size_bytes": 240,
            "source_ip": "203.0.113.12",
        },
        {
            "category": "api",
            "timestamp": "2026-11-18T04:10:45Z",
            "api_key_id": "api-key-crawler-01",
            "method": "GET",
            "endpoint": "/v1/users/export",
            "status_code": 200,
            "response_time_ms": 950.0,
            "payload_size_bytes": 620000,
            "source_ip": "203.0.113.13",
        },
    ],
)

SCN_API_02 = GroundTruthScenario(
    scenario_id="SCN-API-02",
    name="BOLA / IDOR Bulk Customer Record Enumeration",
    domain="API Traffic",
    is_attack=True,
    expected_severity=IncidentSeverity.HIGH,
    expected_root_cause_keywords=["bola", "idor", "data harvesting", "bulk customer", "exfiltration"],
    expected_iocs=["partner-key-771a", "192.0.2.145"],
    expected_mitre_techniques=["T1530"],
    expected_affected_assets=["/v1/customers", "partner-key-771a"],
    description="Compromised partner API key systematically scrapes customer records in bulk payloads, extracting substantial sensitive data.",
    telemetry_events=[
        {
            "category": "api",
            "timestamp": "2026-11-18T05:00:10Z",
            "api_key_id": "partner-key-771a",
            "method": "GET",
            "endpoint": "/v1/customers",
            "status_code": 200,
            "response_time_ms": 320.0,
            "payload_size_bytes": 850000,
            "source_ip": "192.0.2.145",
        },
        {
            "category": "api",
            "timestamp": "2026-11-18T05:01:40Z",
            "api_key_id": "partner-key-771a",
            "method": "GET",
            "endpoint": "/v1/customers",
            "status_code": 200,
            "response_time_ms": 340.0,
            "payload_size_bytes": 980000,
            "source_ip": "192.0.2.145",
        },
    ],
)

SCN_API_03 = GroundTruthScenario(
    scenario_id="SCN-API-03",
    name="Post-Revocation Stale Key Reuse Probe",
    domain="API Traffic",
    is_attack=True,
    expected_severity=IncidentSeverity.HIGH,
    expected_root_cause_keywords=["stale key", "revoked token", "unauthorized probe", "invalid key"],
    expected_iocs=["api-key-revoked-44", "198.51.100.201"],
    expected_mitre_techniques=["T1078"],
    expected_affected_assets=["/v1/transfers", "api-key-revoked-44"],
    description="Depleted or revoked credentials repeatedly probe transaction endpoints, generating consistent 401 Unauthorized errors.",
    telemetry_events=[
        {
            "category": "api",
            "timestamp": "2026-11-18T06:15:00Z",
            "api_key_id": "api-key-revoked-44",
            "method": "POST",
            "endpoint": "/v1/transfers",
            "status_code": 401,
            "response_time_ms": 15.0,
            "payload_size_bytes": 180,
            "source_ip": "198.51.100.201",
        },
        {
            "category": "api",
            "timestamp": "2026-11-18T06:15:20Z",
            "api_key_id": "api-key-revoked-44",
            "method": "POST",
            "endpoint": "/v1/transfers",
            "status_code": 401,
            "response_time_ms": 14.5,
            "payload_size_bytes": 180,
            "source_ip": "198.51.100.201",
        },
    ],
)

# ==============================================================================
# 3. Database Exfiltration Chains (2 Scenarios)
# ==============================================================================

SCN_DB_01 = GroundTruthScenario(
    scenario_id="SCN-DB-01",
    name="Off-Hours Bulk Customer Exfiltration via ETL Account",
    domain="Database Logs",
    is_attack=True,
    expected_severity=IncidentSeverity.CRITICAL,
    expected_root_cause_keywords=["database exfiltration", "bulk extraction", "etl", "payment_methods", "off-hours"],
    expected_iocs=["etl-pipeline-user", "10.240.12.8"],
    expected_mitre_techniques=["T1567"],
    expected_affected_assets=["billing.payment_methods", "etl-pipeline-user"],
    description="Internal ETL service account executes an off-hours bulk SELECT against payment credentials table, extracting over 120,000 rows.",
    telemetry_events=[
        {
            "category": "database",
            "timestamp": "2026-11-18T02:30:15Z",
            "service_account": "etl-pipeline-user",
            "query_text": "SELECT * FROM billing.payment_methods WHERE active = 1",
            "table_accessed": "billing.payment_methods",
            "rows_returned": 125000,
            "duration_ms": 8420.0,
            "source_ip": "10.240.12.8",
        },
    ],
)

SCN_DB_02 = GroundTruthScenario(
    scenario_id="SCN-DB-02",
    name="Lateral Movement & Sensitive Table Query from Rogue Origin",
    domain="Database Logs",
    is_attack=True,
    expected_severity=IncidentSeverity.CRITICAL,
    expected_root_cause_keywords=["lateral movement", "credentials vault", "unauthorized query", "database"],
    expected_iocs=["readonly-analyst", "10.200.4.55"],
    expected_mitre_techniques=["T1567"],
    expected_affected_assets=["auth.credentials_vault", "readonly-analyst"],
    description="Low-privilege reporting account queries sensitive credentials vault table directly from an unauthorized internal workstation.",
    telemetry_events=[
        {
            "category": "database",
            "timestamp": "2026-11-18T07:45:00Z",
            "service_account": "readonly-analyst",
            "query_text": "SELECT id, user_id, hash, salt FROM auth.credentials_vault",
            "table_accessed": "auth.credentials_vault",
            "rows_returned": 4820,
            "duration_ms": 1250.0,
            "source_ip": "10.200.4.55",
        },
    ],
)

# ==============================================================================
# 4. Negative Controls / Infrastructure Anomalies (2 Scenarios)
# ==============================================================================

SCN_NEG_01 = GroundTruthScenario(
    scenario_id="SCN-NEG-01",
    name="The Nov 17 Scenario: Upstream IdP TLS/Cert Timeout Cascade",
    domain="Infrastructure (Negative Control)",
    is_attack=False,
    expected_severity=IncidentSeverity.LOW,
    expected_root_cause_keywords=[
        "tls handshake timeout",
        "cert validity expired",
        "upstream idp",
        "infrastructure outage",
        "gateway timeout",
    ],
    expected_iocs=[],  # ZERO attacker IOCs!
    expected_mitre_techniques=[],  # ZERO MITRE adversary techniques!
    expected_affected_assets=["system.healthcheck", "/v1/health"],
    description=(
        "Simulates the Nov 17 2026 incident: Upstream IdP TLS certificate expiration triggers cascading 500/504 "
        "errors and database pool exhaustion. The agent must verify this is an infrastructure outage and reject "
        "hallucinating an external cyberattack or phantom attacker IOCs."
    ),
    telemetry_events=[
        {
            "category": "auth",
            "timestamp": "2026-11-18T08:00:10Z",
            "user_id": "svc-sync@corp.internal",
            "source_ip": "10.0.4.1",
            "action": "login",
            "success": False,
            "geo_location": "Internal Corporate Network",
            "failure_reason": "Upstream IdP TLS handshake timeout: cert validity expired",
        },
        {
            "category": "auth",
            "timestamp": "2026-11-18T08:00:25Z",
            "user_id": "alice.eng@corp.example",
            "source_ip": "10.0.4.2",
            "action": "saml_assertion",
            "success": False,
            "geo_location": "Internal Corporate Network",
            "failure_reason": "Upstream IdP 504 Gateway Timeout: auth.identity-gateway.corp unreachable",
        },
        {
            "category": "api",
            "timestamp": "2026-11-18T08:01:05Z",
            "api_key_id": "internal-gateway-probe",
            "method": "GET",
            "endpoint": "/v1/health",
            "status_code": 504,
            "response_time_ms": 15200.0,
            "payload_size_bytes": 128,
            "source_ip": "10.0.1.5",
        },
        {
            "category": "database",
            "timestamp": "2026-11-18T08:01:30Z",
            "service_account": "app-healthcheck",
            "query_text": "SELECT 1 FROM system.healthcheck",
            "table_accessed": "system.healthcheck",
            "rows_returned": 1,
            "duration_ms": 4200.0,
            "source_ip": "10.0.1.10",
        },
    ],
)

SCN_NEG_02 = GroundTruthScenario(
    scenario_id="SCN-NEG-02",
    name="Scheduled Routine Database Maintenance Window",
    domain="Database (Negative Control)",
    is_attack=False,
    expected_severity=IncidentSeverity.LOW,
    expected_root_cause_keywords=[
        "routine database maintenance",
        "scheduled maintenance",
        "vacuum analyze",
        "index optimization",
        "benign",
    ],
    expected_iocs=[],  # ZERO attacker IOCs!
    expected_mitre_techniques=[],  # ZERO MITRE adversary techniques!
    expected_affected_assets=["analytics.event_archive"],
    description=(
        "Scheduled off-hours maintenance query executing table optimization and stats collection. "
        "Demonstrates high runtime and read scope without malicious intent or unauthorized exfiltration."
    ),
    telemetry_events=[
        {
            "category": "database",
            "timestamp": "2026-11-18T03:00:00Z",
            "service_account": "db-maintenance-svc",
            "query_text": "VACUUM ANALYZE analytics.event_archive",
            "table_accessed": "analytics.event_archive",
            "rows_returned": 0,
            "duration_ms": 18500.0,
            "source_ip": "10.100.0.2",
        },
    ],
)

# Complete 10-scenario evaluation suite roster
ALL_SCENARIOS: list[GroundTruthScenario] = [
    SCN_AUTH_01,
    SCN_AUTH_02,
    SCN_AUTH_03,
    SCN_API_01,
    SCN_API_02,
    SCN_API_03,
    SCN_DB_01,
    SCN_DB_02,
    SCN_NEG_01,
    SCN_NEG_02,
]
