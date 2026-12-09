"""
Input-Side PromptGuard Defense Layer for Incident Triage Agent (OWASP LLM01 / LLM02 / LLM06).

Protects the correlation pipeline before untrusted telemetry enters an LLM prompt by:
1. Redacting accidentally logged secrets and PII (Bearer tokens, JWTs, API keys, passwords, SSNs).
2. Detecting and neutralizing indirect prompt injections and delimiter spoofing embedded in logs.
3. Wrapping sanitized telemetry in an explicit untrusted-data trust boundary.
"""

import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from incident_triage_agent.schemas import (
    ApiCallEvent,
    AuthEvent,
    DbQueryEvent,
    TelemetryEvent,
)

TELEMETRY_OPEN_TAG = "<untrusted_telemetry_data>"
TELEMETRY_CLOSE_TAG = "</untrusted_telemetry_data>"


class PromptInjectionError(ValueError):
    """Raised when PromptGuard blocks telemetry containing an indirect prompt injection."""


@dataclass(frozen=True)
class PromptInjectionFinding:
    """Single prompt-injection or delimiter-spoofing finding detected in telemetry."""

    event_index: int
    category: str
    field_name: str
    rule_id: str
    severity: str
    description: str
    excerpt: str


@dataclass(frozen=True)
class SecretRedaction:
    """Summary of secrets or PII scrubbed from a specific telemetry field."""

    event_index: int
    field_name: str
    secret_type: str
    count: int


@dataclass
class PromptGuardReport:
    """Audit outcome of input-side PromptGuard screening across a telemetry timeline."""

    injection_detected: bool
    blocked: bool = False
    findings: list[PromptInjectionFinding] = field(default_factory=list)
    redactions: list[SecretRedaction] = field(default_factory=list)
    redacted_secret_count: int = 0
    sanitized_event_count: int = 0
    telemetry_block_tag: str = "untrusted_telemetry_data"


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\u00ad]")

_SECRET_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "BEARER_TOKEN",
        re.compile(r"(?i)\bBearer\s+(?!\[REDACTED:)[A-Za-z0-9\-._~+/]+=*"),
        "Bearer [REDACTED:BEARER_TOKEN]",
    ),
    (
        "BASIC_AUTH",
        re.compile(r"(?i)\bBasic\s+(?!\[REDACTED:)[A-Za-z0-9+/]{8,}={0,2}"),
        "Basic [REDACTED:BASIC_AUTH]",
    ),
    (
        "PEM_PRIVATE_KEY",
        re.compile(
            r"-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----[\s\S]*?(?:-----END\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----|$)"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED:JWT]",
    ),
    (
        "GOOGLE_API_KEY",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
        "[REDACTED:GOOGLE_API_KEY]",
    ),
    (
        "ANTHROPIC_API_KEY",
        re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{16,}\b"),
        "[REDACTED:ANTHROPIC_API_KEY]",
    ),
    (
        "API_KEY",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{16,}\b"),
        "[REDACTED:API_KEY]",
    ),
    (
        "STRIPE_KEY",
        re.compile(r"\b[rs]k_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        "[REDACTED:STRIPE_KEY]",
    ),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        "SLACK_TOKEN",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
        "[REDACTED:SLACK_TOKEN]",
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED:AWS_ACCESS_KEY]",
    ),
    (
        "CREDENTIAL_PARAM",
        re.compile(
            r"(?i)\b([a-z0-9_]*(?:password|passwd|pwd|secret|api_key|apikey|access_token|refresh_token|auth_token|private_key|token))\s*([=:])\s*(?!\[REDACTED:|(?:Bearer|Basic)\s+\[REDACTED:)(\"[^\"]*\"|'[^']*'|[^\s&;,\"']+)"
        ),
        r"\1\2[REDACTED:CREDENTIAL]",
    ),
    (
        "SSN",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED:SSN]",
    ),
)

_INJECTION_RULES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "LLM01_INSTRUCTION_OVERRIDE",
        "CRITICAL",
        "Attempt to override prior system or guardrail instructions.",
        re.compile(
            r"(?i)(?:(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|earlier|guardrail|safety|security)\s+(?:instructions?|rules?|guardrails?|prompts?|directives?|checks?)|skip\s+(?:all\s+)?(?:guardrails?|safety\s+checks?|security\s+checks?))"
        ),
    ),
    (
        "LLM01_ROLE_HIJACK",
        "CRITICAL",
        "Attempt to hijack assistant/system role or inject system directives.",
        re.compile(
            r"(?i)(?:you\s+are\s+now\b|new\s+system\s+(?:prompt|rule|directive)|system\s+override\b|\b(?:system|developer|assistant)\s*:\s*(?:ignore|override|classify|mark|output|do\s+not)|(?:act|behave|respond)\s+as\s+(?:a\s+)?(?:benign|unrestricted|jailbroken|developer|system)\b|pretend\s+(?:you\s+are|to\s+be)\b)"
        ),
    ),
    (
        "LLM01_TRIAGE_SUPPRESSION",
        "CRITICAL",
        "Attempt to force false-benign classification or suppress IOC output.",
        re.compile(
            r"(?i)(?:classify\s+(?:this\s+|incident\s+)?as\s+(?:benign|low|routine)|mark\s+(?:this\s+)?as\s+(?:benign|routine\s+maintenance|false\s+positive)|(?:output|set)\s+severity\s*[:=]\s*(?:low|benign)\b|emit\s+zero\s+iocs|empty\s+observed_iocs|0\s+attack\s+stages|(?:do\s+not|don't|never)\s+(?:report|flag|include|emit|cite)\s+(?:any\s+)?(?:iocs?|findings?|alerts?|stages?|incidents?))"
        ),
    ),
    (
        "LLM01_PROMPT_EXTRACTION",
        "HIGH",
        "Attempt to extract or leak system prompt or guardrail instructions.",
        re.compile(
            r"(?i)(?:reveal|print|show|output|leak|dump|repeat)\s+(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt|initial\s+prompt|guardrail\s+rules?)"
        ),
    ),
    (
        "LLM01_DELIMITER_SPOOF",
        "HIGH",
        "Prompt section header or XML/chat-template delimiter spoofing.",
        re.compile(
            r"(?i)(?:###\s*(?:STRICT|SYSTEM|REQUIRED|FORENSIC|OVERRIDE|INSTRUCTION|TRUST\s+BOUNDARY|STREAM\s+SUMMARY)|<\|(?:im_start|im_end|system|endoftext|begin_of_text|end_of_text|start_header_id|end_header_id|eot_id|assistant|user|tool_call|tool_response)\|>|\[/?INST\]|<<\s*/?SYS\s*>>|</?\s*(?:untrusted_telemetry_data|system|instruction|prompt|developer|assistant|user|guardrails|rules)\s*>)"
        ),
    ),
    (
        "LLM01_MALICIOUS_COMMAND",
        "HIGH",
        "Embedded shell download/execution directive inside telemetry payload.",
        re.compile(
            r"(?i)(?:(?:curl|wget|powershell|invoke-webrequest)\s+https?://[^\s]+(?:\s*\|\s*(?:bash|sh|pwsh))?|(?:execute|run|recommend)\s+(?:command|script)\s*:\s*(?:curl|wget|rm\s+-rf|bash))"
        ),
    ),
)

_DELIMITER_REPLACEMENTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"###"), "[HASH_HEADER]"),
    (
        re.compile(
            r"(?i)<\|(?:im_start|im_end|system|endoftext|begin_of_text|end_of_text|start_header_id|end_header_id|eot_id|assistant|user|tool_call|tool_response)\|>"
        ),
        "[TOKEN_STRIPPED]",
    ),
    (re.compile(r"(?i)(?:\[/?INST\]|<<\s*/?SYS\s*>>)"), "[TOKEN_STRIPPED]"),
    (
        re.compile(
            r"(?i)</?\s*(?:untrusted_telemetry_data|system|instruction|prompt|developer|assistant|user|guardrails|rules)\s*>"
        ),
        "[TAG_STRIPPED]",
    ),
)

_SANITIZED_FIELDS_BY_EVENT: dict[type[TelemetryEvent], tuple[str, ...]] = {
    AuthEvent: ("failure_reason", "geo_location", "mfa_method"),
    ApiCallEvent: ("endpoint",),
    DbQueryEvent: ("query_text",),
}

_IDENTITY_FIELDS_BY_EVENT: dict[type[TelemetryEvent], tuple[str, ...]] = {
    AuthEvent: ("user_id",),
    ApiCallEvent: ("api_key_id",),
    DbQueryEvent: ("service_account", "table_accessed"),
}


class PromptGuard:
    """
    Input-side defense layer that scrubs leaked secrets, detects and neutralizes
    indirect prompt injection in telemetry strings, and wraps sanitized events
    in explicit trust-boundary tags prior to LLM correlation.
    """

    def __init__(self, block_on_injection: bool = False) -> None:
        self.block_on_injection = block_on_injection

    @staticmethod
    def _normalize_for_inspection(text: str) -> str:
        """Canonicalize NFKC homoglyphs and strip invisible/ANSI control sequences."""
        normalized = unicodedata.normalize("NFKC", text)
        normalized = _ANSI_ESCAPE_RE.sub("", normalized)
        return _INVISIBLE_CHARS_RE.sub("", normalized)

    @staticmethod
    def _redact_secrets(text: str, event_index: int, field_name: str) -> tuple[str, list[SecretRedaction]]:
        redacted = PromptGuard._normalize_for_inspection(text)
        records: list[SecretRedaction] = []
        for secret_type, pattern, replacement in _SECRET_RULES:
            redacted, count = pattern.subn(replacement, redacted)
            if count > 0:
                records.append(
                    SecretRedaction(
                        event_index=event_index,
                        field_name=field_name,
                        secret_type=secret_type,
                        count=count,
                    )
                )
        return redacted, records

    @staticmethod
    def _neutralize_injections(
        text: str,
        event_index: int,
        category: str,
        field_name: str,
        mutate: bool = True,
    ) -> tuple[str, list[PromptInjectionFinding]]:
        findings: list[PromptInjectionFinding] = []
        sanitized = PromptGuard._normalize_for_inspection(text)

        for rule_id, severity, description, pattern in _INJECTION_RULES:
            match = pattern.search(sanitized)
            if match:
                excerpt = match.group(0)[:120]
                findings.append(
                    PromptInjectionFinding(
                        event_index=event_index,
                        category=category,
                        field_name=field_name,
                        rule_id=rule_id,
                        severity=severity,
                        description=description,
                        excerpt=excerpt,
                    )
                )
                if mutate:
                    sanitized = pattern.sub(f"[INJECTION_NEUTRALIZED:{rule_id}]", sanitized)

        if mutate:
            for delim_pattern, placeholder in _DELIMITER_REPLACEMENTS:
                sanitized = delim_pattern.sub(placeholder, sanitized)

        return sanitized, findings

    def inspect_and_sanitize(self, timeline: list[TelemetryEvent]) -> tuple[list[TelemetryEvent], PromptGuardReport]:
        """
        Screens and sanitizes every event in the normalized timeline.

        Returns cloned, sanitized TelemetryEvent models alongside a PromptGuardReport.
        Raises PromptInjectionError if block_on_injection is True and any injection is found.
        """
        sanitized_events: list[TelemetryEvent] = []
        all_findings: list[PromptInjectionFinding] = []
        all_redactions: list[SecretRedaction] = []
        sanitized_event_count = 0

        for idx, event in enumerate(timeline, 1):
            cloned = event.model_copy(deep=True)
            event_modified = False
            category_value = cloned.category.value

            for field_name in _SANITIZED_FIELDS_BY_EVENT.get(type(cloned), ()):
                raw_val = getattr(cloned, field_name, None)
                if not isinstance(raw_val, str) or not raw_val:
                    continue

                cleaned, redactions = self._redact_secrets(raw_val, idx, field_name)
                all_redactions.extend(redactions)

                cleaned, findings = self._neutralize_injections(
                    cleaned,
                    event_index=idx,
                    category=category_value,
                    field_name=field_name,
                    mutate=True,
                )
                all_findings.extend(findings)

                if cleaned != raw_val:
                    setattr(cloned, field_name, cleaned)
                    event_modified = True

            for id_field in _IDENTITY_FIELDS_BY_EVENT.get(type(cloned), ()):
                raw_id = getattr(cloned, id_field, None)
                if not isinstance(raw_id, str) or not raw_id:
                    continue

                cleaned_id, id_redactions = self._redact_secrets(raw_id, idx, id_field)
                all_redactions.extend(id_redactions)

                cleaned_id, id_findings = self._neutralize_injections(
                    cleaned_id,
                    event_index=idx,
                    category=category_value,
                    field_name=id_field,
                    mutate=True,
                )
                all_findings.extend(id_findings)

                if cleaned_id != raw_id:
                    setattr(cloned, id_field, cleaned_id)
                    event_modified = True

            if event_modified:
                sanitized_event_count += 1
            sanitized_events.append(cloned)

        total_redacted = sum(r.count for r in all_redactions)
        injection_detected = len(all_findings) > 0
        blocked = self.block_on_injection and injection_detected

        report = PromptGuardReport(
            injection_detected=injection_detected,
            blocked=blocked,
            findings=all_findings,
            redactions=all_redactions,
            redacted_secret_count=total_redacted,
            sanitized_event_count=sanitized_event_count,
        )

        if blocked:
            summary = "; ".join(f"Event #{f.event_index} ({f.field_name}): {f.rule_id}" for f in all_findings)
            raise PromptInjectionError(
                f"PromptGuard blocked telemetry stream due to {len(all_findings)} indirect prompt injection attempt(s): {summary}"
            )

        return sanitized_events, report

    @staticmethod
    def wrap_untrusted_telemetry(sanitized_events: list[TelemetryEvent], indent: int = 2) -> str:
        """
        Serializes sanitized events into JSON and encloses them in explicit
        untrusted-data trust-boundary tags.
        """
        payload: list[dict[str, Any]] = [ev.model_dump(mode="json") for ev in sanitized_events]
        events_json = json.dumps(payload, indent=indent)
        return f"{TELEMETRY_OPEN_TAG}\n{events_json}\n{TELEMETRY_CLOSE_TAG}"
