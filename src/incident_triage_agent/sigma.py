"""
Sigma Detection Rules Engine & Purple-Team Brief Alignment for Incident Triage Agent.

Authors and evaluates portable Sigma YAML detection rules against normalized
multi-source telemetry events (AuthEvent, ApiCallEvent, DbQueryEvent) and verifies
Purple-Team alignment against correlated IncidentBrief outputs.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from incident_triage_agent.models import IncidentBrief
from incident_triage_agent.schemas import ApiCallEvent, AuthEvent, DbQueryEvent, TelemetryEvent

DEFAULT_RULES_DIR = Path(__file__).resolve().parents[2] / "rules"


class SigmaParseError(ValueError):
    """Raised when a Sigma YAML rule cannot be parsed or fails schema validation."""


class SigmaLogSource(BaseModel):
    """Target telemetry logsource declared by a Sigma rule."""

    category: str | None = Field(default=None, description="Normalized event category (auth, api, database)")
    product: str | None = Field(default=None, description="Source product (e.g., idp, api_gateway, sql)")
    service: str | None = Field(default=None, description="Specific service stream (e.g., sso_mfa, rest)")


class SigmaRule(BaseModel):
    """Validated portable Sigma detection rule."""

    title: str = Field(min_length=1, description="Human-readable Sigma rule title")
    id: str = Field(min_length=1, description="Stable UUID identifier for the rule")
    status: str = Field(default="experimental", description="Rule maturity status")
    description: str = Field(default="", description="Detection intent and threat context")
    author: str = Field(default="", description="Rule author")
    date: str = Field(default="", description="Authoring date (YYYY-MM-DD)")
    references: list[str] = Field(default_factory=list, description="External reference URLs")
    tags: list[str] = Field(default_factory=list, description="MITRE ATT&CK and taxonomy tags")
    logsource: SigmaLogSource = Field(description="Logsource filter")
    detection: dict[str, Any] = Field(description="Selection blocks and boolean condition")
    falsepositives: list[str] = Field(default_factory=list, description="Known benign false-positive sources")
    level: str = Field(default="medium", description="Alert severity level (low, medium, high, critical)")

    @property
    def mitre_techniques(self) -> list[str]:
        """Extracts normalized uppercase MITRE ATT&CK technique IDs (e.g., T1110, T1110.003)."""
        techniques: list[str] = []
        for tag in self.tags:
            lowered = tag.strip().lower()
            if lowered.startswith("attack.t"):
                tech_id = lowered.removeprefix("attack.").upper()
                if tech_id not in techniques:
                    techniques.append(tech_id)
        return techniques


class SigmaRuleMatch(BaseModel):
    """Detection hit record for a single Sigma rule against a telemetry timeline."""

    rule_id: str
    rule_title: str
    level: str
    mitre_techniques: list[str] = Field(default_factory=list)
    matched_event_indices: list[int] = Field(default_factory=list)
    matched_iocs: list[str] = Field(default_factory=list)
    matched_assets: list[str] = Field(default_factory=list)
    summary: str = ""


class SigmaBriefAlignment(BaseModel):
    """Purple-Team verification mapping Sigma rule detections to an IncidentBrief."""

    brief_incident_id: str
    sigma_techniques: list[str] = Field(default_factory=list)
    brief_techniques: list[str] = Field(default_factory=list)
    aligned_techniques: list[str] = Field(default_factory=list)
    ioc_overlap: list[str] = Field(default_factory=list)
    asset_overlap: list[str] = Field(default_factory=list)
    aligned: bool = False


class SigmaScanReport(BaseModel):
    """Aggregate Sigma rule scan summary across a telemetry stream."""

    rules_loaded: int
    rules_triggered: int
    total_hits: int
    matches: list[SigmaRuleMatch] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    brief_alignment: SigmaBriefAlignment | None = None

    def render_markdown(self) -> str:
        """Renders an executive Markdown report of Sigma rule hits and Purple-Team brief alignment."""
        lines: list[str] = [
            "# Sigma Detection & Purple-Team Verification Report",
            "",
            f"- **Rules Loaded:** {self.rules_loaded}",
            f"- **Rules Triggered:** {self.rules_triggered}",
            f"- **Total Telemetry Hits:** {self.total_hits}",
            f"- **MITRE ATT&CK Techniques:** {', '.join(self.mitre_techniques) if self.mitre_techniques else 'None'}",
            "",
            "## Rule Detections",
            "",
            "| Rule | Level | Hits | MITRE ATT&CK | Summary |",
            "|---|---|---|---|---|",
        ]
        if not self.matches:
            lines.append("| *(none)* | — | 0 | — | No Sigma rules triggered on telemetry stream. |")
        else:
            for m in self.matches:
                mitre_str = ", ".join(m.mitre_techniques) if m.mitre_techniques else "—"
                lines.append(
                    f"| `{m.rule_title}` | `{m.level}` | {len(m.matched_event_indices)} | {mitre_str} | {m.summary} |"
                )

        if self.brief_alignment is not None:
            a = self.brief_alignment
            status_label = "VERIFIED" if a.aligned else "GAP_DETECTED"
            lines.extend(
                [
                    "",
                    "## Purple-Team IncidentBrief Alignment",
                    "",
                    f"- **Incident Brief:** `{a.brief_incident_id}`",
                    f"- **Alignment Status:** **{status_label}**",
                    f"- **Sigma Techniques:** {', '.join(a.sigma_techniques) or 'None'}",
                    f"- **Brief Techniques:** {', '.join(a.brief_techniques) or 'None'}",
                    f"- **Aligned Techniques:** {', '.join(a.aligned_techniques) or 'None'}",
                    f"- **Verified IOC Overlap:** {', '.join(a.ioc_overlap) or 'None'}",
                    f"- **Verified Asset Overlap:** {', '.join(a.asset_overlap) or 'None'}",
                ]
            )
        return "\n".join(lines)


# ==============================================================================
# Deterministic Zero-Dependency Sigma YAML Parser
# ==============================================================================


def _parse_scalar(raw: str) -> Any:
    """Converts a YAML scalar string into a typed Python primitive."""
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    lowered = val.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in ("null", "~"):
        return None
    try:
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        pass
    return val


def _strip_inline_comment(line: str) -> str:
    """Strips unquoted YAML '#' comments while preserving quoted '#' characters."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _preprocess_yaml_lines(text: str) -> list[tuple[int, str]]:
    """Returns non-empty (indent, stripped_content) tuples from YAML text."""
    processed: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_inline_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        stripped = cleaned.lstrip(" ")
        if stripped in ("---", "..."):
            continue
        indent = len(cleaned) - len(stripped)
        processed.append((indent, stripped))
    return processed


def _parse_yaml_block(lines: list[tuple[int, str]], index: int, base_indent: int) -> tuple[Any, int]:
    """Recursively parses a YAML mapping or sequence block starting at `index`."""
    if index >= len(lines):
        return {}, index

    _, first_content = lines[index]
    if first_content.startswith("- "):
        items: list[Any] = []
        while index < len(lines):
            indent, content = lines[index]
            if indent < base_indent or not content.startswith("- "):
                break
            item_text = content[2:].strip()
            items.append(_parse_scalar(item_text))
            index += 1
        return items, index

    mapping: dict[str, Any] = {}
    while index < len(lines):
        indent, content = lines[index]
        if indent < base_indent:
            break
        if indent > base_indent:
            raise SigmaParseError(f"Unexpected indentation near: {content}")
        if ":" not in content:
            raise SigmaParseError(f"Expected key:value mapping near: {content}")
        key, _, rest = content.partition(":")
        key = key.strip()
        rest = rest.strip()
        index += 1
        if rest:
            mapping[key] = _parse_scalar(rest)
        else:
            if index < len(lines) and lines[index][0] > base_indent:
                child_indent = lines[index][0]
                child_val, index = _parse_yaml_block(lines, index, child_indent)
                mapping[key] = child_val
            else:
                mapping[key] = None
    return mapping, index


def parse_sigma_yaml(text: str) -> SigmaRule:
    """Parses a portable Sigma YAML string into a validated SigmaRule model."""
    lines = _preprocess_yaml_lines(text)
    if not lines:
        raise SigmaParseError("Empty Sigma YAML document.")
    parsed, _ = _parse_yaml_block(lines, 0, lines[0][0])
    if not isinstance(parsed, dict):
        raise SigmaParseError("Sigma rule root must be a YAML mapping.")
    try:
        return SigmaRule.model_validate(parsed)
    except Exception as exc:
        raise SigmaParseError(f"Invalid Sigma rule schema: {exc}") from exc


def load_sigma_rules(rules_dir: Path | None = None) -> list[SigmaRule]:
    """Loads and validates all `.yml` / `.yaml` Sigma rules from `rules_dir`."""
    target_dir = rules_dir or DEFAULT_RULES_DIR
    if not target_dir.exists() or not target_dir.is_dir():
        raise FileNotFoundError(f"Sigma rules directory not found: {target_dir}")
    rule_files = sorted([*target_dir.glob("*.yml"), *target_dir.glob("*.yaml")])
    if not rule_files:
        raise SigmaParseError(f"No Sigma YAML rule files found in {target_dir}")
    return [parse_sigma_yaml(path.read_text(encoding="utf-8")) for path in rule_files]


# ==============================================================================
# Sigma Rule Evaluation & IncidentBrief Alignment Engine
# ==============================================================================


def _event_to_dict(event: TelemetryEvent) -> dict[str, Any]:
    """Converts a typed TelemetryEvent into a flat dict for Sigma field matching."""
    data = event.model_dump()
    data["category"] = event.category.value
    if isinstance(event, AuthEvent):
        data["action"] = event.action.value
    elif isinstance(event, ApiCallEvent):
        data["method"] = event.method.value
    return data


def _extract_event_iocs_and_assets(event: TelemetryEvent) -> tuple[list[str], list[str]]:
    """Extracts verifiable IOCs and affected assets from a matched TelemetryEvent."""
    if isinstance(event, AuthEvent):
        return [event.source_ip, event.user_id], [event.user_id]
    if isinstance(event, ApiCallEvent):
        return [event.source_ip, event.api_key_id], [event.endpoint, event.api_key_id]
    if isinstance(event, DbQueryEvent):
        return [event.service_account, event.source_ip], [event.table_accessed, event.service_account]
    return [], []


def _match_single_value(actual: Any, expected: Any, modifier: str | None) -> bool:
    """Evaluates a single Sigma field predicate with optional modifier."""
    if actual is None:
        return False

    if modifier in ("gte", "gt", "lte", "lt"):
        try:
            a_num = float(actual)
            e_num = float(expected)
        except (TypeError, ValueError):
            return False
        if modifier == "gte":
            return a_num >= e_num
        if modifier == "gt":
            return a_num > e_num
        if modifier == "lte":
            return a_num <= e_num
        return a_num < e_num

    if isinstance(expected, bool) or isinstance(actual, bool):
        return bool(actual) is bool(expected)

    actual_str = str(actual).lower()
    expected_str = str(expected).lower()
    if modifier == "contains":
        return expected_str in actual_str
    if modifier == "startswith":
        return actual_str.startswith(expected_str)
    if modifier == "endswith":
        return actual_str.endswith(expected_str)
    return actual_str == expected_str


def _match_selection(event_dict: dict[str, Any], selection: dict[str, Any]) -> bool:
    """Returns True when all field predicates in a Sigma selection block match the event."""
    for field_spec, expected in selection.items():
        field_name, _, modifier = field_spec.partition("|")
        mod = modifier or None
        actual = event_dict.get(field_name)
        if isinstance(expected, list):
            if not any(_match_single_value(actual, item, mod) for item in expected):
                return False
        else:
            if not _match_single_value(actual, expected, mod):
                return False
    return True


def _evaluate_condition(condition: str, selection_results: dict[str, bool]) -> bool:
    """Evaluates common Sigma detection condition expressions."""
    cond = condition.strip()
    if cond in selection_results:
        return selection_results[cond]
    if cond.startswith("1 of "):
        pattern = cond.removeprefix("1 of ").strip()
        prefix = pattern.removesuffix("*")
        matched = [val for name, val in selection_results.items() if name.startswith(prefix)]
        return any(matched)
    if cond.startswith("all of "):
        pattern = cond.removeprefix("all of ").strip()
        prefix = pattern.removesuffix("*")
        matched = [val for name, val in selection_results.items() if name.startswith(prefix)]
        return bool(matched) and all(matched)
    if " or " in cond:
        parts = [p.strip() for p in cond.split(" or ")]
        return any(_evaluate_condition(p, selection_results) for p in parts)
    if " and " in cond:
        parts = [p.strip() for p in cond.split(" and ")]
        return all(_evaluate_condition(p, selection_results) for p in parts)
    raise SigmaParseError(f"Unsupported Sigma condition expression: {condition}")


def _techniques_match(sigma_tech: str, brief_tech: str) -> bool:
    """Matches exact MITRE technique IDs or parent-to-subtechnique pairs (e.g., T1110 <-> T1110.003)."""
    s_norm = sigma_tech.strip().upper()
    b_norm = brief_tech.strip().upper()
    if s_norm == b_norm:
        return True
    s_parent = s_norm.split(".")[0]
    b_parent = b_norm.split(".")[0]
    return s_parent == b_parent


class SigmaEngine:
    """Loads portable Sigma YAML rules, evaluates telemetry streams, and verifies IncidentBrief alignment."""

    def __init__(self, rules: list[SigmaRule] | None = None, rules_dir: Path | None = None) -> None:
        self.rules = rules if rules is not None else load_sigma_rules(rules_dir)

    def evaluate_events(self, events: list[TelemetryEvent]) -> SigmaScanReport:
        """Evaluates all loaded Sigma rules against a normalized telemetry timeline."""
        matches: list[SigmaRuleMatch] = []
        all_techniques: list[str] = []
        total_hits = 0

        for rule in self.rules:
            condition = str(rule.detection.get("condition", "selection"))
            selections = {
                key: val for key, val in rule.detection.items() if key != "condition" and isinstance(val, dict)
            }
            hit_indices: list[int] = []
            hit_iocs: list[str] = []
            hit_assets: list[str] = []

            for idx, event in enumerate(events):
                if rule.logsource.category and event.category.value != rule.logsource.category:
                    continue
                event_dict = _event_to_dict(event)
                sel_results = {name: _match_selection(event_dict, block) for name, block in selections.items()}
                if _evaluate_condition(condition, sel_results):
                    hit_indices.append(idx)
                    ev_iocs, ev_assets = _extract_event_iocs_and_assets(event)
                    for ioc in ev_iocs:
                        if ioc not in hit_iocs:
                            hit_iocs.append(ioc)
                    for asset in ev_assets:
                        if asset not in hit_assets:
                            hit_assets.append(asset)

            if hit_indices:
                total_hits += len(hit_indices)
                for tech in rule.mitre_techniques:
                    if tech not in all_techniques:
                        all_techniques.append(tech)
                matches.append(
                    SigmaRuleMatch(
                        rule_id=rule.id,
                        rule_title=rule.title,
                        level=rule.level,
                        mitre_techniques=rule.mitre_techniques,
                        matched_event_indices=hit_indices,
                        matched_iocs=hit_iocs,
                        matched_assets=hit_assets,
                        summary=f"Matched {len(hit_indices)} event(s); IOCs={', '.join(hit_iocs)}",
                    )
                )

        return SigmaScanReport(
            rules_loaded=len(self.rules),
            rules_triggered=len(matches),
            total_hits=total_hits,
            matches=matches,
            mitre_techniques=all_techniques,
        )

    @staticmethod
    def map_to_incident_brief(report: SigmaScanReport, brief: IncidentBrief) -> SigmaBriefAlignment:
        """
        Cross-checks Sigma rule hits against a correlated IncidentBrief for Purple-Team
        coverage verification (MITRE ATT&CK techniques, IOCs, and affected assets).
        """
        brief_techniques: list[str] = []
        for stage in brief.attack_timeline:
            if stage.mitre and stage.mitre.technique_id not in brief_techniques:
                brief_techniques.append(stage.mitre.technique_id)

        sigma_iocs = {ioc for m in report.matches for ioc in m.matched_iocs}
        sigma_assets = {asset for m in report.matches for asset in m.matched_assets}

        aligned_techniques: list[str] = []
        for b_tech in brief_techniques:
            if any(_techniques_match(s_tech, b_tech) for s_tech in report.mitre_techniques):
                if b_tech not in aligned_techniques:
                    aligned_techniques.append(b_tech)

        ioc_overlap = sorted(sigma_iocs & set(brief.observed_iocs))
        asset_overlap = sorted(sigma_assets & set(brief.affected_assets))

        aligned = bool(report.rules_triggered > 0 and aligned_techniques and ioc_overlap)
        alignment = SigmaBriefAlignment(
            brief_incident_id=brief.incident_id,
            sigma_techniques=report.mitre_techniques,
            brief_techniques=brief_techniques,
            aligned_techniques=aligned_techniques,
            ioc_overlap=ioc_overlap,
            asset_overlap=asset_overlap,
            aligned=aligned,
        )
        report.brief_alignment = alignment
        return alignment
