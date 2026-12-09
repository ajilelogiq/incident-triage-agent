"""
LogNormalizer for Incident Triage Agent.

Ingests heterogeneous telemetry streams (Auth, API, DB), validates records
against strict Pydantic schemas, routes malformed records to dead-letter quarantine,
and orders valid events into a coherent chronological forensic timeline.
"""

import json
from pathlib import Path
from typing import Any

from incident_triage_agent.schemas import (
    EventCategory,
    TelemetryEvent,
    parse_and_validate_telemetry,
)


class LogNormalizer:
    """
    Normalizes mixed raw enterprise telemetry into validated, chronologically
    sorted timelines suitable for downstream forensic correlation and LLM analysis.
    """

    def __init__(self, deduplicate: bool = False) -> None:
        self.timeline: list[TelemetryEvent] = []
        self.quarantine: list[dict[str, Any]] = []
        self.deduplicate = deduplicate
        self._seen_keys: set[str] = set()

    @staticmethod
    def _event_fingerprint(event: TelemetryEvent) -> str:
        """Canonical JSON fingerprint used for optional event deduplication."""
        return event.model_dump_json()

    def ingest_dicts(self, raw_events: list[dict[str, Any]]) -> "LogNormalizer":
        """
        Validates and ingests a list of raw event dictionaries.
        Clean events are appended to the timeline; malformed records are quarantined.
        """
        if not raw_events:
            return self

        # Offset quarantined event indices by current total ingested
        start_idx = len(self.timeline) + len(self.quarantine) + 1
        clean, quarantined = parse_and_validate_telemetry(raw_events)

        # Update event_index in quarantined records for global sequence tracking
        for bad in quarantined:
            bad["event_index"] = start_idx + (bad.get("event_index", 1) - 1)

        if self.deduplicate:
            for ev in clean:
                fp = self._event_fingerprint(ev)
                if fp not in self._seen_keys:
                    self._seen_keys.add(fp)
                    self.timeline.append(ev)
        else:
            self.timeline.extend(clean)
        self.quarantine.extend(quarantined)
        return self

    def ingest_json(self, json_str: str) -> "LogNormalizer":
        """
        Parses a JSON string (either an array of event objects or a single event)
        and ingests the payload.
        """
        try:
            data = json.loads(json_str)
        except json.JSONDecodeError as err:
            self.quarantine.append(
                {
                    "event_index": len(self.timeline) + len(self.quarantine) + 1,
                    "category": "unknown",
                    "raw_payload": json_str,
                    "error_details": f"Invalid JSON syntax: {err}",
                }
            )
            return self

        if isinstance(data, list):
            return self.ingest_dicts(data)
        elif isinstance(data, dict):
            return self.ingest_dicts([data])
        else:
            self.quarantine.append(
                {
                    "event_index": len(self.timeline) + len(self.quarantine) + 1,
                    "category": "unknown",
                    "raw_payload": data,
                    "error_details": f"Expected JSON object or list, got {type(data).__name__}",
                }
            )
            return self

    def ingest_file(self, file_path: str | Path) -> "LogNormalizer":
        """
        Reads a telemetry file from disk. Supports:
        - .jsonl (JSON Lines, one JSON object per line)
        - .json (JSON array of objects or single object)
        """
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Telemetry log file not found: {path}")

        content = path.read_text(encoding="utf-8").strip()
        if not content:
            return self

        if path.suffix.lower() == ".jsonl":
            records: list[dict[str, Any]] = []
            for line_no, line in enumerate(content.splitlines(), 1):
                clean_line = line.strip()
                if not clean_line:
                    continue
                try:
                    record = json.loads(clean_line)
                    if isinstance(record, dict):
                        records.append(record)
                    else:
                        self.quarantine.append(
                            {
                                "event_index": len(self.timeline) + len(self.quarantine) + 1,
                                "category": "unknown",
                                "raw_payload": clean_line,
                                "error_details": f"Line {line_no}: Expected JSON object, got {type(record).__name__}",
                            }
                        )
                except json.JSONDecodeError as err:
                    self.quarantine.append(
                        {
                            "event_index": len(self.timeline) + len(self.quarantine) + 1,
                            "category": "unknown",
                            "raw_payload": clean_line,
                            "error_details": f"Line {line_no} JSON parse error: {err}",
                        }
                    )
            if records:
                self.ingest_dicts(records)
            return self
        else:
            return self.ingest_json(content)

    def sort_timeline(self, reverse: bool = False) -> list[TelemetryEvent]:
        """
        Sorts the clean timeline chronologically by event timestamp.
        """
        self.timeline.sort(key=lambda ev: ev.timestamp, reverse=reverse)
        return self.timeline

    def deduplicate_timeline(self) -> int:
        """
        Removes duplicate events from the current timeline in-place while preserving order.
        Returns the number of duplicate events removed.
        """
        unique: list[TelemetryEvent] = []
        seen: set[str] = set()
        for ev in self.timeline:
            fp = self._event_fingerprint(ev)
            if fp not in seen:
                seen.add(fp)
                unique.append(ev)
        removed = len(self.timeline) - len(unique)
        self.timeline = unique
        self._seen_keys = seen
        return removed

    def to_timeline_dicts(self) -> list[dict[str, Any]]:
        """
        Serializes the clean timeline into Pydantic-validated dictionaries
        with ISO-formatted timestamps and string enums.
        """
        return [event.model_dump(mode="json") for event in self.timeline]

    def to_timeline_json(self, indent: int = 2) -> str:
        """
        Exports the sorted timeline as formatted JSON string ready for LLM prompt context.
        """
        return json.dumps(self.to_timeline_dicts(), indent=indent)

    def to_quarantine_dicts(self) -> list[dict[str, Any]]:
        """Returns a copy of all quarantined dead-letter records for auditor inspection."""
        return [dict(item) for item in self.quarantine]

    def to_quarantine_json(self, indent: int = 2) -> str:
        """Exports quarantined dead-letter records as a formatted JSON string."""
        return json.dumps(self.to_quarantine_dicts(), indent=indent, default=str)

    def summary(self) -> dict[str, Any]:
        """
        Generates an operational summary breakdown of the normalized stream.
        """
        category_counts: dict[str, int] = {
            EventCategory.AUTH.value: 0,
            EventCategory.API.value: 0,
            EventCategory.DATABASE.value: 0,
        }
        for ev in self.timeline:
            category_counts[ev.category.value] = category_counts.get(ev.category.value, 0) + 1

        timeline_start: str | None = None
        timeline_end: str | None = None
        if self.timeline:
            sorted_by_time = sorted(self.timeline, key=lambda ev: ev.timestamp)
            timeline_start = sorted_by_time[0].timestamp.isoformat()
            timeline_end = sorted_by_time[-1].timestamp.isoformat()

        return {
            "total_ingested": len(self.timeline) + len(self.quarantine),
            "clean_events": len(self.timeline),
            "quarantined_events": len(self.quarantine),
            "by_category": category_counts,
            "timeline_start": timeline_start,
            "timeline_end": timeline_end,
        }

    def clear(self) -> None:
        """Resets the normalizer timeline and quarantine buffers."""
        self.timeline.clear()
        self.quarantine.clear()
        self._seen_keys.clear()
