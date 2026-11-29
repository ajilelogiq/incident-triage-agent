# Incident Triage Agent — Milestone 1 Study Guide & Knowledge Base

> **Study Lab Source Note:** Curated reference document authored for Google NotebookLM ingest, technical interview preparation, and architectural defense for the **Agentic Incident Triage Engine** (`incident-triage-agent`).

---

## 1. Executive Summary & Plain-English Overview

### In Plain English
> *"Imagine three different alarm systems in a school: one watches who swipes their badge at the front door, one watches what library books kids check out, and one watches who opens the filing cabinet in the principal's office. Normally, all three alarms write down warnings on different-colored sticky notes, napkins, and torn paper, and dump them into a big cardboard box out of order, with a few scribbles that nobody can read.*  
>  
> *`LogNormalizer` is the organized detective clerk. He picks up each note, throws the unreadable scribbles into a quarantine box so someone can inspect them later, rewrites all the good notes onto clean, identical white cards, and pins them onto a bulletin board in the exact minute-by-minute order they actually happened. That way, the lead detective can walk up and see the real story without getting confused."*

### What It Does in Production SecOps
In modern Detection Engineering and Security Operations Centers (SOCs), telemetry arrives from fragmented, disconnected systems:
1. **Identity & Access Management (IAM / SSO):** Okta, Ping Identity, Azure AD (SAML assertions, OAuth token grants/revocations, MFA challenges).
2. **API Gateways:** Cloudflare, AWS API Gateway, Kong (REST API routes, HTTP response codes, payload sizes, rate-limit bursts).
3. **Database Telemetry:** PostgreSQL, MySQL, Snowflake, Databricks audit logs (SQL queries, affected tables, row counts, query duration).

`LogNormalizer` is the **deterministic ingestion gatekeeper**. It validates raw telemetry against strict Pydantic schemas, isolates malformed records to dead-letter quarantine without halting the system, orders valid events into a strict chronological timeline, and exports normalized JSON ready for agentic LLM correlation.

---

## 2. Technical Deep Dive: The Attack Timeline & The Danger of Hallucination

### The Question: *"If an LLM hallucinates an attack sequence, is that bad? Wouldn't it just trigger defensive actions sooner?"*

**The Direct Answer:** No. In security engineering, an LLM hallucinating the attack sequence is **dangerous, costly, and counterproductive**. Here is why:

```
Actual Sequence (Ground Truth):
14:15 MFA Denied (São Paulo) ➔ 14:19 OAuth Mint (Dallas) ➔ 14:20 API Spike ➔ 14:24 DB Exfiltration

Hallucinated Sequence (Scrambled Input):
14:24 DB Exfiltration ➔ 14:20 API Spike ➔ 14:15 MFA Denied ➔ 14:19 OAuth Mint
```

#### 1. False Root Cause & The "Ghost Zero-Day" Trap
If the AI reads the database exfiltration *before* the attacker authenticated, it will deduce:
> *"The attacker accessed the database without authenticating. We have an unauthenticated SQL injection or a zero-day internal network leak!"*

**The Operational Consequence:** The security engineering team burns 48 hours auditing database network isolation and hunting a nonexistent zero-day, while **completely ignoring the real compromised credential** (`svc-admin@corp.example`). Meanwhile, the attacker still holds the valid OAuth token and continues stealing data.

#### 2. Alert Fatigue & Discrediting the Automation (The "Cry Wolf" Problem)
Automated incident response tools that fire "defensive actions first" without accurate evidence get **permanently disabled by infrastructure teams**. 
- If an automated agent revokes an executive's credentials or isolates a production database cluster based on a scrambled timeline, it causes a multi-million-dollar operational outage.
- In enterprise escalations, precision matters as much as speed. If your triage agent cries wolf twice, management turns it off.

#### 3. Inadmissibility in Legal, Regulatory & Insurance Audits
Forensic Incident Briefs are legal instruments:
- **SEC 4-Day Cyber Disclosure Rules:** Requires accurate timeline disclosure of material impact.
- **GDPR 72-Hour Breach Notification:** Requires proof of when customer PII was actually touched.
- **Cyber Insurance Audits:** Insurers deny claims if incident timelines are proven inaccurate.
In computer forensics, timestamp integrity is non-negotiable.

---

## 3. The 3 Architectural Pillars of Milestone 1

### Pillar 1: The "Conveyor Belt" Dead-Letter Quarantine Queue
- **The Anti-Pattern:** Naive scripts either use `try...except: pass` (which silently swallows logs and drops critical evidence, violating security compliance) or crash on `ValidationError` (allowing an attacker to trigger a Denial-of-Service on your logging engine by sending one malformed packet).
- **Our Implementation:** In `parse_and_validate_telemetry()` and `LogNormalizer`:
  - When a log fails schema validation or JSON decoding, it is routed to `self.quarantine`.
  - It records the sequential event index, originating category, raw payload, and exact validation traceback.
  - The conveyor belt keeps rolling: malformed Event #2 does not stop valid Events #3, #4, and #5 from being triaged.

### Pillar 2: Runtime Contract Enforcement via Pydantic v2
- **Why Not Standard Python Dictionaries?** Python dictionaries do not validate data types. If an API status code arrives as `"five-hundred"` or `null`, vanilla Python allows it through until an integer comparison crashes downstream.
- **Schema Contracts:**
  - `AuthEvent`: Validates ISO timestamps into UTC `datetime`, enforces `AuthAction` enums (`LOGIN`, `SAML_ASSERTION`, `OAUTH_TOKEN_GRANT`, `MFA_CHALLENGE`), and validates boolean success flags.
  - `ApiCallEvent`: Enforces `HttpMethod` enums (`GET`, `POST`, `PUT`, `DELETE`), integer status codes (`200`, `429`), and float latency metrics.
  - `DbQueryEvent`: Requires `service_account`, SQL query strings, table targets, and integer row counts.

### Pillar 3: Deterministic Sorting vs. Probabilistic LLM Ordering
- **The Core Rule:** *Do in deterministic code what code does best; reserve the LLM for what only intelligence can do.*
- Asking an LLM to chronologically sort 100 out-of-order logs consumes thousands of unnecessary context tokens, increases inference latency, and introduces probabilistic sorting errors.
- `LogNormalizer.sort_timeline()` uses Python's native Timsort ($O(n \log n)$) to sort events chronologically before prompt injection. When the LLM receives the timeline in Milestone 2, it only has to read top-to-bottom like a forensic investigator.

---

## 4. Code Architecture & Component Breakdown

### Project Structure (`incident-triage-agent/`)
```
incident-triage-agent/
├── pyproject.toml              # Project metadata & dependencies (Pydantic >=2.10.0, pytest >=9.2.0)
├── README.md                   # Public architectural overview & plain-English pitch
├── src/
│   └── incident_triage_agent/
│       ├── __init__.py         # Package root & CLI demo entry point (uv run incident-triage-agent)
│       ├── schemas.py          # Pydantic v2 telemetry models & parse_and_validate_telemetry()
│       └── normalizer.py       # LogNormalizer class with multi-source ingestion & quarantine
└── tests/
    ├── __init__.py
    ├── test_schemas.py         # Unit tests for schema enforcement & negative rejection
    └── test_normalizer.py      # Unit tests for ingestion, sorting, serialization & quarantine
```

### Component Details

#### 1. Ingestion Engine (`normalizer.py`)
- `ingest_dicts(list[dict])`: Direct Python dictionary ingestion.
- `ingest_json(str)`: Ingests raw JSON strings (array or single object). Captures syntax errors to quarantine.
- `ingest_file(path)`: Automatically detects file extension:
  - `.json`: Full JSON array parsing.
  - `.jsonl`: Streaming JSON Lines parsing; handles empty lines and isolates corrupted lines individually.

#### 2. Timeline & Export Engine (`normalizer.py`)
- `sort_timeline(reverse=False)`: In-place chronological sort by UTC timestamp.
- `to_timeline_dicts()`: Exports Pydantic-validated dictionaries with ISO-formatted timestamp strings.
- `to_timeline_json(indent=2)`: Formatted JSON string ready for LLM prompt context.
- `summary()`: Operational breakdown (total ingested, clean count, quarantined count, category breakdown, timeline start/end span).

---

## 5. Verification & Test Suite Summary

### Test Execution Proof
Executed via `uv run pytest -v` (19 passing tests in 0.72s):

| Test Suite | Test Function | Purpose / Validation Checked |
|---|---|---|
| `test_schemas.py` | `test_valid_auth_event` | Verifies UTC timestamp parsing, enum values, and defaults. |
| `test_schemas.py` | `test_invalid_auth_timestamp_raises` | Proves negative validation rejection on non-ISO timestamps. |
| `test_schemas.py` | `test_invalid_auth_action_raises` | Proves rejection of unauthorized auth action strings. |
| `test_schemas.py` | `test_valid_api_call_event` | Verifies API telemetry parsing and status code typing. |
| `test_schemas.py` | `test_invalid_http_method_raises` | Proves negative validation rejection on illegal HTTP methods. |
| `test_schemas.py` | `test_valid_db_query_event` | Verifies database telemetry ingestion and row count typing. |
| `test_schemas.py` | `test_missing_required_fields_raises` | Proves rejection when critical fields (`service_account`) are missing. |
| `test_schemas.py` | `test_parse_and_validate_telemetry_resilience` | Proves dead-letter quarantine isolates bad records while clean records pass. |
| `test_normalizer.py` | `test_ingest_dicts` | Verifies dictionary stream ingestion. |
| `test_normalizer.py` | `test_ingest_json_array` | Verifies JSON string array ingestion. |
| `test_normalizer.py` | `test_ingest_json_single_object` | Verifies single JSON object ingestion. |
| `test_normalizer.py` | `test_ingest_json_syntax_error_quarantined` | Proves broken JSON syntax drops to quarantine without crashing. |
| `test_normalizer.py` | `test_ingest_file_json` | Verifies standard `.json` file ingestion from disk. |
| `test_normalizer.py` | `test_ingest_file_jsonl` | Verifies line-delimited `.jsonl` streaming ingestion with line errors. |
| `test_normalizer.py` | `test_ingest_file_not_found` | Verifies proper `FileNotFoundError` handling. |
| `test_normalizer.py` | `test_sort_timeline_chronological` | Proves out-of-order logs are accurately sorted chronologically. |
| `test_normalizer.py` | `test_serialization_methods` | Verifies `to_timeline_dicts()` and `to_timeline_json()` formatting. |
| `test_normalizer.py` | `test_summary_metrics` | Verifies metric calculation and timeline window calculation. |
| `test_normalizer.py` | `test_clear_buffer` | Verifies buffer cleanup. |

---

## 6. Interview Defense & Technical Flashcards

### Q1: "Why build a custom normalizer instead of just dumping logs into an Elasticsearch/Splunk pipeline or directly into an LLM?"
**Answer:**  
*"Elasticsearch and Splunk are excellent storage and search backends, but when correlating multi-stage security incidents using LLMs, feeding raw index dumps directly into a model is inefficient and prone to hallucination. Enterprise telemetry arrives with inconsistent schemas, corrupted records, and out-of-order timestamps. `LogNormalizer` acts as the deterministic front-door bouncer: it enforces strict Pydantic typing, shunts corrupted payloads to a dead-letter quarantine so the pipeline never halts, and sorts the surviving records chronologically. By handling validation and sorting in deterministic Python, the LLM receives clean, structured data and can focus 100% of its reasoning capacity on correlation rather than data cleaning."*

### Q2: "What is your error-handling philosophy for corrupted telemetry in a security pipeline?"
**Answer:**  
*"In security operations, error handling has two non-negotiable rules: never crash the pipeline, and never silently drop logs. Crashing on a malformed packet creates a denial-of-service vector against your monitoring tools. Swallowing exceptions with `try/except: pass` drops forensic evidence and violates compliance standards like SOC 2 and ISO 27001. We solved this with a dead-letter quarantine queue: malformed records are caught, tagged with their raw payload and specific Pydantic validation trace, and isolated for auditor inspection while clean records continue flowing seamlessly to the correlation engine."*

### Q3: "Why did you choose Pydantic v2 over vanilla dictionaries or standard dataclasses?"
**Answer:**  
*"Dataclasses and dictionaries provide type hints, but they do not enforce types at runtime. In detection engineering, runtime validation is the contract. Pydantic v2—built on a Rust core (`pydantic-core`)—provides near-C validation speeds while parsing ISO strings into real UTC datetime objects, validating integer ranges, and restricting string inputs to strict enums like HTTP methods and auth actions. It eliminates defensive `isinstance` checks across downstream correlation logic."*

---

## 7. Transcript & Conversational Build Record

### Chronological Build Sequence (November 11 – November 14, 2026)

1. **Environment & Repository Initialization:**
   - Initialized isolated Python 3.12 workspace using Astral `uv` and strict synthetic-telemetry boundaries.
2. **Schema Ingestion (`schemas.py`):**
   - Implemented `AuthEvent`, `ApiCallEvent`, and `DbQueryEvent` using Pydantic v2.
   - Built initial dead-letter quarantine loop (`parse_and_validate_telemetry`).
3. **Normalizer Architecture (`normalizer.py`):**
   - Created `LogNormalizer` class supporting multi-source ingestion (dicts, JSON, JSONL).
   - Implemented `sort_timeline()` using UTC timestamp comparison.
   - Built serialization methods and summary analytics.
4. **End-to-End CLI Demonstration (`__init__.py`):**
   - Modeled multi-stage attack scenario (MFA failure $\rightarrow$ OAuth mint $\rightarrow$ API harvest $\rightarrow$ DB query exfiltration) with dirty log noise.
   - Verified via `uv run incident-triage-agent`: 100% clean sorting and quarantine isolation.
5. **Automated Test Battery (`pytest`):**
   - Added `pytest>=9.2.0` via Astral `uv`.
   - Scaffolded `tests/test_schemas.py` and `tests/test_normalizer.py`.
   - Executed `uv run pytest -v`: 19 passed in 0.72s.
6. **Milestone 1 Completed:**
   - Verified schema enforcement, dead-letter quarantine, and chronological ordering.
