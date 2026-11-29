---
status: active
project: business
type: guide
created: 2026-11-14
---

# Incident Triage Agent — Milestone 2 Study Guide & Knowledge Base

> **Study Lab Source Note:** Curated reference document authored for Google NotebookLM ingest, technical interview preparation, and architectural defense for the **Agentic Incident Triage Engine** (`incident-triage-agent`).

---

## 1. Executive Summary & Plain-English Overview

### In Plain English
> *"Remember how `LogNormalizer` in Milestone 1 was the detective clerk who took all the messy notes from the three alarms, threw away the unreadable ones, and pinned the clean ones on the bulletin board in exact minute-by-minute order?*  
>  
> *In Milestone 2, we built the Lead Detective (`IncidentCorrelator`) and the Lie Detector Bouncer (`DeterministicGuardrails`). The Lead Detective looks at the board, connects the dots (like seeing someone fail to log in five times in Brazil, then instantly log in from Dallas, then steal 50,000 credit cards), and writes a full detective report explaining the whole crime. But before anyone is allowed to read that report, the Lie Detector Bouncer checks every single clue against the real evidence on the board. If the detective made up a fake IP address or a fake name out of thin air, the bouncer catches it immediately and yells, 'Hey! You made that up, that wasn't on the board!' That way, innocent people never get blamed and the police never chase ghosts."*

### What It Does in Production SecOps
In modern Detection Engineering and Security Operations Centers (SOCs), generating incident reports with AI is fraught with disaster if unconstrained. Large Language Models (LLMs) suffer from probabilistic drift and hallucination:
- Fabricating external IP addresses or indicators of compromise (IOCs).
- Blaming unrelated internal service accounts.
- Generating inaccurate timelines that misrepresent breach duration.

Milestone 2 solves this by pairing **Agentic Correlation** with **Deterministic Guardrails**:
1. **Correlation Engine (`correlator.py`):** Synthesizes cross-telemetry signals (Auth MFA failure $\rightarrow$ OAuth token grant $\rightarrow$ REST API harvest $\rightarrow$ Database bulk query) into discrete attack stages mapped to the MITRE ATT&CK framework.
2. **Deterministic Guardrails (`guardrails.py`):** An uncompromising verification layer that extracts ground-truth entities (observed IPs, user principals, API keys, service accounts, and database tables) and hard-rejects any brief containing unobserved or hallucinated artifacts.
3. **Forensic Reporter (`reporter.py`):** Formats verified findings into standardized, executive-ready Markdown Forensic Incident Briefs with prioritized tactical containment actions (P0/P1/P2).

---

## 2. Technical Deep Dive: Deterministic Guardrails vs. Probabilistic LLMs

### The Problem: Why Prompt Engineering Alone Fails in SecOps
Prompt instructions like *"Do not make up IP addresses"* or *"Only cite real logs"* reduce hallucination rates from ~20% to ~2%, but in security operations, a **2% failure rate is an unacceptable production outage**:
- If an agent cites a hallucinated IP (`1.1.1.1` or `8.8.8.8`), automated firewall playbooks black-hole Cloudflare or Google DNS.
- If an agent cites an unobserved executive account, IAM automation locks out the CFO during market close.
- If an unverified IOC enters an SEC 8-K filing or insurance claim, the company faces severe regulatory and legal sanctions.

### The Solution: Zero-Trust Ground-Truth Verification
`DeterministicGuardrails` operates as a zero-trust bouncer between LLM output and the rest of the enterprise:

```
[Normalized Timeline]
         │
         ├──► DeterministicGuardrails._extract_ground_truth()
         │    └── FrozentSets: {ips}, {user_ids}, {api_keys}, {accounts}, {tables}
         │
         ▼
[IncidentCorrelator / LLM]
         │
         ├──► Generates Pydantic IncidentBrief (Stages, IOCs, Assets)
         │
         ▼
[DeterministicGuardrails.audit()]
         │
         ├── Check 1: Are all cited IPs in ground_truth.ips?
         ├── Check 2: Are all cited actors in ground_truth.all_actors?
         ├── Check 3: Are all cited tables in ground_truth.tables?
         └── Check 4: Do stage timestamps fall within telemetry window?
         │
         ├──► PASS: Emit Executive Forensic Incident Brief
         └──► FAIL: Raise HallucinationViolationError / Quarantine Rogue IOCs
```

---

## 3. Code Architecture & Component Breakdown

### Project Structure (`incident-triage-agent/`)
```
incident-triage-agent/
├── pyproject.toml              # Dependencies: pydantic>=2.10.0, pytest>=9.2.0
├── src/
│   └── incident_triage_agent/
│       ├── __init__.py         # Package exports & end-to-end demonstration CLI
│       ├── schemas.py          # Milestone 1: AuthEvent, ApiCallEvent, DbQueryEvent
│       ├── normalizer.py       # Milestone 1: LogNormalizer & dead-letter quarantine
│       ├── models.py           # Milestone 2: IncidentBrief, AttackStage, PrioritizedAction
│       ├── guardrails.py       # Milestone 2: DeterministicGuardrails & GroundTruthEntities
│       ├── correlator.py       # Milestone 2: IncidentCorrelator (heuristic & LLM prompt)
│       └── reporter.py         # Milestone 2: ForensicReporter Markdown brief generator
└── tests/
    ├── test_schemas.py         # 8 unit tests (Milestone 1)
    ├── test_normalizer.py      # 11 unit tests (Milestone 1)
    ├── test_guardrails.py      # 8 unit tests (Milestone 2)
    ├── test_correlator.py      # 3 unit tests (Milestone 2)
    └── test_reporter.py        # 2 unit tests (Milestone 2)
```

### Component Details

#### 1. Structured Data Models (`models.py`)
- `IncidentSeverity`: Strict enum (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- `ActionPriority`: Tactical urgency (`P0_IMMEDIATE`, `P1_HIGH`, `P2_MEDIUM`).
- `MitreAttackMapping`: Encapsulates Tactic, Technique ID (e.g., `T1110.003`), and Technique Name.
- `AttackStage`: Chronological stage containing stage number, UTC timestamp, title, description, raw evidence citation, origin IP, actor, and MITRE mapping.
- `PrioritizedAction`: Action item, target entity, and team ownership (SecOps, DBRE, NetSec).
- `IncidentBrief`: Master Pydantic model enforcing structural validity across all report fields.

#### 2. Deterministic Guardrails (`guardrails.py`)
- `GroundTruthEntities`: Immutable dataclass storing frozensets of verified IPs, principals, API keys, service accounts, endpoints, and database tables.
- `audit(brief, strict=True)`:
  - Scans `observed_iocs` for IP addresses via regex and verifies membership in `ground_truth.ips`.
  - Verifies stage-level `source_ip` and `actor`.
  - Checks timestamps against earliest and latest telemetry boundaries.
  - Verifies affected asset database tables against `ground_truth.tables`.
  - In `strict=True`, raises `HallucinationViolationError`; in `strict=False`, returns `GuardrailAuditResult` with `quarantined_iocs`.

#### 3. Correlation Engine (`correlator.py`)
- Dual-engine architecture:
  - **Pluggable LLM Callable (`LLMCallable`):** Accepts external model wrappers (Gemini, Claude) using structured output.
  - **Deterministic Heuristic Engine (`_correlate_heuristically`):** Zero-API-key fallback that analyzes multi-stage attack patterns (credential spray $\rightarrow$ OAuth grant $\rightarrow$ customer API exfiltration $\rightarrow$ database dump) deterministically. Guarantees 100% test reproducibility and offline operational capability.
- `build_prompt()`: Injects chronologically normalized JSON telemetry and explicitly embeds strict anti-hallucination rules.

#### 4. Forensic Reporter (`reporter.py`)
- Renders executive-ready Markdown briefs complete with:
  - Metadata table (Severity, Status, Timestamp, Confidence Score, Guardrail Status).
  - Executive Summary & Blast Radius Assessment.
  - Chronological Attack Timeline table and evidence breakdown.
  - MITRE ATT&CK technique mapping.
  - Verified IOC roster with guardrail audit badges.
  - Prioritized containment roadmap (P0/P1/P2).
  - Ingestion metrics & telemetry health audit.

---

## 4. Verification & Test Suite Summary

Executed via `uv run pytest -v` (**32 passing tests in 0.50s**):

| Test Module | Test Name | Purpose / Validation Checked |
|---|---|---|
| `test_guardrails.py` | `test_ground_truth_extraction` | Verifies extraction of IPs, user IDs, keys, service accounts, tables, and timestamps. |
| `test_guardrails.py` | `test_valid_brief_passes_guardrails` | Proves clean brief with 100% grounded entities passes audit with 0 violations. |
| `test_guardrails.py` | `test_hallucinated_ip_in_ioc_raises_in_strict_mode` | Proves `HallucinationViolationError` is raised when unobserved IP is injected into IOCs. |
| `test_guardrails.py` | `test_hallucinated_ip_quarantined_in_lenient_mode` | Proves unobserved IP is isolated to `quarantined_iocs` when `strict=False`. |
| `test_guardrails.py` | `test_hallucinated_stage_ip_caught` | Verifies rejection of fabricated origin IPs in attack timeline stages. |
| `test_guardrails.py` | `test_hallucinated_actor_caught` | Verifies rejection of unobserved principals in attack timeline stages. |
| `test_guardrails.py` | `test_timestamp_outside_window_caught` | Verifies rejection of stages referencing timestamps outside telemetry window. |
| `test_guardrails.py` | `test_hallucinated_table_asset_caught` | Verifies rejection of fabricated database tables in affected assets. |
| `test_correlator.py` | `test_correlator_end_to_end_heuristic` | Verifies multi-stage correlation, chronological ordering, MITRE mapping, and P0 actions. |
| `test_correlator.py` | `test_correlator_build_prompt` | Verifies prompt construction with telemetry injection and anti-hallucination guardrails. |
| `test_correlator.py` | `test_correlator_custom_llm_caller` | Proves pluggable LLM interface passes structured data through guardrails. |
| `test_reporter.py` | `test_render_markdown_contains_all_core_sections` | Verifies presence of Executive Summary, Timeline, MITRE, IOCs, Containment, and Health. |
| `test_reporter.py` | `test_render_markdown_with_quarantined_ioc` | Verifies visual alert and strike-through formatting on quarantined IOCs. |

---

## 5. Technical Flashcards & Interview Defense

### Q1: "How do you prevent an LLM from hallucinating Indicators of Compromise (IOCs) in an automated incident response tool?"
**Answer:**  
*"Prompt engineering alone is insufficient for production security automation because probabilistic models can never guarantee 0% hallucination. We solve this using a deterministic two-phase architecture. In Phase 1, `LogNormalizer` parses raw telemetry into strict Pydantic models and compiles an immutable `GroundTruthEntities` registry of every observed IP, user principal, API key, service account, and database table. In Phase 2, after the LLM generates the initial brief, `DeterministicGuardrails` intercepts the payload before it can be published or trigger downstream playbooks. It cross-references every cited entity against the ground truth. If an IP address or service account appears in the brief that was never present in the raw telemetry stream, the guardrail rejects it immediately with a `HallucinationViolationError`. We treat LLM outputs as untrusted user input that must undergo deterministic schema and entity validation."*

### Q2: "Why build a deterministic fallback inside the correlation engine instead of always calling an external LLM?"
**Answer:**  
*"In enterprise software engineering and detection engineering, decoupling core analytical logic from external third-party APIs is critical for reliability, testing, and operational resilience. By implementing a deterministic heuristic correlation engine alongside a pluggable `LLMCallable` interface, the entire test suite (32 unit tests) executes in under half a second locally and in CI/CD without burning external API tokens, requiring network connectivity, or failing due to upstream provider rate limits. Furthermore, in an active cyber incident or catastrophic cloud outage where external LLM APIs may be degraded or firewalled, the system continues to correlate multi-stage attacks and emit actionable P0 containment briefs deterministically."*

### Q3: "How does the tool prioritize containment actions during a multi-stage breach?"
**Answer:**  
*"Containment actions are categorized by operational blast radius into three strict priority tiers: P0 Immediate, P1 High, and P2 Medium. P0 actions focus on halting ongoing adversary access and lateral movement—such as revoking active OAuth session tokens for compromised principals, issuing perimeter firewall blocks on attacker origin IPs, and locking database service accounts performing unauthorized bulk extraction. P1 actions focus on credential invalidation and data auditing (e.g., rotating affected API keys and scoping data touched). P2 actions address long-term architectural remediation, such as mandating hardware FIDO2 tokens or tightening database IAM query policies."*

---

## 6. Transcript & Chronological Build Record

### Chronological Build Sequence (November 14, 2026)

1. **Architecture Scaffolding:**
   - Designed 4-tier pipeline: Normalizer $\rightarrow$ Deterministic Guardrails $\rightarrow$ Incident Correlator $\rightarrow$ Forensic Reporter.
   - Obtained explicit user confirmation to proceed.
2. **Pydantic Data Models (`models.py`):**
   - Authored `IncidentSeverity`, `ActionPriority`, `MitreAttackMapping`, `AttackStage`, `PrioritizedAction`, and `IncidentBrief`.
3. **Deterministic Guardrails (`guardrails.py`):**
   - Built `GroundTruthEntities` frozenset extractor.
   - Built `DeterministicGuardrails` auditing IPs, actors, tables, and timestamp bounds.
   - Fixed domain-dot edge case for user email identifiers.
4. **Agentic Correlation Engine (`correlator.py`):**
   - Implemented `IncidentCorrelator` with multi-stage heuristic engine and anti-hallucination prompt generator.
   - Added pluggable `LLMCallable` interface.
5. **Forensic Brief Markdown Reporter (`reporter.py`):**
   - Implemented `ForensicReporter.render_markdown()` formatting executive-ready briefs with MITRE mappings, telemetry audits, and prioritized containment roadmaps.
6. **Automated Unit Testing & Verification:**
   - Authored `tests/test_guardrails.py`, `tests/test_correlator.py`, and `tests/test_reporter.py`.
   - Executed `uv run pytest -v`: **32/32 tests passing in 0.50s**.
7. **Milestone 2 Completed:**
   - Verified end-to-end correlation, deterministic guardrail audit, and Markdown brief rendering across 32 passing tests.
