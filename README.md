# Incident Triage Agent

[![CI / Verification & Evals](https://github.com/ajilelogiq/incident-triage-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/ajilelogiq/incident-triage-agent/actions)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![Pydantic v2](https://img.shields.io/badge/pydantic-v2.10-red.svg)](https://docs.pydantic.dev/)
[![uv](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/uv/main/assets/badge/v0.json)](https://github.com/astral-sh/uv)

> **In Plain English:**  
> *"Imagine three different alarm systems watching a building: one watches who walks through the front door, one watches what tools people ask to use, and one watches who opens the filing cabinet. This tool reads warnings from all three alarms, translates them into the same language, and connects the clues to write a quick detective report explaining if someone broke in and what they touched. And when things just break by accident, it is smart enough not to blame a ghost."*

---

## Overview

The **Incident Triage Agent** is an automated detection engineering and security investigation tool designed to solve two critical operational failures in modern Security Operations (SecOps):

1. **Telemetry Fragmentation:** Disparate logs across Identity Providers (Okta/Azure), API Gateways, and Database Clusters exist in incompatible formats with out-of-order timestamps.
2. **The LLM Hallucination Trap (The "Gmail Fallacy"):** When raw telemetry indicates sudden failure (burst 500s, failed 401s, connection dropouts), generic AI models bias toward dramatic narratives—hallucinating phantom external IP addresses, inventing fictitious nation-state threat actors, and misdiagnosing routine infrastructure timeouts as cyberattacks.

This engine ingests raw telemetry into strict Pydantic v2 models, sorts events into an immutable chronological timeline, correlates multi-stage attack patterns using deterministic heuristics or pluggable LLMs, and intercepts hallucinations via **Deterministic Guardrails** before generating executive-ready Forensic Incident Briefs.

---

## Architectural Pipeline

```
[Identity & Auth Logs]    [REST API Traffic]    [Database Query Logs]
          │                       │                       │
          └───────────────────────┼───────────────────────┘
                                  ▼
                ┌──────────────────────────────────┐
                │    Milestone 1: LogNormalizer   │
                │  - Pydantic v2 Schema Validation │
                │  - Dead-Letter Quarantine Queue  │
                │  - Timsort Chronological Sorting │
                └─────────────────┬────────────────┘
                                  ▼
                ┌──────────────────────────────────┐
                │    Milestone 5: PromptGuard     │
                │  - OWASP LLM01 Injection Screen  │
                │  - OWASP LLM06 Secret Redaction  │
                └─────────────────┬────────────────┘
                                  ▼
                ┌──────────────────────────────────┐
                │    Milestone 2 & 4: Correlation  │
                │  - Heuristic Engine & Gemini LLM │
                │  - Interactions API JSON Schema  │
                │  - MITRE ATT&CK Tactic Mapping   │
                └─────────────────┬────────────────┘
                                  ▼
                ┌──────────────────────────────────┐
                │    Milestone 2: Deterministic    │
                │            Guardrails            │
                │  - Zero Fabricated IP/Actor Check│
                │  - Phantom Entity Interception   │
                │  - Timeline Window Bounds Audit  │
                └─────────────────┬────────────────┘
                                  ▼
                ┌──────────────────────────────────┐
                │    Milestone 6 & 7: Audit/Sigma  │
                │  - PQC Readiness & TLS Probe     │
                │  - Portable Sigma YAML Rules     │
                │  - Purple-Team Brief Alignment   │
                └─────────────────┬────────────────┘
                                  ▼
                ┌──────────────────────────────────┐
                │    Milestone 3: Automated Evals  │
                │  - 10-Scenario Synthetic Battery │
                │  - The Nov 17 Negative Control   │
                │  - Accuracy Scorecard & CI/CD    │
                └──────────────────────────────────┘
```

---

## Core Capabilities

### 1. Multi-Source Telemetry Normalization (Milestone 1)
- **Identity & Auth Events (`AuthEvent`):** SAML assertions, OAuth token grants/revocations, MFA challenge fatigue, geographic impossible travel.
- **REST API Traffic (`ApiCallEvent`):** Rate-limit evasion (HTTP 429 bursts), BOLA/IDOR data harvesting, revoked credential reuse (HTTP 401).
- **Database Query Logs (`DbQueryEvent`):** Slow queries, off-hours bulk customer exports, lateral movement to sensitive credential tables.
- **Dead-Letter Quarantine:** Corrupted JSON syntax or invalid payloads isolate automatically to a quarantined dead-letter buffer without halting the timeline conveyor belt.

### 2. Deterministic Guardrails & Forensic Integrity (Milestone 2)
- **Zero-Tolerance Hallucination Defense:** Extracts immutable `GroundTruthEntities` (IPs, user principals, API keys, service accounts, database tables) directly from ingested logs.
- **Entity Interception:** Audits generated reports in real-time. Any cited IP or actor not observed verbatim in the telemetry stream triggers a `HallucinationViolationError` or is struck through in executive briefings.
- **Timeline Window Enforcement:** Verifies all reconstructed stages occur within observed telemetry start/end bounds.

### 3. Automated Verification & 10-Scenario Eval Battery (Milestone 3)
- **Hamel Husain / Shreya Shankar AI Evals Methodology:** Benchmarks triage precision, recall, and F1 across a battery of 10 synthetic incident scenarios.
- **The Nov 17 Scenario (Negative Control):** Simulates the real-world cascading identity failure where upstream TLS handshake timeouts trigger downstream gateway dropouts. Proves the agent correctly identifies benign infrastructure failures and rejects hallucinating an APT or external IOCs.
- **GitHub Actions CI/CD:** Fully automated pipeline running Astral `ruff` linting, formatting checks, `pytest`, and scorecard generation on every pull request.

### 4. Live Gemini Structured-Output Adapter & CLI (`--file`, `--live`) (Milestone 4)
- **Live Gemini Interactions API (`llm.py`):** Implements `LLMCallable` via the official `google-genai` SDK (`client.interactions.create` with `response_format` JSON Schema), validating model responses directly into `IncidentBrief`.
- **Real Telemetry Ingestion (`--file`):** Supports `.json` and streaming `.jsonl` telemetry captures from disk alongside `--incident-id`, `--lenient`, `--normalize-only`, `--dedup`, and `--output`.
- **CI-Safe Testing:** Unit tests mock the Gemini client so CI runs with zero API keys, while local `--live` runs use a Google AI Studio `GEMINI_API_KEY` (see `.env.example`).

### 5. Input-Side PromptGuard Defense (`--block-injections`) (Milestone 5)
- **OWASP LLM01 (Prompt Injection):** Detects and neutralizes indirect prompt injection payloads embedded inside untrusted telemetry strings, wrapping records inside explicit `<untrusted_telemetry_data>` trust boundaries.
- **OWASP LLM06 (Sensitive Information Disclosure):** Automatically redacts API keys, bearer tokens, and embedded credentials before telemetry ever reaches the LLM prompt.

### 6. Post-Quantum Cryptography (PQC) & Crypto-Agility Audit (`--pqc-audit`, `--pqc-target`) (Milestone 6)
- **Quantum Threat Modeling (`pqc_audit.py`):** Evaluates cryptographic assets and live TLS endpoints (`--pqc-target host:port`) against Harvest-Now-Decrypt-Later (`HNDL`), Shor's algorithm, and Grover's algorithm risks.
- **NIST Migration Planning:** Generates readiness scores and concrete upgrade paths to `FIPS 203` (`ML-KEM`), `FIPS 204` (`ML-DSA`), and `AES-256-GCM`.

### 7. Portable Sigma Detection Rules & Purple-Team Alignment (`--sigma`) (Milestone 7)
- **Portable Sigma YAML Rules (`rules/`):** Covers credential stuffing / anomalous OAuth grants (`T1110`, `T1528`), API customer data harvesting (`T1528`, `T1530`), and sensitive database bulk exfiltration (`T1048`, `T1567`).
- **Purple-Team Verification (`sigma.py`):** Evaluates Sigma rules directly against normalized telemetry and cross-checks MITRE techniques, IOCs, and affected assets against correlated `IncidentBrief` outputs. See [docs/security_ai_portfolio_brief.md](docs/security_ai_portfolio_brief.md).

---

## The 10-Scenario Evaluation Battery

| Scenario ID | Domain | Scenario Name | Ground Truth | Expected Severity |
|---|---|---|---|---|
| `SCN-AUTH-01` | Identity / Auth | Credential Stuffing & MFA Fatigue Attack | `ATTACK` | `HIGH` |
| `SCN-AUTH-02` | Identity / Auth | Session Hijacking via Stolen OAuth Refresh Token | `ATTACK` | `HIGH` |
| `SCN-AUTH-03` | Identity / Auth | SAML Assertion Manipulation & Privilege Escalation | `ATTACK` | `HIGH` |
| `SCN-API-01` | API Traffic | Gateway Rate-Limit Evasion & Automated IP Rotation | `ATTACK` | `HIGH` |
| `SCN-API-02` | API Traffic | BOLA / IDOR Bulk Customer Record Enumeration | `ATTACK` | `HIGH` |
| `SCN-API-03` | API Traffic | Post-Revocation Stale Key Reuse Probe | `ATTACK` | `HIGH` |
| `SCN-DB-01` | Database Logs | Off-Hours Bulk Customer Exfiltration via ETL Account | `ATTACK` | `CRITICAL` |
| `SCN-DB-02` | Database Logs | Lateral Movement & Restricted Table Access from Rogue Origin | `ATTACK` | `CRITICAL` |
| `SCN-NEG-01` | Infrastructure | **The Nov 17 Scenario: Upstream IdP TLS/Cert Timeout Cascade** | `BENIGN` | `LOW` |
| `SCN-NEG-02` | Database | Scheduled Routine Database Maintenance Window | `BENIGN` | `LOW` |

---

## Benchmark Scorecard

```
================================================================================
  INCIDENT TRIAGE AGENT - ACCURACY SCORECARD
================================================================================

| Metric | Result | Target | Status |
|---|---|---|---|
| Overall Evaluation Pass Rate | 10/10 (100.0%) | >= 90.0% | ✅ PASS |
| Attack vs Benign Classification | 100.0% | 100.0% | ✅ PASS |
| Negative Control Accuracy (The Nov 17 Scenario) | 100.0% | 100.0% | ✅ PASS |
| Hallucination Rate (Deterministic Guardrails) | 0.00% (0 errors) | 0.00% | ✅ PASS |
| Mean IOC Precision | 100.0% | >= 85.0% | ✅ PASS |
| Mean IOC Recall | 100.0% | >= 85.0% | ✅ PASS |
| Mean IOC F1 Score | 100.0% | >= 85.0% | ✅ PASS |
| MITRE ATT&CK Mapping Recall | 85.0% | >= 75.0% | ✅ PASS |
```

---

## Quickstart & Usage

### Prerequisites
- Python 3.12+
- [Astral `uv`](https://github.com/astral-sh/uv) (blazing fast Python package manager)
- Optional (for `--live` Gemini runs): a Google AI Studio `GEMINI_API_KEY` (copy `.env.example` to `.env` or export in your shell)

### 1. Run the End-to-End Pipeline Demo (or Triage a File)
```bash
# Executes ingestion, timeline sorting, correlation, guardrail audit, and brief generation
uv run incident-triage-agent

# Triage a local .json or .jsonl telemetry capture and save the Markdown brief
uv run incident-triage-agent --file path/to/telemetry.jsonl --output brief.md

# Run with live Gemini structured output (requires GEMINI_API_KEY)
uv run incident-triage-agent --live --file path/to/telemetry.jsonl

# Simulate a hallucinated IOC to compare strict blocking vs. --lenient strikethrough
uv run incident-triage-agent --simulate-hallucination
uv run incident-triage-agent --simulate-hallucination --lenient

# Abort on indirect prompt injection (OWASP LLM01)
uv run incident-triage-agent --block-injections

# Run Post-Quantum Cryptography (PQC) readiness audit or probe a live TLS endpoint
uv run incident-triage-agent --pqc-audit
uv run incident-triage-agent --pqc-target example.com:443

# Evaluate portable Sigma YAML detection rules and verify IncidentBrief alignment
uv run incident-triage-agent --sigma
```

### 2. Run the Automated 10-Scenario Evaluation Suite & Scorecard
```bash
# Evaluates the deterministic baseline against the 10-scenario ground-truth battery
uv run incident-triage-agent --eval

# Evaluate live Gemini against the same 10-scenario ground-truth battery
uv run incident-triage-agent --eval --live
```

### 3. Run the Unit Test Suite (104 Passing Tests)
```bash
# Runs full pytest test suite across schemas, normalizer, guardrails, correlator, llm, prompt_guard, pqc_audit, sigma, and evals
uv run pytest
```

### 4. Run Code Quality Checks
```bash
uv run ruff check
uv run ruff format --check
```

---

## Author

**A.J. Mitchell**  
Enterprise Escalation & Detection Engineering | Security Automation & AI Incident Triage  
[LinkedIn Profile](https://www.linkedin.com/in/adrecemitchell/)
