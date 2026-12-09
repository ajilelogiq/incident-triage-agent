# Security & AI Security Portfolio Brief — `incident-triage-agent`

**Author:** A.J. Mitchell  
**Repository:** `https://github.com/ajilelogiq/incident-triage-agent`  
**Verification Baseline:** 104/104 `pytest` passing · `ruff` lint & format clean · 10/10 synthetic eval scorecard (`100.0%` pass rate, `0.00%` hallucination rate)

---

## Executive Summary

`incident-triage-agent` is a production-styled Python 3.12 security investigation, detection engineering, and AI-safety platform built across 7 progressive milestones. It demonstrates end-to-end engineering ownership across four target security domains:

1. **AI Security & LLM Guardrails (`PromptGuard` + `DeterministicGuardrails`):** Defends the AI triage pipeline on both sides—input-side screening against indirect prompt injection (`OWASP LLM01`) and sensitive secret leakage (`OWASP LLM06`), plus output-side entity/timeline verification (`HallucinationViolationError`) so an LLM can never fabricate an IP address, actor, or incident outside observed ground-truth telemetry.
2. **Security Operations & Detection Engineering (`LogNormalizer` + `SigmaEngine`):** Normalizes heterogeneous Identity/Auth, REST API, and Database Query logs into strict Pydantic v2 models with dead-letter quarantine, authors portable Sigma YAML detection rules (`T1110`, `T1528`, `T1530`, `T1048`, `T1567`), and runs Purple-Team verification mapping Sigma rule hits directly to `IncidentBrief` outputs.
3. **IAM, AppSec & Post-Quantum Crypto-Agility (`PQCAuditor`):** Inspects X.509/TLS endpoints and cryptographic asset inventories for Harvest-Now-Decrypt-Later (`HNDL`), Shor's algorithm (`RSA`/`ECDSA`), and Grover's algorithm (`AES-128`) exposure, generating NIST `FIPS 203 (ML-KEM)` / `FIPS 204 (ML-DSA)` / `AES-256-GCM` migration plans.
4. **Escalation & Sustaining Engineering (`The Nov 17 Negative Control`):** Proves via automated CI evals that the triage engine distinguishes benign cascading infrastructure failures (upstream IdP TLS handshake timeouts causing downstream 504s) from adversary intrusions with `100.0%` negative-control accuracy.

---

## Milestone Architecture Summary (Milestones 1–7)

| Milestone | Module / Artifact | Core Engineering Outcome |
|---|---|---|
| **1. Telemetry Ingestion** | `schemas.py`, `normalizer.py`, `--normalize-only`, `--dedup` | Strict Pydantic v2 validation across `AuthEvent`, `ApiCallEvent`, `DbQueryEvent`, dead-letter quarantine, and deterministic chronological sorting. |
| **2. Correlation & Guardrails** | `correlator.py`, `guardrails.py`, `models.py`, `reporter.py` | Multi-stage attack reconstruction, MITRE ATT&CK mapping, `GroundTruthEntities` extraction, and strict/--lenient hallucination interception. |
| **3. Automated Evals & CI** | `evals/`, `.github/workflows/ci.yml`, `--eval` | 10-scenario synthetic eval battery (`10/10` pass), Nov 17 negative control, and automated GitHub Actions CI (`ruff` + `pytest` + `--eval`). |
| **4. Live Gemini Adapter & CLI** | `llm.py`, `__init__.py`, `--live`, `--file` | Pluggable `google-genai` Interactions API structured JSON-schema caller with offline deterministic heuristic fallback. |
| **5. Input-Side PromptGuard** | `prompt_guard.py`, `--block-injections` | Untrusted XML boundary framing, `OWASP LLM01` prompt-injection detection, and `OWASP LLM06` secret/API-key redaction. |
| **6. PQC & Crypto-Agility Audit** | `pqc_audit.py`, `--pqc-audit`, `--pqc-target` | Live TLS/X.509 probing and inventory readiness scoring against NIST `FIPS 203` (`ML-KEM`) and `FIPS 204` (`ML-DSA`). |
| **7. Sigma Rules & Purple-Team** | `rules/*.yml`, `sigma.py`, `--sigma` | Portable Sigma YAML detection rules for Auth/API/DB attack chains with automated `IncidentBrief` alignment verification. |
