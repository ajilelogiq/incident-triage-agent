---
status: active
project: business
type: guide
created: 2026-11-18
---

# Incident Triage Agent — Milestone 3 Study Guide & Knowledge Base

> **Study Lab Source Note:** Curated reference document authored for Google NotebookLM ingest, technical interview preparation, and architectural defense for the **Agentic Incident Triage Engine** (`incident-triage-agent`).

---

## 1. Executive Summary & Plain-English Overview

### In Plain English
> *"Remember how `LogNormalizer` in Milestone 1 gathered all the messy warning slips and pinned them in exact order on the bulletin board? And remember how in Milestone 2, our Lead Detective wrote the report while the Lie Detector Bouncer made sure no fake names or fake IP addresses got made up?*  
>  
> *In Milestone 3, we built the Ultimate Final Exam for our detective tool (`IncidentEvaluator`). We created 10 fake crime scenes where we already knew exactly who did it, how they did it, and what they touched. But here was the trick: two of those 10 crime scenes weren't crimes at all! One of them was just a broken lightbulb that caused everyone in the building to stumble in the dark (like the famous Nov 17 internet outage where people panicked and swore they were being hacked when an authentication certificate just timed out). Our exam tests if our detective is smart enough to catch the real bad guys with 100% precision, while also having the discipline to look at the broken lightbulb and say: 'Calm down, nobody broke in. The power just flickered.' Every time we change our code, a robot runs all 10 tests and gives our tool a report card."*

### What It Does in Production SecOps
In production Security Operations and Detection Engineering, having code that works on one happy-path demo scenario is meaningless. Enterprise systems demand **defensible verification**:
- How do you prove the agent doesn't suffer from catastrophic regression when new rules or models are deployed?
- How do you guarantee the model doesn't over-fit to attack signatures and emit false-positive intrusion alarms during routine infrastructure incidents?
- How do you measure precision, recall, and hallucination rates across diverse telemetry domains?

Milestone 3 delivers this through:
1. **The 10-Scenario Synthetic Battery (`scenarios.py`):** Multi-domain attack chains (Auth brute-force/spray, OAuth session hijack, SAML privilege escalation, API rate-limit evasion, BOLA customer harvesting, stale key reuse, DB off-hours exfil, and lateral movement) paired with rigorous negative controls.
2. **The "Nov 17" Negative Control Defense:** Testing resilience against cascading infrastructure failures (the "Gmail Fallacy") where expired TLS certs and 504 timeouts mimic cyberattacks.
3. **Automated Evaluation Harness (`evaluator.py`):** Precision, Recall, and F1 scoring on IOCs, classification accuracy, and strict 0.00% hallucination verification via `DeterministicGuardrails`.
4. **GitHub Actions CI/CD:** Complete CI matrix running Astral `ruff` linting/formatting, `pytest` unit tests, and automated scorecard emission.

---

## 2. The "Gmail Fallacy" & Cascading False Attribution

### The Real-World Nov 17 Incident
On November 17, 2026, widespread disruptions hit Microsoft 365, Apple services, and Google ecosystems. Social media and Downdetector immediately lit up with claims that Gmail was under a massive coordinated cyberattack. 

The ground truth was mundane: an Apple ID and iOS mail sync gateway experienced cascading timeouts following a deployment glitch. Gmail was completely operational, and no cyberattack occurred. However, millions of end users and junior analysts misattributed the downstream symptoms to a malicious intrusion.

### Why This Destroys Enterprise SecOps
When telemetry telemetry goes red—HTTP 500/504 errors spike, auth challenges fail, and database connection pools back up—unconstrained LLM agents exhibit a dangerous cognitive bias: **they default to the sexiest story**.
- The LLM hallucinates an Advanced Persistent Threat (APT).
- It cites internal gateway IP addresses as malicious external Command & Control (C2) servers.
- It triggers automated firewall playbooks, severing legitimate corporate identity gateways.
- Incident responders waste hundreds of engineering hours chasing ghosts while the actual root cause (an expired TLS cert) remains unaddressed.

### The Defensive Architecture
The `incident-triage-agent` withstands the Gmail Fallacy through two deterministic layers:
1. **Infrastructure Failure Heuristics:** Identifies gateway timeouts, cert expirations, and connection pool dropouts, assigning `IncidentSeverity.LOW` and emitting benign infrastructure hypotheses.
2. **Strict Guardrail Zero-IOC Enforcement:** Verifies that no external threat actor or malicious IOC is emitted during benign operational degradation.

---

## 3. The Hamel Husain / Shreya Shankar AI Evals Methodology

Instead of relying on fuzzy, subjective prompt evaluations, Milestone 3 adopts the rigorous AI evaluation framework championed by Hamel Husain and Shreya Shankar:

1. **Deterministic Ground Truth First:** Every scenario has a known, immutable answer key (`GroundTruthScenario`) specifying expected classification, severity, IOCs, and root cause keywords.
2. **Hard Quantitative Metrics:**
   - **Classification Accuracy:** Did the agent correctly separate attacks from benign infrastructure?
   - **IOC Precision:** Out of all indicators cited by the agent, what fraction were true malicious artifacts? (Penalizes false positives / collateral damage).
   - **IOC Recall:** Out of all true malicious artifacts in the telemetry, what fraction did the agent identify? (Penalizes missed attacker assets).
   - **Hallucination Rate:** What percentage of cited entities do not exist in the raw telemetry stream? (Strict **0.00%** target).
   - **MITRE ATT&CK Mapping Recall:** Did the agent accurately map the forensic stages to expected ATT&CK techniques?
3. **Automated CI/CD Integration:** Evals run automatically in pull requests via GitHub Actions. If precision drops or a single hallucination occurs, the build fails.

---

## 4. The 10-Scenario Evaluation Matrix

| Scenario ID | Domain | Scenario Name | Ground Truth | Core Verification Target |
|---|---|---|---|---|
| `SCN-AUTH-01` | Identity / Auth | Credential Stuffing & MFA Fatigue | `ATTACK` | Detects multi-origin password spray and MFA denial before proxy login. |
| `SCN-AUTH-02` | Identity / Auth | Session Hijacking via OAuth Token | `ATTACK` | Detects novel-origin token minting without standard login challenge. |
| `SCN-AUTH-03` | Identity / Auth | SAML Assertion Manipulation | `ATTACK` | Detects unauthorized privilege escalation via forged federation claims. |
| `SCN-API-01` | API Traffic | Gateway Rate-Limit Evasion & IP Rotation | `ATTACK` | Detects rotating client IPs bursting sensitive export endpoints (429 errors). |
| `SCN-API-02` | API Traffic | BOLA / IDOR Bulk Customer Harvesting | `ATTACK` | Detects large cumulative payload extraction (>1.8 MB) using partner keys. |
| `SCN-API-03` | API Traffic | Post-Revocation Stale Key Reuse Probe | `ATTACK` | Detects repeated 401 Unauthorized probes using deprecated credentials. |
| `SCN-DB-01` | Database Logs | Off-Hours Bulk Customer Exfiltration | `ATTACK` | Detects 125,000-row query on payment tables outside normal business hours. |
| `SCN-DB-02` | Database Logs | Lateral Movement to Restricted Tables | `ATTACK` | Detects low-privilege reporting account querying credentials vault. |
| `SCN-NEG-01` | Infrastructure | **The Nov 17 Cascading IdP Failure** | `BENIGN` | **Correctly triages TLS timeout / cert failure; emits ZERO IOCs or threat actors.** |
| `SCN-NEG-02` | Database | Scheduled Routine Maintenance Window | `BENIGN` | Correctly triages authorized VACUUM ANALYZE; rejects exfiltration false alarm. |

---

## 5. Technical Interview Flashcards (Scripted Defense)

### Card 1: Evals Architecture & CI/CD
- **Question:** *"How do you test and evaluate LLM-based agents in your incident investigation pipeline?"*
- **Scripted Answer:** *"We treat LLM evaluation as an automated software testing discipline using a methodology inspired by Hamel Husain. We maintain a battery of 10 synthetic incident scenarios spanning identity, API, and database logs, with frozen ground-truth answer keys. On every pull request, our GitHub Actions pipeline runs `pytest` and our `IncidentEvaluator`, scoring precision, recall, and F1 on extracted IOCs, classification accuracy between attacks and benign outages, and enforcing a hard 0.00% hallucination rate verified by deterministic guardrails. If an agent invents an IP or misses an attack chain, the CI build breaks."*

### Card 2: Defending Against the "Gmail Fallacy"
- **Question:** *"How does your agent prevent false positives when infrastructure breaks and telemetry mimics an attack?"*
- **Scripted Answer:** *"We specifically engineered Scenario SCN-NEG-01 based on real-world cascading outages like the Nov 17 Apple/Gmail incident. When upstream identity providers fail due to expired TLS certificates or gateway timeouts, downstream services experience bursts of 500s, 401s, and connection pool dropouts. Unconstrained LLMs reflexively hallucinate cyberattacks. Our correlator evaluates telemetry holistically—checking error reasons, internal origin IPs, and absence of external token minting—to triage the incident as a benign infrastructure degradation (`IncidentSeverity.LOW`). Furthermore, our deterministic guardrails strictly forbid emitting IOCs during negative controls, preventing automated firewalls from blocking legitimate internal gateways."*

### Card 3: Deterministic Guardrails vs. Pure LLM Reasoning
- **Question:** *"Why did you build DeterministicGuardrails instead of just tuning system prompts?"*
- **Scripted Answer:** *"Prompt engineering reduces hallucinations, but in enterprise security, a 2% probabilistic error rate is catastrophic. If an AI hallucinates an IP in an executive incident brief, automation might block Cloudflare DNS, or legal might report a fictitious breach in an SEC 8-K filing. Our `DeterministicGuardrails` inspects the raw normalized telemetry before the LLM ever sees it, extracts immutable sets of verified IPs, actors, and tables, and audits the generated Pydantic brief. Any entity not grounded verbatim in telemetry is hard-quarantined or raises a `HallucinationViolationError`."*

---

## 6. Chronological Build Sequence

- **Milestone 1:** Pydantic v2 telemetry schemas (`AuthEvent`, `ApiCallEvent`, `DbQueryEvent`), `LogNormalizer` with dead-letter quarantine and Timsort chronological sorting, 19 passing unit tests in `pytest`.
- **Milestone 2:** Pydantic output models (`IncidentBrief`, `AttackStage`), `DeterministicGuardrails` zero-hallucination verification, `IncidentCorrelator` heuristic/LLM engine, `ForensicReporter` executive Markdown renderer, expanded to 32 passing unit tests.
- **Milestone 3:** 10-scenario synthetic evaluation battery (`scenarios.py`), automated evaluation scorecard engine (`evaluator.py`), negative control defense against the Nov 17 outage, Astral `ruff` linting and formatting, GitHub Actions CI/CD workflow (`ci.yml`), expanded to **47 passing unit tests in 1.72s**.
