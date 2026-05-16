# System Security Plan (SSP)

**System name:** DevSecOps AI Triage CLI (`devsecops-ai-triage-cli`)
**Document version:** 1.0
**Last updated:** 2026-05-14
**Document owner:** Project maintainer
**Authorization status:** Self-attested. Not an Authority To Operate (ATO).
**Framework:** Aligned with NIST SP 800-53 Rev. 5 (low-impact baseline)
and NIST SP 800-171 Rev. 3 where applicable. A JSIG tailoring cross-walk
for hypothetical SAP-environment deployment lives at
[`compliance/JSIG-MAPPING.md`](compliance/JSIG-MAPPING.md).

> **Scope of this SSP.** This document describes how `devsecops-ai-triage-cli`
> implements security controls for a low-impact, locally-run developer
> tool that submits parsed scanner output to the Anthropic Claude API.
> It is written in the style of a NIST SP 800-53 SSP so the document
> can be reviewed by security teams that work in federal, defense, or
> aerospace-adjacent environments. The system has **not** been formally
> authorized; this is a self-attested security plan suitable for an
> internal-tool risk acceptance, not for an ATO package.

---

## 1. System Identification

| Field | Value |
|---|---|
| System name | DevSecOps AI Triage CLI |
| System acronym | secai |
| Version | 0.1.0 |
| System type | Developer-operated command-line application |
| System category | Minor application (per NIST SP 800-18) |
| Operational environment | Developer workstations, CI runners |
| Deployment model | Self-hosted; no managed service component |
| External dependencies | Anthropic Claude API (https://api.anthropic.com) |
| Data classification | Public / Internal (see §3) |
| FIPS 199 impact level | **Low** for confidentiality, integrity, and availability |

## 2. System Description

### 2.1 Purpose

`devsecops-ai-triage-cli` is a Python command-line tool that helps
security engineers, developers, and platform teams triage **defensive**
security findings faster. It parses structured input from existing
security tools (SARIF, Terraform, Gitleaks) and uses the Anthropic
Claude API to produce prioritized, developer-friendly Markdown reports.

The tool supports four workflows:

1. SARIF v2.1.0 triage.
2. Terraform security review (lightweight pattern detection).
3. Secret-scan triage with parse-time redaction.
4. CVE summarization with optional local context grounding.

### 2.2 Out of scope

This system is **strictly defensive**. It does **not**:

- Generate offensive payloads, exploit code, or PoCs.
- Perform live exploitation, scanning, or active reconnaissance.
- Modify cloud resources, repositories, or external systems.
- Send notifications, post comments, or share output to third parties.
- Store, transmit, or process classified information.
- Store, transmit, or process CUI (Controlled Unclassified Information)
  unless the operator has explicitly authorized that data path.

### 2.3 System boundary

```
+----------------------------------------------------------------+
|  Authorization boundary                                        |
|                                                                |
|  +-------------------+   +---------------------+               |
|  |  Developer        |   |  Local filesystem   |               |
|  |  workstation /    |---|  - input files      |               |
|  |  CI runner        |   |  - .env (API key)   |               |
|  +---------+---------+   +---------------------+               |
|            |                                                   |
|            v                                                   |
|  +-------------------+                                         |
|  |  secai CLI        |  parsers, prompt builders, mock mode    |
|  +---------+---------+                                         |
|            |                                                   |
+------------|----------------------------------------------------
             |  TLS 1.2+ over HTTPS                              
             v                                                   
   +---------------------------+                                 
   |  Anthropic Claude API     |  external authorization boundary
   |  (api.anthropic.com)      |                                 
   +---------------------------+                                 
```

Components inside the authorization boundary are owned and operated by
the system operator. The Anthropic Claude API is an **external system**
whose security posture is governed by Anthropic's own controls and
attestations.

### 2.4 Data flow

1. The operator places input files (SARIF, `.tf`, Gitleaks JSON) on
   the local filesystem.
2. The operator invokes `secai` from a shell. The CLI loads the
   `ANTHROPIC_API_KEY` from a local `.env` or process environment.
3. The parser layer reads the input and produces a typed dataclass.
   **Secret values are redacted at parse time** before any other layer
   sees them.
4. The prompt builder layer converts the typed dataclass into a string
   prompt.
5. If `--mock` is set, the deterministic mock response is returned and
   no network call occurs. Otherwise, the prompt is sent to the
   Anthropic Claude API over TLS.
6. The response is rendered as Markdown and printed to stdout, and/or
   saved to a file the operator specified.

### 2.5 Information types and classification

| Information type | Classification | Notes |
|---|---|---|
| SARIF scanner output | Internal | May reference internal source-code paths and rule descriptions. |
| Terraform configuration | Internal | May reference internal resource names. The tool is lightweight pattern-matching only — it does not require credentials. |
| Gitleaks JSON output | Internal / Sensitive | Contains secret values prior to redaction. **Redacted before leaving the parser.** |
| Anthropic API key | Sensitive | Stored in `.env` or environment. Never logged. Never written to reports. |
| Generated Markdown report | Internal | Contains parsed metadata and Claude-generated analysis. Contains no raw secrets. |

## 3. System Categorization (FIPS 199)

| Security objective | Impact | Justification |
|---|---|---|
| Confidentiality | **Low** | The system handles internal but non-classified scanner output. The operator controls what data is submitted. Sensitive material (secrets) is redacted at parse time before leaving the local boundary. |
| Integrity | **Low** | Outputs are advisory Markdown reports. The system performs no automated actions on external state. |
| Availability | **Low** | The system is a developer-invoked CLI with no SLA. `--mock` provides an offline degraded mode if the Claude API is unreachable. |

Overall categorization: **LOW**.

## 4. Roles and Responsibilities

| Role | Responsibility |
|---|---|
| System Owner | Maintains the codebase, reviews PRs, approves dependency updates, owns this SSP. |
| Operator | The individual running the CLI. Responsible for the contents of input files and for ensuring inputs comply with their organization's data-handling policy. |
| Security Reviewer | Periodic review of dependencies, prompt-injection vectors, and the no-leakage invariant. |
| External Provider | Anthropic — operates the Claude API and is responsible for the security of that endpoint. |

## 5. Security Control Implementation Matrix

This section maps NIST SP 800-53 Rev. 5 controls relevant to a
low-impact developer-operated tool, with the implementation status and
notes for each.

Status legend: **Implemented** / **Partial** / **Inherited** / **N/A**.

### 5.1 Access Control (AC)

| Control | Title | Status | Implementation |
|---|---|---|---|
| AC-2 | Account Management | Inherited | No user accounts are managed by this system. Access to the CLI is governed by OS-level file permissions on the workstation. |
| AC-3 | Access Enforcement | Inherited | OS file permissions enforce read access to `.env` and input files. |
| AC-6 | Least Privilege | Implemented | The CLI requires no elevated privileges. It reads only the files the operator specifies. It does not write outside the operator-supplied `--save` path. |
| AC-17 | Remote Access | N/A | The system does not provide remote access. Outbound calls to the Claude API are the only network activity. |
| AC-20 | Use of External Information Systems | Implemented | The Claude API is the only external system. See §6 (external systems) for the supply-chain assessment. |

### 5.2 Awareness and Training (AT)

| Control | Title | Status | Implementation |
|---|---|---|---|
| AT-2 | Literacy Training | Inherited | Operator training is the responsibility of the operator's organization. |
| AT-3 | Role-Based Training | Inherited | Same as AT-2. |

### 5.3 Audit and Accountability (AU)

| Control | Title | Status | Implementation |
|---|---|---|---|
| AU-2 | Event Logging | Partial | The CLI writes report output to stdout and (optionally) to a user-specified file. It does not maintain a separate audit log. The Claude API call is logged by Anthropic on their side per their data-use policy. |
| AU-3 | Content of Audit Records | Partial | Rendered Markdown reports include the timestamp implicit in the filename and the input file name. Operators may capture stdout to a file for an audit trail. |
| AU-9 | Protection of Audit Information | Inherited | If the operator captures output, file-system permissions on that file are the operator's responsibility. |
| AU-12 | Audit Record Generation | Inherited | No system-managed audit log. |

### 5.4 Security Assessment and Authorization (CA)

| Control | Title | Status | Implementation |
|---|---|---|---|
| CA-2 | Control Assessments | Implemented | The test suite asserts the no-leakage invariant for secrets and exercises the full parser pipeline on every CI run. |
| CA-7 | Continuous Monitoring | Partial | GitHub Actions CI runs ruff, mypy, and pytest on every push to `main` and every PR. Dependency-update review is manual. |
| CA-9 | Internal System Connections | N/A | No internal-system connections. |

### 5.5 Configuration Management (CM)

| Control | Title | Status | Implementation |
|---|---|---|---|
| CM-2 | Baseline Configuration | Implemented | The repository at a given commit hash is the baseline. `pyproject.toml` and `requirements.txt` pin direct dependencies. |
| CM-3 | Configuration Change Control | Implemented | All changes flow through pull requests on the `main` branch. CI must pass before merge. |
| CM-6 | Configuration Settings | Implemented | Defaults live in `secai/config.py`. The operator can override the API key via environment variable; no other tunables exist. |
| CM-7 | Least Functionality | Implemented | The CLI exposes exactly four subcommands. Each has a focused scope. There is no plugin or scripting mechanism. |
| CM-8 | System Component Inventory | Implemented | `requirements.txt` (`anthropic`, `python-dotenv`) and `requirements-dev.txt` (`pytest`, `ruff`, `mypy`) constitute the full software bill of materials for this system. |
| CM-10 | Software Usage Restrictions | Implemented | MIT license. Operators are responsible for compliance with Anthropic's terms of use. |

### 5.6 Contingency Planning (CP)

| Control | Title | Status | Implementation |
|---|---|---|---|
| CP-9 | System Backup | Inherited | The system is stateless. Source code lives in the operator's Git remote. |
| CP-10 | System Recovery and Reconstitution | Implemented | Reinstall via `pip install -r requirements.txt` and a fresh `git clone`. No state to restore. |

### 5.7 Identification and Authentication (IA)

| Control | Title | Status | Implementation |
|---|---|---|---|
| IA-2 | Identification and Authentication (Org Users) | Inherited | OS-level identification on the workstation. |
| IA-5 | Authenticator Management | Implemented | The Anthropic API key is the only authenticator the system manages. It is loaded from `.env` or environment, never logged, and never written to reports. Operators are expected to rotate their key per Anthropic's guidance. |

### 5.8 Incident Response (IR)

| Control | Title | Status | Implementation |
|---|---|---|---|
| IR-4 | Incident Handling | Inherited | Operators handle incidents per their organization's IR plan. |
| IR-6 | Incident Reporting | Implemented | `SECURITY.md` documents how to report a vulnerability in this codebase. |

### 5.9 Maintenance (MA)

| Control | Title | Status | Implementation |
|---|---|---|---|
| MA-2 | Controlled Maintenance | Implemented | All maintenance is via PRs that pass CI. |

### 5.10 Media Protection (MP)

| Control | Title | Status | Implementation |
|---|---|---|---|
| MP-6 | Media Sanitization | Inherited | Workstation and removable-media sanitization is the operator's responsibility. |

### 5.11 Physical and Environmental Protection (PE)

All physical controls (PE-1 through PE-23) are **Inherited** from the
operator's facility and workstation hardening posture.

### 5.12 Planning (PL)

| Control | Title | Status | Implementation |
|---|---|---|---|
| PL-2 | System Security Plan | Implemented | This document. |
| PL-4 | Rules of Behavior | Implemented | `DISCLAIMER.md` and `SECURITY.md` document the rules of acceptable use. |

### 5.13 Personnel Security (PS)

All PS controls are **Inherited** from the operator's organization.

### 5.14 Risk Assessment (RA)

| Control | Title | Status | Implementation |
|---|---|---|---|
| RA-3 | Risk Assessment | Implemented | See §7. |
| RA-5 | Vulnerability Monitoring and Scanning | Partial | Dependency review is manual; pinned versions in `requirements.txt` allow reproducible installs. GitHub Dependabot is recommended for downstream consumers. |

### 5.15 System and Services Acquisition (SA)

| Control | Title | Status | Implementation |
|---|---|---|---|
| SA-9 | External System Services | Implemented | The Anthropic Claude API is the only external service. See §6 for the supply-chain assessment. |
| SA-11 | Developer Testing and Evaluation | Implemented | The test suite covers happy paths, edge cases (malformed JSON, missing files, multi-run SARIF, empty inputs), the no-leakage redaction invariant, and CLI mock-mode end-to-end behavior. CI runs ruff, mypy, and pytest. |
| SA-15 | Development Process, Standards, and Tools | Implemented | Python 3.11+, ruff (lint + format), mypy (type check), pytest. Style and type rules pinned in `pyproject.toml`. |

### 5.16 System and Communications Protection (SC)

| Control | Title | Status | Implementation |
|---|---|---|---|
| SC-7 | Boundary Protection | Implemented | The only outbound network call is to `api.anthropic.com` over HTTPS, made by the official `anthropic` Python SDK. `--mock` mode disables this call entirely. |
| SC-8 | Transmission Confidentiality and Integrity | Implemented | All API traffic is TLS 1.2+ via the official Anthropic SDK. |
| SC-12 | Cryptographic Key Establishment and Management | Inherited | TLS key exchange is handled by the Python TLS stack and the `anthropic` SDK. |
| SC-13 | Cryptographic Protection | Inherited | Cryptography is provided by the Python TLS stack. The CLI does not implement its own cryptographic primitives. |
| SC-28 | Protection of Information at Rest | Partial | The `.env` file containing the API key is stored on the operator's workstation. Operators are responsible for full-disk encryption per their organization's policy. |

### 5.17 System and Information Integrity (SI)

| Control | Title | Status | Implementation |
|---|---|---|---|
| SI-2 | Flaw Remediation | Implemented | Fixes ship as PRs that pass CI. Dependency CVEs are reviewed when reported. |
| SI-3 | Malicious Code Protection | Inherited | Workstation AV/EDR is the operator's responsibility. |
| SI-4 | System Monitoring | Inherited | Workstation monitoring is the operator's responsibility. |
| SI-7 | Software, Firmware, and Information Integrity | Partial | The repository is git-signed-commit friendly; consumers should pin to a specific commit hash or release tag. |
| SI-10 | Information Input Validation | Implemented | Every parser validates JSON shape and required fields, raises typed errors on malformed input, and never crashes on the operator's traceback. |
| SI-12 | Information Management and Retention | Inherited | The operator controls retention of input files and saved reports. |

## 6. External Systems and Supply Chain

### 6.1 Anthropic Claude API

- **Endpoint:** `https://api.anthropic.com`
- **Purpose:** LLM inference for triage and summarization tasks.
- **Data transmitted:** Pre-parsed, structured summaries of the
  operator-supplied input. Secret values are **always** redacted
  before transmission.
- **Authentication:** API key loaded from environment / `.env`.
- **Trust basis:** Anthropic's published security posture, including
  SOC 2 attestation and their public data-usage policy. Operators
  must confirm Anthropic's posture meets their organization's
  third-party-vendor requirements before sending any non-public
  data.

### 6.2 Python dependencies

| Package | Purpose | Trust basis |
|---|---|---|
| `anthropic` | Official Anthropic Python SDK | First-party from Anthropic. |
| `python-dotenv` | Load `.env` files | Widely used, MIT-licensed, no native code. |
| `pytest`, `ruff`, `mypy` | Dev-only tooling | Widely used, dev-only, not shipped to runtime. |

Dependency footprint is intentionally minimal so the supply-chain
surface area is small enough to review by eye.

## 7. Risk Assessment

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Operator submits sensitive data to the Claude API. | Medium | High | `DISCLAIMER.md` and `SECURITY.md` explicitly warn against this. `--mock` mode allows the operator to demo and CI-test without ever calling the API. |
| Secret value leaks into a generated report or log. | Low | High | Parse-time redaction is the only path through which Gitleaks data enters the system. The test suite asserts that no raw secret reaches the report via `repr()`/`str()` of the parsed report. |
| Prompt injection from a crafted SARIF or Terraform file influences Claude's output. | Low | Low | The system is advisory. Outputs are read by humans, not executed. Prompt builders structure inputs into clearly-delimited sections with explicit instructions; raw input is never passed through verbatim as instructions. |
| API key exposure. | Low | Medium | Key loaded from environment or `.env` only; never logged; `.env` is git-ignored. Operators must keep the workstation secured. |
| Supply-chain compromise of a Python dependency. | Low | Medium | Dependency set is minimal (2 runtime, 3 dev). Pin versions in `requirements.txt`. Recommend Dependabot / Renovate for downstream consumers. |
| Stale CVE / Terraform pattern detection. | Medium | Low | The Terraform reviewer is explicitly described as lightweight; output always recommends verification against Checkov / tfsec / `terraform validate`. CVE summarizer disclaims itself when no context file is supplied. |
| Outage of the Claude API. | Medium | Low | `--mock` mode provides offline operation for demos, CI, and onboarding. |

## 8. Continuous Monitoring Strategy

| Activity | Frequency | Owner |
|---|---|---|
| CI: ruff (lint + format), mypy, pytest | Every push and PR | GitHub Actions |
| Dependency review for advisories | Monthly | System Owner |
| Test-suite expansion as new edge cases are reported | As needed | System Owner |
| SSP review and update | Annually or on material change | System Owner |
| External-system (Anthropic) policy review | Annually | System Owner |

## 9. Plan of Action and Milestones (POA&M)

| ID | Item | Status | Target | Notes |
|---|---|---|---|---|
| POAM-001 | Add SBOM generation (CycloneDX or SPDX) to CI | Open | Next minor release | Useful for downstream consumers running in regulated environments. |
| POAM-002 | Add a `--no-network` lint check to confirm `--mock` runs make zero outbound calls | Open | Next minor release | Defense-in-depth verification of the mock invariant. |
| POAM-003 | Document a recommended Dependabot configuration in the README | Open | Next minor release | Helps downstream consumers stay on top of CVEs in `anthropic` / `python-dotenv`. |
| POAM-004 | Add structured (JSON) optional output format for downstream tooling | Open | Future | Currently only Markdown is emitted. JSON output would make CI integration easier. |
| POAM-005 | Add commit-signing requirement to CONTRIBUTING guidance | Open | Future | Strengthens SI-7 (Software/Information Integrity) for security-sensitive consumers. |

## 10. Authorization Status

This SSP represents a **self-attested** description of the system's
security posture. It is **not** an Authority To Operate (ATO) issued
under FedRAMP, RMF, DoD RMF, or any equivalent process. Operators
deploying this tool in regulated environments are responsible for
incorporating its security posture into their own authorization
package.

## 11. Document History

| Version | Date | Author | Notes |
|---|---|---|---|
| 1.0 | 2026-05-14 | System Owner | Initial issuance. |
