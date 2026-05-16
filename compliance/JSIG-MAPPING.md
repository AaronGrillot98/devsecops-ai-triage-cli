# JSIG Cross-Walk and Tailoring Notes

**Document version:** 1.0
**Last updated:** 2026-05-15
**Companion to:** [`../SSP.md`](../SSP.md)
**Authority basis:** Joint SAP Implementation Guide (JSIG), Rev. 4 (Apr 2016)
structure, applied as a tailoring overlay on the NIST SP 800-53 Rev. 5
baseline used by the SSP.

> **Distribution.** This document discusses JSIG **structure and topics**
> only. JSIG itself is For Official Use Only; control text is not
> reproduced here. References below cite JSIG control identifiers and
> the publicly-discussed shape of the document, not its language.

---

## 1. Purpose

The SSP demonstrates that `devsecops-ai-triage-cli` implements an
800-53 low-baseline set of controls suitable for a commercial,
internet-connected developer tool. This document answers the next
question: **what would it take to operate this tool, or a derived
internal variant, inside a Special Access Program (SAP) environment
governed by JSIG?**

It is **not** an attestation that the system is SAP-authorizable today.
It is a defensible engineering analysis written in the same form an
ISSO would produce when evaluating a commercial product for inclusion
in a JSIG-accredited boundary.

## 2. JSIG in Context

JSIG is the implementation guide that operationalizes the NIST Risk
Management Framework (RMF) for the SAP community. Its lineage:

```
   NIST SP 800-37   ----------+
   (RMF process)              |
                              v
   NIST SP 800-53 Rev. X      +--->   JSIG  (SAP overlay + tailoring)
   (control catalog)          |       Rev. 4, Apr 2016, with subsequent
                              |       interim updates from DoD SAPCO
   ICD 503 / CNSSI 1253  -----+
   (IC categorization)
```

Practically:

- **Catalog reuse.** JSIG draws its control catalog from 800-53. A
  control like AC-2 in 800-53 is AC-2 in JSIG.
- **Overlay tailoring.** JSIG applies a SAP-specific overlay that
  *raises* the baseline, *adds* SAP-only enhancements, and
  *constrains* options 800-53 leaves open.
- **Protection-level structure.** JSIG classifies the information
  system by a confidentiality / integrity / availability triple and
  by SAP-specific need-to-know enforcement requirements. The triple
  selects the baseline; the SAP overlay applies on top of it.
- **Process integration.** JSIG defines a SAP-specific A&A process,
  role set (PSO, AO, SCA, ISSM, ISSO), continuous monitoring cadence,
  and incident-reporting paths into SAPCO.

JSIG and the commercial NIST baseline share most control IDs but
diverge sharply in where the *bar* sits. The remaining sections name
the divergences that matter for this tool.

## 3. Assumed Deployment Profile

For the purposes of this cross-walk, assume:

| Attribute | Value |
|---|---|
| Hypothetical SAP environment | A program operating at SECRET/SAP-NF |
| Facility | A Special Access Program Facility (SAPF) accredited for the program |
| Network | Air-gapped enclave (no commercial internet egress) |
| Information categorization (CIA) | Moderate / Moderate / Low |
| Operating mode | Strictly defensive triage on program scanner output |
| Anthropic Claude API | **Not reachable.** Tool runs in `--mock` mode or against a future on-premises model proxy. |

This profile drives the control deltas in §5.

## 4. Material Differences JSIG Introduces

The deltas that matter for this tool are concentrated in seven areas:

1. **Boundary protection (SC-7).** JSIG assumes physical air-gap as
   the default boundary control. Any data path crossing classification
   boundaries requires an accredited Cross-Domain Solution (CDS); a
   TLS-protected commercial API egress is not a substitute.
2. **Audit (AU family).** JSIG raises audit-event scope and retention
   well beyond the 800-53 low baseline. The toolchain that runs this
   CLI in a SAPF must integrate with the program's SIEM (typically
   Splunk Enterprise on a classified-side license).
3. **Access enforcement (AC-3, AC-6, AC-21).** Need-to-know enforcement
   is formal and audited in JSIG. Possession of clearance does not
   imply access; access requires SAP indoctrination and a program
   access request approved by the PSO.
4. **Configuration management (CM-2, CM-3, CM-6, CM-7).** Configuration
   baselines are formally approved by the program's Change Control
   Board (CCB). DISA STIGs are typically applied as the OS baseline,
   verified via SCAP Compliance Checker (SCC) or equivalent.
5. **Media protection (MP-2, MP-4, MP-5, MP-6, MP-7).** Storage media
   carry program markings, controlled distribution, and accredited
   sanitization or destruction. A `--save outputs/foo.md` invocation
   that produces an artifact on classified storage triggers the full
   MP control set on that artifact.
6. **Incident response (IR-4, IR-6, IR-8).** JSIG IR plans report into
   SAPCO with defined notification timelines (typically a 24-hour
   initial report for spillage involving SAP material).
7. **Continuous monitoring (CA-7, RA-5, SI-2, SI-4).** ConMon under
   JSIG is a structured program with monthly/quarterly artifacts, not
   a "we run CI" arrangement. SCA review cadence is defined in the
   program's Security Plan and ConMon Strategy.

## 5. Control-Family Cross-Walk

For each control family, the matrix below shows:

- **SSP status** — current implementation status from `SSP.md`.
- **JSIG delta** — the additional bar JSIG imposes for the assumed
  deployment profile.
- **Gap** — what would need to change to operate this tool under
  JSIG in a SAPF.

### 5.1 Access Control (AC)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| AC-2 | Inherited | Account approval flows through PSO; periodic recertification | Inherit from program AC plan; not a tool change. |
| AC-3 | Inherited | Mandatory access control on the host (SELinux enforcing); audit on every access | Document RHEL/SELinux confinement (see `RHEL-SELINUX-DEPLOYMENT.md` when added). |
| AC-6 | Implemented | Least privilege enforced and audited; privileged actions logged | Tool already requires no elevated privilege. Document this explicitly in the program SSP-derived artifact. |
| AC-17 | N/A | Remote access generally prohibited in SAPF | No change; tool has no remote access surface. |
| AC-20 | Implemented (commercial) | **Material delta.** External system use (Anthropic API) is not permissible from a SAP enclave. | Operate exclusively via `--mock`, or substitute an on-premises model proxy authorized by the program AO. |
| AC-21 | N/A | Information sharing requires explicit need-to-know workflow | Out of tool scope; program AC plan governs. |

### 5.2 Audit and Accountability (AU)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| AU-2 | Partial | JSIG audit baseline is substantially wider — logon, privilege use, object access, policy change, account management | Forward host audit (auditd) to program SIEM (Splunk). Tool itself emits report content to stdout; capture via shell wrapper. |
| AU-3 | Partial | Audit records must include subject, action, object, outcome, source — STIG-mandated content | Inherit from host audit policy. |
| AU-4 | N/A → Implemented (host) | Audit storage sized to retention requirement | Inherit from host; document expected log volume from this CLI's invocations. |
| AU-6 | N/A → Implemented (program) | SCA or ISSM reviews audit records on a defined cadence | Inherit; the CLI's actions appear in host audit. |
| AU-9 | Inherited | Audit data is integrity-protected; modification requires privileged role | Inherit from program audit pipeline. |
| AU-11 | Inherited | Retention defined by program; commonly 1 year online / 7 years archive | Inherit; this CLI has no separate audit store. |
| AU-12 | Inherited | Audit generation enabled on all system components | Inherit from host. |

### 5.3 Security Assessment and Authorization (CA)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| CA-2 | Implemented (commercial CI) | Independent assessment by an SCA, not the developer | Engage program SCA; submit CI evidence as supporting artifact only. |
| CA-3 | N/A | Authorization for every system interconnection | If a future on-prem model proxy is added, the proxy/CLI interface requires an Interconnection Security Agreement (ISA). |
| CA-5 | Partial → Implemented | Formal POA&M tracked in the program's GRC tool (eMASS, Xacta, or program-specific) | Migrate the existing `SSP.md §9` POA&M into the program GRC. |
| CA-6 | N/A | Formal AO signature on the ATO | Out of scope until A&A is initiated. |
| CA-7 | Partial | Defined ConMon strategy with monthly / quarterly / annual artifacts | Adopt the program ConMon strategy; the CLI's CI feeds the monthly vulnerability artifact. |
| CA-9 | N/A | Approval required for any internal system connection | See CA-3. |

### 5.4 Configuration Management (CM)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| CM-2 | Implemented | Approved baseline per CCB; STIG'd OS underneath | Pin a tool version; install on a STIG'd RHEL host. |
| CM-3 | Implemented | All changes flow through CCB | Operationally this means tool upgrades require a CCB ticket on the SAP side. |
| CM-6 | Implemented | Settings benchmark to DISA STIG / SCC | Tool has minimal config surface (`config.py`, `.env`). Document the four settings in the program SSP. |
| CM-7 | Implemented | Least functionality enforced; allowlist of installed software | Inventory: the tool ships with `anthropic` + `python-dotenv` runtime deps. Confirm allowlist coverage. |
| CM-8 | Implemented | Hardware/software inventory in the program's CMDB | Pin all transitive Python deps via `pip freeze` for the program build. |
| CM-10 | Implemented | Software usage restrictions per program policy | MIT license already permissive; program legal review still required. |

### 5.5 Contingency Planning (CP)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| CP-2 | Inherited | Documented program-level contingency plan | Inherit. |
| CP-9 | Inherited | Backup cadence per program | The tool is stateless; reinstall via pinned wheels from the program's offline mirror. |
| CP-10 | Implemented | Recovery procedure tested annually | Trivial for this tool; included in program CP test plan. |

### 5.6 Identification and Authentication (IA)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| IA-2 | Inherited | PIV / CAC + DoD PKI for user authentication | Inherit from host. |
| IA-5 | Implemented | Authenticator management per JSIG IA baseline | The Anthropic API key is the only authenticator the tool manages. In the SAP profile, the key is unused (mock mode) or replaced with a credential to the on-prem proxy. |

### 5.7 Incident Response (IR)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| IR-4 | Inherited (commercial) | **Material delta.** IR plan must define spillage response, SAPCO notification path, and 24-hour initial report. | Author a program-aligned IR plan (separately tracked). The tool's role is to *detect* findings, not handle classified IR — but its outputs may seed an IR ticket. |
| IR-6 | Implemented (commercial reporting) | SAPCO notification, not GitHub issue | Replace the public `SECURITY.md` channel with the program PSO/ISSM contact when deployed under JSIG. |
| IR-8 | Partial | Program IR plan; tested annually | Inherit from program. |

### 5.8 Maintenance (MA)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| MA-2 | Implemented | Controlled maintenance; escorted vendor access if applicable | Tool is software-only; in-program updates flow through the offline wheel mirror. |
| MA-3 | N/A | Maintenance tools require approval | The tool's dev-deps (`pytest`, `ruff`, `mypy`) are dev-only and would not ship to the SAP enclave. |

### 5.9 Media Protection (MP)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| MP-2 | Inherited | Access to program media restricted | Inherit. |
| MP-4 | Inherited | Marked storage; chain of custody | A `--save report.md` artifact on classified storage carries program markings; tool produces the content, the host's marking convention handles the rest. |
| MP-6 | Inherited | Approved sanitization (NSA EPL) | Inherit. |
| MP-7 | Inherited | Removable media restrictions | Inherit. |

### 5.10 Physical and Environmental Protection (PE)

All PE controls are **inherited from the SAPF accreditation** (PE-2,
PE-3, PE-4, PE-5, PE-6, PE-8, PE-13, PE-14, PE-19 emanations / TEMPEST).
The tool has no PE surface of its own.

### 5.11 Planning (PL)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| PL-2 | Implemented | Program SSP, not commercial SSP | Re-base this SSP into the program's SSP template (typically eMASS-ingestable XML or program-specific Word/PDF). |
| PL-4 | Implemented | Rules of Behavior signed at SAP indoctrination | Inherit; the program ROB supersedes `DISCLAIMER.md`. |

### 5.12 Risk Assessment (RA)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| RA-3 | Implemented | Formal risk assessment by SCA or ISSM, not developer self-attestation | Replace SSP §7 with the program risk register entries that cover this tool. |
| RA-5 | Partial | Authenticated vulnerability scans with ACAS / Tenable.sc / equivalent, on the program's defined cadence | Tool itself becomes a *scan target* (Python install on the host). The host is scanned; the tool inherits. |

### 5.13 System and Services Acquisition (SA)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| SA-4 | N/A → Implemented | Security requirements in the acquisition contract | If the program acquires the tool, contractual SBOM and provenance requirements apply. |
| SA-9 | Implemented (commercial) | **Material delta.** External services either denied or covered by an authorized CDS. | Anthropic API is not used. `--mock` mode is the SAP-side mode. |
| SA-10 | Partial | Developer configuration management; signed releases | Adopt signed git tags and signed wheels for releases destined for SAP environments. |
| SA-11 | Implemented | Developer security testing per JSIG (often layered with DT&E) | Existing test suite is a starting artifact; SCA may require additional fuzz / negative-case testing. |
| SA-15 | Implemented | Development process, standards, and tools approved | Ruff / mypy / pytest are commercially common; document them in the program SA-15 artifact. |
| SA-22 | N/A | Unsupported components prohibited | Pin to a supported Python release (currently 3.11+). |

### 5.14 System and Communications Protection (SC)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| SC-7 | Implemented (commercial boundary = TLS to Anthropic) | **Material delta.** Air-gap boundary; no commercial TLS egress permitted. | Operate `--mock` only. If a future on-prem proxy is added, scope its boundary separately. |
| SC-8 | Inherited | FIPS 140-3-validated cryptographic modules for any in-enclave traffic | Inherit from host crypto stack (RHEL FIPS mode). |
| SC-12 | Inherited | DoD PKI for any key establishment that occurs | N/A in `--mock`. |
| SC-13 | Inherited | FIPS-validated algorithms only | Inherit from host. |
| SC-28 | Partial | Data at rest encrypted (LUKS / equivalent), keys escrowed per program | Inherit from host. The tool stores no state of its own beyond saved reports. |

### 5.15 System and Information Integrity (SI)

| Control | SSP status | JSIG delta | Gap |
|---|---|---|---|
| SI-2 | Implemented | Patch management cadence defined by program; vendor advisories monitored | Track CVEs in `anthropic`, `python-dotenv`, and Python itself on the program cadence. |
| SI-3 | Inherited | Endpoint malicious-code protection on the host | Inherit. |
| SI-4 | Partial | HIDS/HBSS-equivalent on host; SIEM correlation | Inherit. Tool emissions appear in the SIEM through host audit. |
| SI-7 | Partial | Software integrity verified at install; signed packages required | Ship signed wheels for SAP destinations; verify checksum at install. |
| SI-10 | Implemented | Input validation on every interface | Already implemented in the parsers. Re-evidence under SI-10 for the program assessment. |
| SI-12 | Inherited | Retention of generated artifacts per program policy | Inherit. |

## 6. JSIG-Unique Implementation Considerations

The deltas above name *what* changes. This section names *how* the
changes are typically realized.

### 6.1 Air-gap operation

The tool's `--mock` mode is the air-gap mode. It runs the full parser
pipeline (and therefore proves the parsers are correct on the program's
own scanner output) without making any network call. The deterministic
mock responses in `secai/mock_responses.py` give a stable, signed-off
output baseline that the SCA can review once.

A future enhancement for SAP deployments would be an on-premises model
proxy — the CLI would point at the proxy via a configuration knob, and
the proxy would be authorized as part of the program's information
system boundary.

### 6.2 STIG / SCC baseline

The tool runs on the host. The host carries the STIG. Typical deployment:

- RHEL 8 or 9 STIG applied (DISA), verified with SCC.
- Python 3.11+ installed from the program's offline RPM mirror.
- Wheels for `anthropic`, `python-dotenv` installed from the program's
  offline wheel mirror (no live `pypi.org` access).
- SELinux **enforcing**; the CLI runs in an unprivileged user
  context with the default `user_u` confinement.

### 6.3 SAPF physical layer

PE controls are inherited from the SAPF. Of note: TEMPEST / emanations
(PE-19) is satisfied by the SAPF construction, not by anything the
tool does. The tool does not need to be evaluated against TEMPEST in
its own right.

### 6.4 Cross-Domain considerations

If a program needs to transfer scanner output from a higher-side
enclave to a lower-side review team (or vice versa), an accredited
**Cross-Domain Solution (CDS)** moves the data. The tool's role
remains the same on either side — it parses and triages. Crossing
the boundary is the CDS's job, governed by SC-7 and the program's
CDS authorization.

### 6.5 Privileged access and separation of duties

JSIG enforces separation of duties between the ISSO (operates the
system) and the SCA (assesses it). The tool fits this model
cleanly: the ISSO runs `secai`, captures output, files it as evidence;
the SCA reads the evidence and signs the assessment.

### 6.6 Two-person integrity (TPI)

TPI is required for specific actions in some SAP programs
(typically key handling, code signing, classified-side approvals).
Tool itself does not perform TPI-gated actions. If a future deployment
adds an on-prem model proxy with its own credentials, the credential
issuance for that proxy would inherit the program's TPI requirement.

## 7. Roles Under JSIG

| Role | Definition | Tool-specific responsibility |
|---|---|---|
| **PSO** (Program Security Officer) | Owns the SAP security posture for the program. | Approves the tool's inclusion in the program boundary; signs off on this cross-walk. |
| **AO** (Authorizing Official) | Issues the ATO. | Signs the formal authorization that includes this tool. |
| **SCA** (Security Control Assessor) | Independent assessment. | Reviews the tool's evidence (test suite, SSP, this cross-walk, ConMon artifacts) and recommends an authorization decision to the AO. |
| **ISSM** (Information System Security Manager) | Program-level security manager. | Aggregates ISSO inputs; owns the program SSP and POA&M. |
| **ISSO** (Information System Security Officer) | Day-to-day system security. | Operates the tool, captures audit and ConMon artifacts, escalates findings to the ISSM. |

## 8. A&A Process Notes

For this tool to be authorized under JSIG, the A&A pipeline would look
like:

1. **Categorize.** Confirm CIA = M/M/L applies in the program context.
2. **Select.** Apply the JSIG baseline appropriate for the program's
   protection level.
3. **Implement.** Deploy the tool per §6 above (STIG'd RHEL, offline
   wheels, `--mock` only). Capture the SSP delta as the program SSP
   appendix for this component.
4. **Assess.** SCA reviews evidence: this cross-walk, the SSP, the
   test suite output, the SBOM, and the host's STIG scan.
5. **Authorize.** AO signs the ATO (or denies / conditions). Tool
   becomes a covered component of the authorized boundary.
6. **Monitor.** ConMon strategy (CA-7) runs continuously: monthly
   vulnerability scans on the host, quarterly POA&M review, annual
   SSP review.

## 9. Specific Gaps for SAP Deployment

| # | Gap | Resolution |
|---|---|---|
| 1 | `AC-20`: External system use is not permitted. | Run in `--mock` mode, or substitute an on-premises authorized model proxy. |
| 2 | `SC-7`: TLS egress to `api.anthropic.com` violates the air-gap. | Same as #1. |
| 3 | `CM-6`: Settings baseline must be CCB-approved. | Submit `config.py` defaults to the program CCB. |
| 4 | `AU-2`: Audit-event scope must meet the JSIG baseline, not commercial. | Forward host audit to program SIEM; document expected events emitted during CLI runs. |
| 5 | `IR-4`: IR plan must define SAPCO notification timeline. | See `INCIDENT-RESPONSE-PLAN.md` (commercial baseline); program plan supersedes. |
| 6 | `SI-7`: Software integrity verified at install. | Ship signed git tags; verify wheel checksums at install on the program mirror. |
| 7 | `CA-2`: Independent assessment required. | Submit the tool to the program SCA, not self-attestation. |
| 8 | `RA-5`: Authenticated vulnerability scans on the host. | Inherit from program's ACAS / Tenable scanning. |
| 9 | `SA-4`: SBOM required at acquisition. | Generate CycloneDX or SPDX SBOM as part of the release pipeline (tracked in SSP POA&M-001). |

## 10. Out of Scope for This Cross-Walk

The following are intentionally **not** addressed here because they are
program-specific, classified, or owned by other artifacts:

- Specific protection level (PL) selection.
- Specific A&A boundary diagram for the hypothetical program.
- TEMPEST zoning analysis for the deployment SAPF.
- Cross-domain transfer reciprocity arrangements.
- ICD 503 specific intel-community considerations (if dual-accredited).
- Program-specific overlays (program-unique enhancements beyond JSIG).

## 11. References (Structure, Not Text)

- **NIST SP 800-37 Rev. 2** — RMF process (public).
- **NIST SP 800-53 Rev. 5** — Catalog (public).
- **NIST SP 800-53A** — Assessment procedures (public).
- **CNSSI 1253** — Categorization for national-security systems (public).
- **ICD 503** — Intelligence community IT systems security risk management.
- **JSIG Rev. 4 (Apr 2016)** — FOUO; structural references only in this document.
- **DISA STIGs** — RHEL 8/9 STIG, application security STIGs (public).
- **DoD SAPCO** — Owning authority for JSIG and the SAP A&A process.

## 12. Document History

| Version | Date | Author | Notes |
|---|---|---|---|
| 1.0 | 2026-05-15 | System Owner | Initial issuance; companion to SSP v1.0. |
