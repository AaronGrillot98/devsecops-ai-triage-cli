"""Lightweight HCL reader for Terraform security review.

This is intentionally not a full HCL parser. It uses block detection and
targeted regexes to extract resource/data/variable/provider blocks and to
flag a fixed set of well-known risk patterns with their line numbers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


class TerraformReadError(ValueError):
    """Raised when the input path cannot be read."""


@dataclass
class TerraformResource:
    """One block from a .tf file."""

    block_type: str  # "resource", "data", "variable", "provider"
    type_label: str  # e.g. "aws_s3_bucket"; for variable/provider this is the name.
    name: str  # local name for resource/data; empty for provider.
    start_line: int
    end_line: int
    body: str
    file: str


@dataclass
class TerraformRisk:
    """One detected risk inside a Terraform configuration."""

    category: str  # public_exposure, iam, encryption, logging, hardcoded_secret
    severity: str  # critical, high, medium, low
    line_number: int
    description: str
    resource_ref: str  # "aws_s3_bucket.public_assets" or "(module-wide)"
    file: str


@dataclass
class TerraformReport:
    """Aggregated parse + risk-detection result."""

    resources: list[TerraformResource]
    risk_findings: list[TerraformRisk]
    summary_stats: dict[str, dict[str, int]] = field(default_factory=dict)


_BLOCK_HEADER_RE = re.compile(
    r'^\s*(resource|data|variable|provider)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{',
    re.MULTILINE,
)

_SENSITIVE_PORTS = {22, 23, 3389, 3306, 5432, 6379, 27017, 9200, 1433}

_HARDCODED_SECRET_PATTERNS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key prefix"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "GitHub personal access token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "GitHub fine-grained PAT"),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "OpenAI-style API key"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
]


def read_terraform(path: str | Path) -> TerraformReport:
    """Read a .tf file or directory of .tf files into a TerraformReport."""
    target = Path(path)
    if not target.exists():
        raise TerraformReadError(f"Terraform path not found: {target}")

    files: list[Path] = []
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = sorted(p for p in target.iterdir() if p.is_file() and p.suffix == ".tf")
        if not files:
            return TerraformReport(resources=[], risk_findings=[], summary_stats={})
    else:
        raise TerraformReadError(f"Path is neither a file nor a directory: {target}")

    all_resources: list[TerraformResource] = []
    all_risks: list[TerraformRisk] = []
    has_cloudtrail = False
    has_config_recorder = False

    for file in files:
        try:
            text = file.read_text(encoding="utf-8")
        except OSError as exc:
            raise TerraformReadError(f"Could not read {file}: {exc}") from exc

        blocks = _extract_blocks(text, str(file))
        all_resources.extend(blocks)

        for block in blocks:
            if block.block_type == "resource":
                if block.type_label == "aws_cloudtrail":
                    has_cloudtrail = True
                if block.type_label == "aws_config_configuration_recorder":
                    has_config_recorder = True
                all_risks.extend(_inspect_resource(block))
            if block.block_type == "variable":
                all_risks.extend(_inspect_variable(block))

        # File-level secret sweep catches secrets in spots blocks don't reach
        # (locals, raw strings inside provider configuration, etc.).
        all_risks.extend(_scan_for_hardcoded_secrets(text, str(file)))

    if all_resources and not has_cloudtrail:
        all_risks.append(
            TerraformRisk(
                category="logging",
                severity="medium",
                line_number=0,
                description=(
                    "No aws_cloudtrail resource declared. CloudTrail provides the audit "
                    "history needed for incident response."
                ),
                resource_ref="(module-wide)",
                file=str(files[0]),
            )
        )
    if all_resources and not has_config_recorder:
        all_risks.append(
            TerraformRisk(
                category="logging",
                severity="low",
                line_number=0,
                description=(
                    "No aws_config_configuration_recorder declared. AWS Config tracks "
                    "configuration drift on regulated resources."
                ),
                resource_ref="(module-wide)",
                file=str(files[0]),
            )
        )

    summary_stats = _build_summary(all_resources, all_risks)
    return TerraformReport(
        resources=all_resources,
        risk_findings=all_risks,
        summary_stats=summary_stats,
    )


def _extract_blocks(text: str, file: str) -> list[TerraformResource]:
    """Pull every top-level resource/data/variable/provider block out of text."""
    blocks: list[TerraformResource] = []
    for match in _BLOCK_HEADER_RE.finditer(text):
        block_type = match.group(1)
        first_label = match.group(2)
        second_label = match.group(3) or ""
        if block_type in ("resource", "data"):
            type_label = first_label
            name = second_label
        else:
            type_label = first_label
            name = ""

        # Walk braces from the opening { to find the matching close.
        open_index = match.end() - 1
        end_index = _find_matching_brace(text, open_index)
        if end_index is None:
            continue
        body = text[match.end() : end_index]
        start_line = text.count("\n", 0, match.start()) + 1
        end_line = text.count("\n", 0, end_index) + 1
        blocks.append(
            TerraformResource(
                block_type=block_type,
                type_label=type_label,
                name=name,
                start_line=start_line,
                end_line=end_line,
                body=body,
                file=file,
            )
        )
    return blocks


def _find_matching_brace(text: str, open_index: int) -> int | None:
    """Find the index of the closing `}` that matches an opening `{`."""
    depth = 0
    in_string = False
    string_char = ""
    i = open_index
    while i < len(text):
        ch = text[i]
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == string_char:
                in_string = False
        else:
            if ch in ('"', "'"):
                in_string = True
                string_char = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return None


def _inspect_resource(block: TerraformResource) -> list[TerraformRisk]:
    """Apply each well-known risk check to a resource block."""
    risks: list[TerraformRisk] = []
    ref = f"{block.type_label}.{block.name}" if block.name else block.type_label

    # Public S3 ACLs.
    if block.type_label == "aws_s3_bucket":
        m = re.search(r'acl\s*=\s*"(public-read(?:-write)?)"', block.body)
        if m:
            line = block.start_line + block.body[: m.start()].count("\n")
            risks.append(
                TerraformRisk(
                    category="public_exposure",
                    severity="critical" if "write" in m.group(1) else "critical",
                    line_number=line,
                    description=f'S3 bucket configured with acl = "{m.group(1)}".',
                    resource_ref=ref,
                    file=block.file,
                )
            )
        if "server_side_encryption_configuration" not in block.body:
            risks.append(
                TerraformRisk(
                    category="encryption",
                    severity="high",
                    line_number=block.start_line,
                    description=(
                        "S3 bucket has no server_side_encryption_configuration block. "
                        "Add SSE-S3 or SSE-KMS at a minimum."
                    ),
                    resource_ref=ref,
                    file=block.file,
                )
            )

    # Open security group ingress.
    if block.type_label == "aws_security_group":
        for ing in re.finditer(r"ingress\s*\{([^}]*)\}", block.body, re.DOTALL):
            ing_body = ing.group(1)
            if "0.0.0.0/0" not in ing_body:
                continue
            port_match = re.search(r"from_port\s*=\s*(\d+)", ing_body)
            port = int(port_match.group(1)) if port_match else None
            line = block.start_line + block.body[: ing.start()].count("\n")
            severity = "high" if port in _SENSITIVE_PORTS else "medium"
            port_text = f"port {port}" if port is not None else "an unspecified port"
            risks.append(
                TerraformRisk(
                    category="public_exposure",
                    severity=severity,
                    line_number=line,
                    description=f"Security group allows 0.0.0.0/0 ingress on {port_text}.",
                    resource_ref=ref,
                    file=block.file,
                )
            )

    # Wildcard IAM policy actions or resources. Match both JSON-string form
    # ("Action": "*") and HCL bare-key form (Action = "*") because both
    # appear inside jsonencode({...}) blocks.
    if block.type_label in ("aws_iam_policy", "aws_iam_role_policy"):
        for pattern, kind in (
            (r'"Action"\s*:\s*"\*"', "Action"),
            (r'"Resource"\s*:\s*"\*"', "Resource"),
            (r'\bAction\s*=\s*"\*"', "Action"),
            (r'\bResource\s*=\s*"\*"', "Resource"),
        ):
            m = re.search(pattern, block.body)
            if m:
                line = block.start_line + block.body[: m.start()].count("\n")
                risks.append(
                    TerraformRisk(
                        category="iam",
                        severity="high",
                        line_number=line,
                        description=f'IAM policy uses wildcard "{kind}": "*".',
                        resource_ref=ref,
                        file=block.file,
                    )
                )

    # Missing RDS encryption.
    if block.type_label == "aws_db_instance" and "storage_encrypted" not in block.body:
        risks.append(
            TerraformRisk(
                category="encryption",
                severity="medium",
                line_number=block.start_line,
                description="RDS instance does not set storage_encrypted = true.",
                resource_ref=ref,
                file=block.file,
            )
        )

    return risks


def _inspect_variable(block: TerraformResource) -> list[TerraformRisk]:
    """Look for secrets in variable defaults."""
    risks: list[TerraformRisk] = []
    default_match = re.search(r"default\s*=\s*\"([^\"]*)\"", block.body)
    if not default_match:
        return risks
    value = default_match.group(1)
    for pattern, label in _HARDCODED_SECRET_PATTERNS:
        if pattern.search(value):
            line = block.start_line + block.body[: default_match.start()].count("\n")
            risks.append(
                TerraformRisk(
                    category="hardcoded_secret",
                    severity="critical",
                    line_number=line,
                    description=f"Variable default appears to contain a {label}.",
                    resource_ref=f"variable.{block.type_label}",
                    file=block.file,
                )
            )
            break
    return risks


def _scan_for_hardcoded_secrets(text: str, file: str) -> list[TerraformRisk]:
    """Sweep the whole file text for credential-looking strings."""
    risks: list[TerraformRisk] = []
    for pattern, label in _HARDCODED_SECRET_PATTERNS:
        for m in pattern.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            risks.append(
                TerraformRisk(
                    category="hardcoded_secret",
                    severity="critical",
                    line_number=line,
                    description=f"Possible {label} embedded in configuration text.",
                    resource_ref="(file-level)",
                    file=file,
                )
            )
    return risks


def _build_summary(
    resources: list[TerraformResource], risks: list[TerraformRisk]
) -> dict[str, dict[str, int]]:
    """Build the resource-count and risk-count summaries."""
    resource_counts: dict[str, int] = {}
    for resource in resources:
        if resource.block_type == "resource":
            resource_counts[resource.type_label] = resource_counts.get(resource.type_label, 0) + 1
    risk_counts: dict[str, int] = {}
    for risk in risks:
        risk_counts[risk.category] = risk_counts.get(risk.category, 0) + 1
    return {"resources_by_type": resource_counts, "risks_by_category": risk_counts}
