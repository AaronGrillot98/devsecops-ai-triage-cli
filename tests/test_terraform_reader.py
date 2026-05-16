"""Tests for the Terraform reader and risk detector."""

from __future__ import annotations

from secai.parsers.terraform_reader import read_terraform


def _write(path, body):
    path.write_text(body, encoding="utf-8")


def test_happy_path_sample(sample_terraform_path):
    report = read_terraform(sample_terraform_path)
    assert len(report.resources) >= 5
    categories = {r.category for r in report.risk_findings}
    assert {"public_exposure", "iam", "encryption", "logging"}.issubset(categories)


def test_public_s3_detection(tmp_path):
    tf = tmp_path / "bucket.tf"
    _write(
        tf,
        'resource "aws_s3_bucket" "x" {\n  bucket = "demo"\n  acl    = "public-read"\n}\n',
    )
    report = read_terraform(tf)
    public = [r for r in report.risk_findings if r.category == "public_exposure"]
    assert public, "expected at least one public_exposure finding"
    assert public[0].line_number >= 1


def test_open_security_group_detection(tmp_path):
    tf = tmp_path / "sg.tf"
    _write(
        tf,
        'resource "aws_security_group" "x" {\n'
        '  name = "x"\n'
        "  ingress {\n"
        "    from_port   = 22\n"
        "    to_port     = 22\n"
        '    protocol    = "tcp"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }\n"
        "}\n",
    )
    report = read_terraform(tf)
    assert any(
        r.category == "public_exposure" and "0.0.0.0/0" in r.description
        for r in report.risk_findings
    )


def test_wildcard_iam_detection(tmp_path):
    tf = tmp_path / "iam.tf"
    _write(
        tf,
        'resource "aws_iam_policy" "x" {\n'
        '  name   = "x"\n'
        "  policy = jsonencode({\n"
        '    Statement = [ { Effect = "Allow", Action = "*", Resource = "*" } ]\n'
        "  })\n"
        "}\n",
    )
    report = read_terraform(tf)
    iam_risks = [r for r in report.risk_findings if r.category == "iam"]
    assert len(iam_risks) >= 1


def test_missing_encryption_detection(tmp_path):
    tf = tmp_path / "bucket.tf"
    _write(
        tf,
        'resource "aws_s3_bucket" "x" {\n  bucket = "demo"\n}\n',
    )
    report = read_terraform(tf)
    assert any(r.category == "encryption" for r in report.risk_findings)


def test_clean_file(tmp_path):
    tf = tmp_path / "clean.tf"
    _write(
        tf,
        'resource "aws_s3_bucket" "x" {\n'
        '  bucket = "ok"\n'
        "  server_side_encryption_configuration {\n"
        "    rule {\n"
        "      apply_server_side_encryption_by_default {\n"
        '        sse_algorithm = "AES256"\n'
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n"
        'resource "aws_cloudtrail" "x" {\n'
        '  name = "x"\n  s3_bucket_name = aws_s3_bucket.x.id\n'
        "}\n"
        'resource "aws_config_configuration_recorder" "x" {\n'
        '  name = "x"\n  role_arn = "arn:aws:iam::123:role/x"\n'
        "}\n",
    )
    report = read_terraform(tf)
    public = [r for r in report.risk_findings if r.category == "public_exposure"]
    assert public == []


def test_empty_file(tmp_path):
    tf = tmp_path / "empty.tf"
    tf.write_text("", encoding="utf-8")
    report = read_terraform(tf)
    assert report.resources == []
    assert report.risk_findings == []


def test_directory_input(tmp_path):
    (tmp_path / "a.tf").write_text(
        'resource "aws_s3_bucket" "a" { bucket = "a"\n  acl = "public-read"\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "b.tf").write_text(
        'resource "aws_security_group" "b" {\n  name = "b"\n'
        '  ingress { from_port = 22\n    to_port = 22\n    protocol = "tcp"\n'
        '    cidr_blocks = ["0.0.0.0/0"] }\n}\n',
        encoding="utf-8",
    )
    report = read_terraform(tmp_path)
    files = {r.file for r in report.resources}
    assert any(f.endswith("a.tf") for f in files)
    assert any(f.endswith("b.tf") for f in files)
    assert len([r for r in report.risk_findings if r.category == "public_exposure"]) >= 2
