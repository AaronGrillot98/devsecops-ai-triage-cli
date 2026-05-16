# Demo Terraform configuration with intentionally-risky patterns.
# These are SAFE demo issues used to exercise the security review pipeline.
# Do not deploy this configuration to a real AWS account.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# RISK: bucket is publicly readable and has no server-side encryption block.
resource "aws_s3_bucket" "public_assets" {
  bucket = "demo-public-assets-${var.environment}"
  acl    = "public-read"

  tags = {
    Project     = "secai-demo"
    Environment = var.environment
  }
}

# Acceptable: an encrypted bucket for contrast.
resource "aws_s3_bucket" "internal_logs" {
  bucket = "demo-internal-logs-${var.environment}"

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}

# RISK: SSH open to the world.
resource "aws_security_group" "web_sg" {
  name        = "web-sg"
  description = "Demo web tier security group"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "HTTPS from anywhere"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# RISK: wildcard IAM policy.
resource "aws_iam_policy" "admin_all" {
  name = "demo-admin-all"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

# RISK: RDS without explicit storage_encrypted.
resource "aws_db_instance" "app_db" {
  identifier        = "demo-app-db"
  engine            = "postgres"
  engine_version    = "15.5"
  instance_class    = "db.t3.micro"
  allocated_storage = 20
  username          = "app_user"
  password          = var.db_password
  skip_final_snapshot = true
}

# Acceptable: log group so contrast exists in the report.
resource "aws_cloudwatch_log_group" "app_logs" {
  name              = "/demo/app"
  retention_in_days = 14
}

variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "environment" {
  type    = string
  default = "dev"
}

variable "db_password" {
  type        = string
  description = "Password for the demo RDS instance."
  sensitive   = true
  default     = "placeholder-please-replace"
}

# RISK: a variable default that pattern-matches an AWS key prefix.
variable "demo_static_key" {
  type        = string
  description = "Demo only — clearly fake credential for the scanner to catch."
  default     = "AKIAFAKE1234567890QQ"
}
