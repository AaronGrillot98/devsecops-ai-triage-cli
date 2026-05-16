# Terraform Security Review

## Security Review Summary

- **Files reviewed:** 1
- **Resources detected:** 7
- **Risk findings:** 6 (1 critical, 3 high, 2 medium)
- **Headline risk:** A public-readable S3 bucket with no encryption.

## Risky Resources

| # | Resource | Category | Severity | Line |
|---|----------|----------|----------|------|
| 1 | aws_s3_bucket.public_assets | public_exposure | critical | 14 |
| 2 | aws_security_group.web_sg | public_exposure | high | 38 |
| 3 | aws_iam_policy.admin_all | iam | high | 58 |
| 4 | aws_s3_bucket.public_assets | encryption | high | 14 |
| 5 | aws_db_instance.app_db | encryption | medium | 74 |
| 6 | (module-wide) | logging | medium | - |

## Public Exposure Concerns

- **aws_s3_bucket.public_assets (line 14):** `acl = "public-read"` exposes
  every object in this bucket to the open internet. Even if the current
  objects are non-sensitive, future uploads inherit the exposure.
- **aws_security_group.web_sg (line 38):** Ingress `0.0.0.0/0` on port 22
  exposes SSH globally. SSH should be reached through a bastion, SSM Session
  Manager, or at minimum a VPN CIDR.

## IAM Concerns

- **aws_iam_policy.admin_all (line 58):** `"Action": "*"` and `"Resource": "*"`
  is an unbounded grant. Even if the policy is attached only to an admin
  group, a credential compromise becomes a full-account compromise. Replace
  with the smallest set of `Action` verbs the role actually needs.

## Logging / Monitoring Gaps

- No `aws_cloudtrail` resource is declared in this configuration. Without
  CloudTrail you have no audit history of API calls — making incident
  response after a breach difficult or impossible.
- No `aws_config_configuration_recorder`. AWS Config is the standard control
  for tracking configuration drift on regulated resources.

## Encryption / Storage Concerns

- **aws_s3_bucket.public_assets:** No `server_side_encryption_configuration`
  block. SSE-S3 is one resource block and has no operational cost.
- **aws_db_instance.app_db:** `storage_encrypted` is not set. Enable it on
  the next replacement window (changing this on an existing instance
  triggers a replacement).

## Least-Privilege Suggestions

1. Replace `Action: "*"` with the specific verbs admins use (CloudShell,
   IAM read, billing read, etc.).
2. Scope `Resource: "*"` to the specific ARNs the role manages.
3. Move SSH access behind SSM Session Manager and remove the 22/tcp rule.
4. Replace `public-read` with a CloudFront distribution and an origin
   access identity for the bucket.

## Remediation Checklist

- [ ] Remove `acl = "public-read"` from `aws_s3_bucket.public_assets`.
- [ ] Add `server_side_encryption_configuration` to all S3 buckets.
- [ ] Restrict `web_sg` ingress to the bastion or VPN CIDR.
- [ ] Replace wildcard IAM policy with a scoped policy.
- [ ] Set `storage_encrypted = true` on the RDS instance.
- [ ] Add `aws_cloudtrail` and `aws_config_configuration_recorder`.

## Assumptions and Limitations

This is a lightweight AI-assisted review of HCL text. It does not replace
[Checkov](https://www.checkov.io/), [tfsec](https://aquasecurity.github.io/tfsec/),
or `terraform validate`. Run those tools in CI for authoritative results.
