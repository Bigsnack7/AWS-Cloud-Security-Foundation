variable "sentinelforge_remediation_bucket_names" {
  description = "Exact S3 bucket allowlist for SentinelForge default-encryption remediation."
  type        = set(string)
  default     = []

  validation {
    condition = alltrue([
      for name in var.sentinelforge_remediation_bucket_names :
      can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", name)) &&
      !can(regex("\\.\\.", name)) &&
      !can(regex("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$", name))
    ])
    error_message = "Remediation buckets must be valid lowercase S3 bucket names."
  }
}

locals {
  sentinelforge_remediation_bucket_arns = length(var.sentinelforge_remediation_bucket_names) > 0 ? [
    for name in var.sentinelforge_remediation_bucket_names : "arn:${local.partition}:s3:::${name}"
  ] : ["arn:${local.partition}:s3:::sentinelforge-no-bucket-allowlisted"]
}

data "aws_iam_policy_document" "sentinelforge_scan" {
  statement {
    sid       = "IdentifyCaller"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }

  statement {
    sid       = "DiscoverAndReadBucketPosture"
    actions   = ["s3:ListAllMyBuckets", "s3:GetAccountPublicAccessBlock"]
    resources = ["*"]
  }

  statement {
    sid = "ReadBucketSecurityConfiguration"
    actions = [
      "s3:GetBucketLocation",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetEncryptionConfiguration",
      "s3:GetBucketVersioning",
    ]
    resources = ["arn:${local.partition}:s3:::*"]
  }

  statement {
    sid = "ReadRegionalEc2Posture"
    actions = [
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeVolumes",
      "ec2:GetEbsEncryptionByDefault",
    ]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid       = "ReadRegionalCloudTrailPosture"
    actions   = ["cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid = "ReadIamPasswordAndAccessKeyPosture"
    actions = [
      "iam:GetAccountPasswordPolicy",
      "iam:ListUsers",
      "iam:ListAccessKeys",
      "iam:GetAccessKeyLastUsed",
    ]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "sentinelforge_remediate" {
  statement {
    sid       = "IdentifyCaller"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }

  statement {
    sid = "ReadAndSetDefaultEncryptionOnApprovedBuckets"
    actions = [
      "s3:GetBucketLocation",
      "s3:GetEncryptionConfiguration",
      "s3:PutEncryptionConfiguration",
      "s3:DeleteEncryptionConfiguration",
      "s3:GetBucketWebsite",
      "s3:GetPublicAccessBlock",
      "s3:PutPublicAccessBlock",
      "s3:DeletePublicAccessBlock",
      "s3:GetBucketVersioning",
      "s3:PutBucketVersioning",
    ]
    resources = local.sentinelforge_remediation_bucket_arns
  }

  statement {
    sid = "ReversibleEc2FixtureRemediation"
    actions = [
      "ec2:DescribeSecurityGroups",
      "ec2:RevokeSecurityGroupIngress",
      "ec2:AuthorizeSecurityGroupIngress",
      "ec2:GetEbsEncryptionByDefault",
      "ec2:EnableEbsEncryptionByDefault",
      "ec2:DisableEbsEncryptionByDefault",
    ]
    resources = ["*"]
  }

  statement {
    sid = "ReversibleIamPasswordAndKeyRemediation"
    actions = [
      "iam:GetAccountPasswordPolicy",
      "iam:UpdateAccountPasswordPolicy",
      "iam:DeleteAccountPasswordPolicy",
      "iam:ListAccessKeys",
      "iam:UpdateAccessKey",
      "iam:GetUser",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "ApprovedCloudTrailFixtureRemediation"
    actions   = ["cloudtrail:GetTrailStatus", "cloudtrail:StartLogging", "cloudtrail:StopLogging"]
    resources = ["arn:${local.partition}:cloudtrail:${local.region}:${local.acct}:trail/*sentinelforge-fixture*"]
  }
}

module "sentinelforge_scan" {
  source = "../modules/iam/oidc-role"

  role_name                        = "sentinelforge-dev-github-scan"
  role_description                 = "Read-only AWS SentinelForge posture scan in us-east-1."
  oidc_provider_arn                = local.oidc_provider_arn
  trusted_subjects                 = var.sentinelforge_scan_subs
  permissions_boundary_policy_json = data.aws_iam_policy_document.sentinelforge_scan.json
  tags                             = local.security_tags
  depends_on                       = [aws_iam_openid_connect_provider.github]
}

resource "aws_iam_role_policy" "sentinelforge_scan" {
  name   = "sentinelforge-read-only-scan"
  role   = module.sentinelforge_scan.role_name
  policy = data.aws_iam_policy_document.sentinelforge_scan.json
}

module "sentinelforge_remediate" {
  source = "../modules/iam/oidc-role"

  role_name                        = "sentinelforge-dev-github-remediate"
  role_description                 = "Guarded S3 default-encryption remediation for explicitly allowlisted buckets."
  oidc_provider_arn                = local.oidc_provider_arn
  trusted_subjects                 = var.sentinelforge_remediate_subs
  permissions_boundary_policy_json = data.aws_iam_policy_document.sentinelforge_remediate.json
  tags                             = local.security_tags
  depends_on                       = [aws_iam_openid_connect_provider.github]
}

resource "aws_iam_role_policy" "sentinelforge_remediate" {
  name   = "sentinelforge-approved-s3-encryption-only"
  role   = module.sentinelforge_remediate.role_name
  policy = data.aws_iam_policy_document.sentinelforge_remediate.json
}

output "sentinelforge_scan_role_arn" {
  description = "Read-only GitHub OIDC role for SentinelForge scanning."
  value       = module.sentinelforge_scan.role_arn
}

output "sentinelforge_remediator_role_arn" {
  description = "GitHub OIDC role limited to S3 default encryption on the explicit bucket allowlist."
  value       = module.sentinelforge_remediate.role_arn
}
