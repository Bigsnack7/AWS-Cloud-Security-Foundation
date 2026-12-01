locals {
  trust_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "sts:AssumeRoleWithWebIdentity"
      Principal = {
        Federated = var.oidc_provider_arn
      }
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = var.trusted_subjects
        }
      }
    }]
  })
}

resource "aws_iam_policy" "permissions_boundary" {
  name        = "${var.role_name}-boundary"
  description = "Maximum permissions boundary for ${var.role_name}."
  policy      = var.permissions_boundary_policy_json
  tags        = var.tags
}

resource "aws_iam_role" "this" {
  name                 = var.role_name
  description          = var.role_description
  assume_role_policy   = local.trust_policy
  permissions_boundary = aws_iam_policy.permissions_boundary.arn
  max_session_duration = 3600
  tags                 = var.tags
}
