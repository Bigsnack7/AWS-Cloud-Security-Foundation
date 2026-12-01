output "role_arn" {
  description = "ARN of the GitHub Actions OIDC role."
  value       = aws_iam_role.this.arn
}

output "role_name" {
  description = "Name of the GitHub Actions OIDC role."
  value       = aws_iam_role.this.name
}

output "permissions_boundary_arn" {
  description = "ARN of the role's managed permissions boundary."
  value       = aws_iam_policy.permissions_boundary.arn
}
