output "fixture_summary" {
  value = var.enable_insecure_fixtures ? {
    security_group_id = aws_security_group.open_ssh[0].id
    policy_arn        = aws_iam_policy.unattached_wildcard[0].arn
    bucket_name       = aws_s3_bucket.insecure[0].id
  } : null
}
