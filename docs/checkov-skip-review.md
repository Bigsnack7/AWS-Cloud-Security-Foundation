# Checkov Skip Review

The 52-skip number is historical output and has not been refreshed in this
workspace. The table below covers Checkov skip annotations currently in
Terraform source. Any check not listed requires a fresh Checkov run and
evidence-based review.

| Check ID | Resource | Defensible justification |
|---|---|---|
| CKV_AWS_18 | Bootstrap and audit buckets | Separate access-log destination would add storage and data-event/logging cost. CloudTrail and the existing audit design remain the authoritative archive. |
| CKV_AWS_144 | Bootstrap and audit buckets | Cross-region replication conflicts with the us-east-1-only scope and adds storage/transfer cost. |
| CKV_AWS_145 | Bootstrap and audit buckets | SSE-S3 AES256 is explicit and does not require KMS request cost. |
| CKV2_AWS_62 | Audit/state buckets | No bucket-event consumer is required for the current audit workflow. |
| CKV_AWS_158 | CloudWatch log groups | AWS-owned encryption avoids customer-managed KMS cost and key administration. |
| CKV_AWS_338 | CloudWatch and audit resources | Retention is bounded and long-term CloudTrail archive is versioned S3. |
| CKV_AWS_88 | Linux/web/Windows honeypot instances | Internet exposure is intentional and explicitly CIDR-controlled. |
| CKV_AWS_126 | Honeypot EC2 instances | Detailed EC2 metrics incur cost; CloudWatch agent and alarms cover the baseline. |
| CKV_AWS_108 | Systems Manager instance role | Wildcards are limited to standard managed-instance APIs and scoped log writes. |
| CKV_AWS_111 | Systems Manager instance role boundary | Wildcard actions are limited to SSM and scoped CloudWatch operations. |
| CKV_AWS_356 | Systems Manager instance role boundary | SSM APIs requiring resource star do not grant unrelated wildcard permissions. |
| CKV2_AWS_11 | Honeypot VPC | VPC Flow Logs are opt-in due CloudWatch chargeable ingestion and retention. |
| CKV2_AWS_5 | Honeypot security groups | The security group baseline is intentionally planned separately from optional instances. |
| CKV_AWS_252 | CloudTrail delivery notifications | SNS alarm topics cover the current workflow; periodic delivery notifications add noise. |
| CKV_AWS_35 | CloudTrail archive bucket | SSE-S3 AES256 and log-file validation provide the selected control. |
| CKV2_AWS_10 | CloudTrail CloudWatch delivery | Duplicating management events would add CloudWatch ingestion cost. |
| CKV_AWS_26 | CloudWatch/SNS topic | KMS topic encryption would add request cost and key permissions. |
| CKV2_AWS_3 | GuardDuty | GuardDuty remains disabled due usage charges and explicit opt-in. |

No skip is approved merely because it is intentional. A fresh Checkov run
must refresh the complete 52-item result and flag any omitted or no-longer-
defensible skip.
