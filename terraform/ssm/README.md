# Systems Manager payloads

This folder contains the checked-in JSON command payloads used for Windows
honeypot maintenance and health checks:

- `ssm-fix.json` refreshes the CloudWatch Agent configuration.
- `ssm-health-fix.json` restores the health-heartbeat script.
- `ssm-task.json` contains the health-check task commands.

These are request payloads for Systems Manager, not Terraform resources. Keep
generated parameter files and console output out of version control; local
scratch artifacts belong under `terraform/.local/`.
