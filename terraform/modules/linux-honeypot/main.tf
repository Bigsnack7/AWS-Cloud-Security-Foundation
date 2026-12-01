data "aws_ssm_parameter" "amazon_linux_2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "cowrie" {
  #checkov:skip=CKV_AWS_88:This instance is an intentionally internet-facing decoy; the plan guard restricts ingress to explicitly configured honeypot listener CIDRs.
  #checkov:skip=CKV_AWS_126:Detailed instance metrics incur additional charges; the CloudWatch agent and existing alarms provide the lab telemetry baseline.
  lifecycle {
    ignore_changes = [ami, user_data]
  }

  ami                         = data.aws_ssm_parameter.amazon_linux_2023.value
  instance_type               = var.instance_type
  ebs_optimized               = true
  subnet_id                   = var.subnet_id
  vpc_security_group_ids      = [var.security_group_id]
  associate_public_ip_address = true
  iam_instance_profile        = var.instance_profile_name
  user_data_replace_on_change = true
  user_data = templatefile("${path.module}/user-data.sh.tftpl", {
    cowrie_version        = var.cowrie_version
    cowrie_log_group_name = var.cowrie_log_group_name
    system_log_group_name = var.system_log_group_name
    health_log_group_name = var.health_log_group_name
  })

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted             = true
    volume_type           = "gp3"
    volume_size           = 10
    delete_on_termination = true
  }

  tags = {
    Name     = "${var.name_prefix}-linux-cowrie"
    Honeypot = "linux"
  }
}
