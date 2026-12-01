data "aws_partition" "current" {}

data "aws_iam_policy_document" "ec2_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "instance_logs" {
  statement {
    sid       = "WriteOnlyToLabLogGroups"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = [for arn in values(var.log_group_arns) : "${arn}:*"]
  }
}

data "aws_iam_policy_document" "instance_boundary" {
  #checkov:skip=CKV_AWS_108:Resource wildcards are limited to the AWS Systems Manager managed-instance actions that require them; CloudWatch writes remain scoped to lab log groups.
  #checkov:skip=CKV_AWS_111:This permissions boundary allows only the standard Systems Manager managed-instance actions and scoped CloudWatch log writes.
  #checkov:skip=CKV_AWS_356:Systems Manager managed-instance APIs require Resource star; the boundary contains no unrelated wildcard permissions.
  statement {
    sid       = "WriteOnlyToLabLogGroups"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = [for arn in values(var.log_group_arns) : "${arn}:*"]
  }

  statement {
    sid    = "SystemsManagerManagedInstanceCore"
    effect = "Allow"
    actions = [
      "ssm:DescribeAssociation", "ssm:GetDeployablePatchSnapshotForInstance",
      "ssm:GetDocument", "ssm:DescribeDocument", "ssm:GetManifest",
      "ssm:GetParameter", "ssm:GetParameters", "ssm:ListAssociations",
      "ssm:ListInstanceAssociations", "ssm:PutInventory", "ssm:PutComplianceItems",
      "ssm:PutConfigurePackageResult", "ssm:UpdateAssociationStatus",
      "ssm:UpdateInstanceAssociationStatus", "ssm:UpdateInstanceInformation",
      "ssmmessages:CreateControlChannel", "ssmmessages:CreateDataChannel",
      "ssmmessages:OpenControlChannel", "ssmmessages:OpenDataChannel",
      "ec2messages:AcknowledgeMessage", "ec2messages:DeleteMessage",
      "ec2messages:FailMessage", "ec2messages:GetEndpoint",
      "ec2messages:GetMessages", "ec2messages:SendReply",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "instance_boundary" {
  name        = "${var.name_prefix}-instance-role-boundary"
  description = "Maximum permissions for the honeypot EC2 instance role."
  policy      = data.aws_iam_policy_document.instance_boundary.json
}

resource "aws_iam_role" "instance" {
  name                 = "${var.name_prefix}-instance"
  assume_role_policy   = data.aws_iam_policy_document.ec2_assume_role.json
  permissions_boundary = aws_iam_policy.instance_boundary.arn

  tags = {
    Name = "${var.name_prefix}-instance"
  }
}

resource "aws_iam_role_policy" "instance_logs" {
  name   = "${var.name_prefix}-cloudwatch-logs"
  role   = aws_iam_role.instance.name
  policy = data.aws_iam_policy_document.instance_logs.json
}

resource "aws_iam_role_policy_attachment" "ssm" {
  count      = var.enable_ssm_management ? 1 : 0
  role       = aws_iam_role.instance.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "instance" {
  name = "${var.name_prefix}-instance"
  role = aws_iam_role.instance.name

  tags = {
    Name = "${var.name_prefix}-instance"
  }
}
