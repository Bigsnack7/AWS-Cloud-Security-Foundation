locals {
  decoys = {
    linux = {
      enabled = var.enable_linux_honeypot
      index   = 1
      ports   = [22]
    }
    web = {
      enabled = var.enable_web_honeypot
      index   = 2
      ports   = [80]
    }
    windows = {
      enabled = var.enable_windows_honeypot
      index   = 3
      ports   = concat([3389], var.enable_smb_listener ? [445] : [])
    }
  }

  ingress_rules = {
    for rule in flatten([
      for decoy, config in local.decoys : [
        for port in config.ports : [
          for cidr in var.honeypot_ingress_cidrs : {
            key   = "${decoy}-${port}-${replace(cidr, "/", "-")}"
            decoy = decoy
            port  = port
            cidr  = cidr
            label = decoy == "windows" && port == 3389 ? "RDP honeypot listener" : decoy == "windows" ? "Optional SMB decoy listener" : "${upper(decoy)} honeypot listener"
          }
        ]
      ] if config.enabled
    ]) : rule.key => rule
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

resource "aws_vpc" "honeypot" {
  for_each = local.decoys

  #checkov:skip=CKV2_AWS_11:VPC Flow Logs are opt-in because CloudWatch ingestion and retention are chargeable; the reviewed plan guard requires them when explicitly enabled.
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  instance_tenancy     = "default"

  tags = {
    Name     = "${var.name_prefix}-${each.key}-vpc"
    Honeypot = each.key
  }
}

resource "aws_default_security_group" "deny_all" {
  for_each = local.decoys

  vpc_id  = aws_vpc.honeypot[each.key].id
  ingress = []
  egress  = []

  tags = {
    Name     = "${var.name_prefix}-${each.key}-default-deny-all"
    Honeypot = each.key
  }
}

resource "aws_internet_gateway" "honeypot" {
  for_each = local.decoys
  vpc_id   = aws_vpc.honeypot[each.key].id

  tags = {
    Name     = "${var.name_prefix}-${each.key}-igw"
    Honeypot = each.key
  }
}

resource "aws_subnet" "honeypot" {
  for_each = local.decoys

  vpc_id                  = aws_vpc.honeypot[each.key].id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, each.value.index)
  availability_zone       = var.availability_zone == "" ? null : var.availability_zone
  map_public_ip_on_launch = false

  tags = {
    Name     = "${var.name_prefix}-${each.key}-public"
    Honeypot = each.key
    Exposure = "Public-Honeypot-Only"
  }
}

resource "aws_subnet" "private" {
  for_each = local.decoys

  vpc_id                  = aws_vpc.honeypot[each.key].id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, each.value.index + 16)
  availability_zone       = var.availability_zone == "" ? null : var.availability_zone
  map_public_ip_on_launch = false

  tags = {
    Name     = "${var.name_prefix}-${each.key}-private"
    Honeypot = each.key
    Exposure = "Private-Isolated-No-Internet"
  }
}

resource "aws_route_table" "public" {
  for_each = local.decoys
  vpc_id   = aws_vpc.honeypot[each.key].id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.honeypot[each.key].id
  }

  tags = {
    Name     = "${var.name_prefix}-${each.key}-public"
    Honeypot = each.key
    Exposure = "Public-Internet-Gateway"
  }
}

resource "aws_route_table" "private" {
  for_each = local.decoys
  vpc_id   = aws_vpc.honeypot[each.key].id

  tags = {
    Name     = "${var.name_prefix}-${each.key}-private"
    Honeypot = each.key
    Exposure = "Private-No-Default-Route"
  }
}

resource "aws_route_table_association" "public" {
  for_each       = local.decoys
  subnet_id      = aws_subnet.honeypot[each.key].id
  route_table_id = aws_route_table.public[each.key].id
}

resource "aws_route_table_association" "private" {
  for_each       = local.decoys
  subnet_id      = aws_subnet.private[each.key].id
  route_table_id = aws_route_table.private[each.key].id
}

resource "aws_security_group" "honeypot" {
  for_each = local.decoys

  #checkov:skip=CKV2_AWS_5:Security groups are intentionally provisioned before optional honeypot instances so the isolated network baseline can be planned independently.
  name                   = "${var.name_prefix}-${each.key}-honeypot"
  description            = "Isolated ${each.key} honeypot listener; no administrative ingress."
  vpc_id                 = aws_vpc.honeypot[each.key].id
  ingress                = []
  egress                 = []
  revoke_rules_on_delete = true

  tags = {
    Name     = "${var.name_prefix}-${each.key}-honeypot"
    Honeypot = each.key
  }
}

resource "aws_vpc_security_group_ingress_rule" "honeypot_listener" {
  for_each = local.ingress_rules

  security_group_id = aws_security_group.honeypot[each.value.decoy].id
  cidr_ipv4         = each.value.cidr
  from_port         = each.value.port
  to_port           = each.value.port
  ip_protocol       = "tcp"
  description       = "${each.value.label} from explicitly configured source"
}

resource "aws_vpc_security_group_egress_rule" "https" {
  for_each = local.decoys

  security_group_id = aws_security_group.honeypot[each.key].id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  description       = "HTTPS for CloudWatch, Systems Manager, and bootstrap packages; arbitrary TLS egress remains possible"
}

resource "aws_cloudwatch_log_group" "vpc_flow" {
  for_each = var.enable_vpc_flow_logs ? local.decoys : {}

  #checkov:skip=CKV_AWS_158:CloudWatch Logs encrypts data at rest with an AWS-owned key; a customer-managed key adds KMS cost and key-management overhead.
  #checkov:skip=CKV_AWS_338:Retention is configurable and defaults to seven days to limit spend; long-term CloudTrail retention is handled in versioned S3.
  log_group_class   = "STANDARD"
  name              = "/honeypot/${var.name_prefix}/${each.key}/vpc-flow"
  retention_in_days = var.log_retention_days

  tags = {
    Name     = "/honeypot/${var.name_prefix}/${each.key}/vpc-flow"
    LogClass = "NetworkTelemetry"
  }
}

data "aws_iam_policy_document" "flow_logs_assume_role" {
  count = var.enable_vpc_flow_logs ? 1 : 0

  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${data.aws_partition.current.partition}:ec2:${var.aws_region}:${data.aws_caller_identity.current.account_id}:vpc-flow-log/*"]
    }
  }
}

resource "aws_iam_role" "flow_logs" {
  count                = var.enable_vpc_flow_logs ? 1 : 0
  name                 = "${var.name_prefix}-vpc-flow-logs"
  assume_role_policy   = data.aws_iam_policy_document.flow_logs_assume_role[0].json
  permissions_boundary = aws_iam_policy.flow_logs_boundary[0].arn
}

data "aws_iam_policy_document" "flow_logs_delivery" {
  count = var.enable_vpc_flow_logs ? 1 : 0

  statement {
    sid     = "CreateConfiguredLogGroups"
    effect  = "Allow"
    actions = ["logs:CreateLogGroup"]
    resources = [
      for group in aws_cloudwatch_log_group.vpc_flow : group.arn
    ]
  }

  statement {
    sid       = "DescribeLogGroups"
    effect    = "Allow"
    actions   = ["logs:DescribeLogGroups"]
    resources = ["*"]
  }

  statement {
    sid    = "PublishToConfiguredLogGroups"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:DescribeLogStreams",
      "logs:PutLogEvents",
    ]
    resources = [for group in aws_cloudwatch_log_group.vpc_flow : "${group.arn}:*"]
  }
}

resource "aws_iam_policy" "flow_logs_boundary" {
  count       = var.enable_vpc_flow_logs ? 1 : 0
  name        = "${var.name_prefix}-vpc-flow-logs-role-boundary"
  description = "Maximum permissions for the VPC Flow Logs delivery role."
  policy      = data.aws_iam_policy_document.flow_logs_delivery[0].json
}

resource "aws_iam_role_policy" "flow_logs" {
  count  = var.enable_vpc_flow_logs ? 1 : 0
  name   = "${var.name_prefix}-vpc-flow-logs-delivery"
  role   = aws_iam_role.flow_logs[0].name
  policy = data.aws_iam_policy_document.flow_logs_delivery[0].json
}

resource "aws_flow_log" "vpc" {
  for_each = var.enable_vpc_flow_logs ? local.decoys : {}

  vpc_id               = aws_vpc.honeypot[each.key].id
  log_destination      = aws_cloudwatch_log_group.vpc_flow[each.key].arn
  log_destination_type = "cloud-watch-logs"
  traffic_type         = "ALL"
  iam_role_arn         = aws_iam_role.flow_logs[0].arn

  depends_on = [aws_iam_role_policy.flow_logs]

  tags = {
    Name     = "${var.name_prefix}-${each.key}-vpc-flow-logs"
    Honeypot = each.key
  }
}
