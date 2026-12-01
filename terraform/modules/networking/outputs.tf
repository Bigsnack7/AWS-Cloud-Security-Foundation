output "vpc_ids" {
  value = { for name, resource in aws_vpc.honeypot : name => resource.id }
}

output "subnet_ids" {
  value = { for name, resource in aws_subnet.honeypot : name => resource.id }
}

output "private_subnet_ids" {
  description = "Private subnets with no internet-gateway, NAT, or peering route."
  value       = { for name, resource in aws_subnet.private : name => resource.id }
}

output "security_group_ids" {
  value = { for name, resource in aws_security_group.honeypot : name => resource.id }
}

output "flow_log_group_names" {
  value = { for name, resource in aws_cloudwatch_log_group.vpc_flow : name => resource.name }
}
