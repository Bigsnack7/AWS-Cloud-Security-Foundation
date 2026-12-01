variable "name_prefix" { type = string }
variable "aws_region" { type = string }
variable "log_retention_days" {
  type = number

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days must be a supported CloudWatch Logs retention value."
  }
}
variable "vpc_cidr" {
  type = string

  validation {
    condition = can(cidrnetmask(var.vpc_cidr)) && try(
      tonumber(split("/", var.vpc_cidr)[1]) >= 16 &&
      tonumber(split("/", var.vpc_cidr)[1]) <= 20 &&
      cidrhost(var.vpc_cidr, 0) == split("/", var.vpc_cidr)[0],
      false
    )
    error_message = "vpc_cidr must be a canonical IPv4 network between /16 and /20."
  }
}
variable "availability_zone" { type = string }
variable "honeypot_ingress_cidrs" {
  type = list(string)

  validation {
    condition = length(distinct(var.honeypot_ingress_cidrs)) == length(var.honeypot_ingress_cidrs) && alltrue([
      for cidr in var.honeypot_ingress_cidrs :
      can(cidrnetmask(cidr)) && try(cidrhost(cidr, 0) == split("/", cidr)[0], false)
    ])
    error_message = "honeypot_ingress_cidrs must contain unique, canonical IPv4 CIDRs."
  }
}
variable "enable_vpc_flow_logs" { type = bool }
variable "enable_windows_honeypot" { type = bool }
variable "enable_linux_honeypot" { type = bool }
variable "enable_web_honeypot" { type = bool }
variable "enable_smb_listener" { type = bool }
