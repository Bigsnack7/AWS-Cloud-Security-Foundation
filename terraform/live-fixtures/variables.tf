variable "aws_region" {
  type    = string
  default = "us-east-1"

  validation {
    condition     = var.aws_region == "us-east-1"
    error_message = "Live fixtures are restricted to us-east-1."
  }
}

variable "fixture_suffix" {
  type = string

  validation {
    condition     = can(regex("^[a-z0-9-]{4,16}$", var.fixture_suffix))
    error_message = "fixture_suffix must contain 4-16 lowercase letters, digits, or hyphens."
  }
}

variable "enable_insecure_fixtures" {
  type    = bool
  default = false
}

variable "enable_weak_password_policy" {
  type        = bool
  default     = false
  description = "Opt-in account-wide fixture; original policy must be recorded and restored."
}

variable "enable_unused_access_key" {
  type    = bool
  default = false
}
