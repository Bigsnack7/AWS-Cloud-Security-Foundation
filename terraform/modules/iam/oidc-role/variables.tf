variable "role_name" {
  description = "Name of the OIDC deployment role."
  type        = string
}

variable "role_description" {
  description = "Purpose of the OIDC deployment role."
  type        = string
}

variable "oidc_provider_arn" {
  description = "ARN of the GitHub Actions OIDC provider."
  type        = string
}

variable "trusted_subjects" {
  description = "Exact GitHub Actions OIDC subject claims allowed to assume the role."
  type        = list(string)

  validation {
    condition     = length(var.trusted_subjects) > 0 && alltrue([for subject in var.trusted_subjects : can(regex("^repo:.+:environment:[A-Za-z0-9_-]+$", subject))])
    error_message = "trusted_subjects must contain one or more exact GitHub repository environment subject claims."
  }
}

variable "permissions_boundary_policy_json" {
  description = "JSON IAM policy that caps the role's maximum effective permissions."
  type        = string

  validation {
    condition     = can(jsondecode(var.permissions_boundary_policy_json))
    error_message = "permissions_boundary_policy_json must be valid JSON."
  }
}

variable "tags" {
  description = "Required governance tags applied to the role and its permissions boundary."
  type        = map(string)

  validation {
    condition = alltrue([
      for key in ["Project", "Environment", "ManagedBy", "DataClassification"] :
      try(trimspace(var.tags[key]) != "", false)
    ])
    error_message = "tags must include non-empty Project, Environment, ManagedBy, and DataClassification values."
  }
}
