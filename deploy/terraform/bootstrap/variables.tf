variable "project_id" {
  description = "GCP project for one environment (use one project per environment)."
  type        = string
}

variable "region" {
  description = "Region for the state bucket and the Artifact Registry repository."
  type        = string
}

variable "environment" {
  description = "Environment this project hosts (staging, production, ...)."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}$", var.environment))
    error_message = "environment must be 2-21 lowercase letters, digits or hyphens."
  }
}

variable "github_repository" {
  description = "Optional \"owner/repo\" allowed to deploy through GitHub Actions with Workload Identity Federation (no service account keys). Null skips CI identities."
  type        = string
  default     = null

  validation {
    condition     = var.github_repository == null || can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "github_repository must look like owner/repo."
  }
}

variable "github_deploy_ref" {
  description = "Git ref whose workflows may impersonate the deployer (builds can push from any ref of the repository)."
  type        = string
  default     = "refs/heads/main"
}

variable "image_retention_count" {
  description = "Most recent image versions to keep in Artifact Registry."
  type        = number
  default     = 30
}
