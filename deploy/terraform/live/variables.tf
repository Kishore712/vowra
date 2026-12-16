# Every environment sets these in envs/<env>.tfvars. vowra_image is passed by
# the deploy pipeline (or on the command line), never committed.

variable "project_id" { type = string }
variable "region" { type = string }
variable "zone" { type = string }
variable "environment" { type = string }
variable "domain" { type = string }
variable "service_account_email" { type = string }

variable "public_host" {
  description = "Public name when a reverse proxy sits in front of var.domain. Null means var.domain."
  type        = string
  default     = null
}

variable "vowra_image" {
  description = "Image to run, pinned by digest: REGION-docker.pkg.dev/PROJECT/vowra/vowra@sha256:..."
  type        = string
}

variable "machine_type" {
  type    = string
  default = "e2-small"
}

variable "data_disk_size_gb" {
  type    = number
  default = 10
}

variable "snapshot_retention_days" {
  type    = number
  default = 14
}

variable "kms_key_self_link" {
  type    = string
  default = null
}

variable "dns_managed_zone" {
  type    = string
  default = null
}

variable "alert_email" {
  type    = string
  default = null
}

variable "allow_iap_ssh" {
  type    = bool
  default = true
}

variable "subnet_cidr" {
  type    = string
  default = "10.20.0.0/24"
}
