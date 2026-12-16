variable "project_id" {
  description = "GCP project that hosts this environment."
  type        = string
}

variable "region" {
  description = "Region for the subnet, static IP and snapshots."
  type        = string
}

variable "zone" {
  description = "Zone for the VM and its data disk (must be in var.region)."
  type        = string

  validation {
    condition     = startswith(var.zone, "${var.region}-")
    error_message = "zone must be inside region."
  }
}

variable "environment" {
  description = "Environment name, used in resource names and labels (e.g. staging, production)."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}$", var.environment))
    error_message = "environment must be 2-21 lowercase letters, digits or hyphens."
  }
}

variable "domain" {
  description = "Public DNS name Vowra is served on. Caddy obtains its TLS certificate for it, and it is the only Host Vowra accepts."
  type        = string

  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}$", var.domain))
    error_message = "domain must be a lowercase DNS name such as vowra.example.com."
  }
}

variable "public_host" {
  description = "Public DNS name people and assistants use, when it differs from var.domain because a reverse proxy sits in front. The proxy must forward to https://<domain> with Host set to <domain>. Passkeys and OAuth are tied to this name. Defaults to var.domain."
  type        = string
  default     = null

  validation {
    condition     = var.public_host == null || can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}$", var.public_host))
    error_message = "public_host must be a lowercase DNS name such as vowra.example.com."
  }
}

variable "vowra_image" {
  description = "Vowra container image in Artifact Registry, e.g. europe-west2-docker.pkg.dev/PROJECT/vowra/vowra@sha256:..."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9-]+-docker\\.pkg\\.dev/", var.vowra_image))
    error_message = "vowra_image must be an Artifact Registry image (REGION-docker.pkg.dev/...)."
  }
}

variable "require_image_digest" {
  description = "Refuse image references that are not pinned by digest. Keep true outside development."
  type        = bool
  default     = true
}

variable "caddy_image" {
  description = "Caddy image for the TLS proxy. Pin by digest for production."
  type        = string
  default     = "mirror.gcr.io/library/caddy:2.10-alpine"
}

variable "service_account_email" {
  description = "Runtime service account for the VM (created by the bootstrap configuration)."
  type        = string
}

variable "machine_type" {
  description = "VM machine type. Vowra is a single process; e2-small is enough for evaluation."
  type        = string
  default     = "e2-small"
}

variable "data_disk_size_gb" {
  description = "Size of the persistent disk holding the SQLite database and Caddy's certificates."
  type        = number
  default     = 10

  validation {
    condition     = var.data_disk_size_gb >= 10
    error_message = "data_disk_size_gb must be at least 10."
  }
}

variable "data_disk_type" {
  description = "Persistent disk type for the data disk."
  type        = string
  default     = "pd-balanced"
}

variable "kms_key_self_link" {
  description = "Optional Cloud KMS key for customer-managed encryption of the boot and data disks. Null uses Google-managed keys."
  type        = string
  default     = null
}

variable "snapshot_retention_days" {
  description = "Days to keep the daily data disk snapshots."
  type        = number
  default     = 14

  validation {
    condition     = var.snapshot_retention_days >= 1
    error_message = "snapshot_retention_days must be at least 1."
  }
}

variable "snapshot_start_time" {
  description = "UTC hour (HH:00) at which the daily snapshot starts."
  type        = string
  default     = "03:00"

  validation {
    condition     = can(regex("^([01][0-9]|2[0-3]):00$", var.snapshot_start_time))
    error_message = "snapshot_start_time must be a whole hour, HH:00."
  }
}

variable "subnet_cidr" {
  description = "CIDR range of the environment's subnet."
  type        = string
  default     = "10.20.0.0/24"
}

variable "allow_iap_ssh" {
  description = "Allow SSH from Google's IAP range only (gcloud compute ssh --tunnel-through-iap). There is never SSH from the internet."
  type        = bool
  default     = true
}

variable "relay_domain" {
  description = "Public name of the relay. Defaults to relay.<domain>; it must resolve to the same IP."
  type        = string
  default     = null
}

variable "signup" {
  description = "Whether anyone may create an account on the node (open) or not (closed)."
  type        = string
  default     = "open"

  validation {
    condition     = contains(["open", "closed"], var.signup)
    error_message = "signup must be open or closed."
  }
}

variable "dns_managed_zone" {
  description = "Optional Cloud DNS managed zone (in this project) in which to create the A record for var.domain."
  type        = string
  default     = null
}

variable "alert_email" {
  description = "Optional email address for uptime alerts. Null creates the uptime check without notifications."
  type        = string
  default     = null
}

variable "labels" {
  description = "Extra labels for every resource that supports them."
  type        = map(string)
  default     = {}
}
