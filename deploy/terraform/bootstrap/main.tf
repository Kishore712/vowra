# One-time, per-project foundation for a Vowra environment:
#   - the APIs the deployment uses
#   - a hardened GCS bucket for Terraform state
#   - an Artifact Registry repository for the Vowra image
#   - the VM's runtime service account with the least privilege it needs

locals {
  labels = { app = "vowra", environment = var.environment, managed-by = "terraform" }

  services = [
    "artifactregistry.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "compute.googleapis.com",
    "dns.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "iap.googleapis.com",
    "logging.googleapis.com",
    "monitoring.googleapis.com",
    "oslogin.googleapis.com",
    "serviceusage.googleapis.com",
    "sts.googleapis.com",
  ]
}

resource "google_project_service" "this" {
  for_each = toset(local.services)

  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# ------------------------------------------------------------ Terraform state

resource "google_storage_bucket" "tfstate" {
  project  = var.project_id
  name     = "${var.project_id}-vowra-tfstate"
  location = var.region
  labels   = local.labels

  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning {
    enabled = true
  }

  lifecycle_rule {
    condition {
      num_newer_versions = 20
      with_state         = "ARCHIVED"
    }
    action {
      type = "Delete"
    }
  }

  lifecycle {
    prevent_destroy = true
  }
}

# ----------------------------------------------------------------- images

resource "google_artifact_registry_repository" "vowra" {
  project       = var.project_id
  location      = var.region
  repository_id = "vowra"
  format        = "DOCKER"
  description   = "Vowra service images"
  labels        = local.labels

  docker_config {
    immutable_tags = true
  }

  cleanup_policy_dry_run = false

  cleanup_policies {
    id     = "keep-recent"
    action = "KEEP"
    most_recent_versions {
      keep_count = var.image_retention_count
    }
  }

  cleanup_policies {
    id     = "delete-old"
    action = "DELETE"
    condition {
      older_than = "2592000s" # 30 days; the KEEP policy above wins for recent versions
    }
  }

  depends_on = [google_project_service.this]
}

# ---------------------------------------------------------- runtime identity

resource "google_service_account" "runtime" {
  project      = var.project_id
  account_id   = "vowra-runtime"
  display_name = "Vowra VM runtime"
  description  = "Runs the Vowra VM: pulls its image, writes logs and metrics. Nothing else."

  depends_on = [google_project_service.this]
}

resource "google_project_iam_member" "runtime" {
  for_each = toset([
    "roles/logging.logWriter",
    "roles/monitoring.metricWriter",
  ])

  project = var.project_id
  role    = each.value
  member  = google_service_account.runtime.member
}

resource "google_artifact_registry_repository_iam_member" "runtime_pull" {
  project    = var.project_id
  location   = google_artifact_registry_repository.vowra.location
  repository = google_artifact_registry_repository.vowra.name
  role       = "roles/artifactregistry.reader"
  member     = google_service_account.runtime.member
}
