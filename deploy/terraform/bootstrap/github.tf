# Keyless CI: GitHub Actions authenticates with an OIDC token through
# Workload Identity Federation. Two identities, each with only what it needs:
#   vowra-ci-build   pushes images to this project's repository
#   vowra-deployer   runs terraform apply for this environment (main branch only)

locals {
  github = var.github_repository == null ? {} : { enabled = true }
}

resource "google_iam_workload_identity_pool" "github" {
  for_each = local.github

  project                   = var.project_id
  workload_identity_pool_id = "github"
  display_name              = "GitHub Actions"

  depends_on = [google_project_service.this]
}

resource "google_iam_workload_identity_pool_provider" "github" {
  for_each = local.github

  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github["enabled"].workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  display_name                       = "GitHub OIDC"

  attribute_mapping = {
    "google.subject"       = "assertion.sub"
    "attribute.repository" = "assertion.repository"
    "attribute.ref"        = "assertion.ref"
  }

  # Tokens from any other repository are rejected outright.
  attribute_condition = "assertion.repository == \"${var.github_repository}\""

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account" "ci_build" {
  for_each = local.github

  project      = var.project_id
  account_id   = "vowra-ci-build"
  display_name = "Vowra CI image build"
}

resource "google_artifact_registry_repository_iam_member" "ci_push" {
  for_each = local.github

  project    = var.project_id
  location   = google_artifact_registry_repository.vowra.location
  repository = google_artifact_registry_repository.vowra.name
  role       = "roles/artifactregistry.writer"
  member     = google_service_account.ci_build["enabled"].member
}

resource "google_service_account_iam_member" "ci_build_wif" {
  for_each = local.github

  service_account_id = google_service_account.ci_build["enabled"].name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github["enabled"].name}/attribute.repository/${var.github_repository}"
}

resource "google_service_account" "deployer" {
  for_each = local.github

  project      = var.project_id
  account_id   = "vowra-deployer"
  display_name = "Vowra Terraform deployer"
  description  = "Applies the ${var.environment} environment from ${var.github_repository} (${var.github_deploy_ref})."
}

resource "google_project_iam_member" "deployer" {
  for_each = var.github_repository == null ? toset([]) : toset([
    "roles/compute.admin",
    "roles/dns.admin",
    "roles/monitoring.editor",
  ])

  project = var.project_id
  role    = each.value
  member  = google_service_account.deployer["enabled"].member
}

# The deployer may attach the runtime account to the VM, and nothing more.
resource "google_service_account_iam_member" "deployer_acts_as_runtime" {
  for_each = local.github

  service_account_id = google_service_account.runtime.name
  role               = "roles/iam.serviceAccountUser"
  member             = google_service_account.deployer["enabled"].member
}

resource "google_storage_bucket_iam_member" "deployer_state" {
  for_each = local.github

  bucket = google_storage_bucket.tfstate.name
  role   = "roles/storage.objectUser"
  member = google_service_account.deployer["enabled"].member
}

resource "google_service_account_iam_member" "deployer_wif" {
  for_each = local.github

  service_account_id = google_service_account.deployer["enabled"].name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github["enabled"].name}/attribute.ref/${var.github_deploy_ref}"
}
