output "state_bucket" {
  description = "Use as `bucket` in the environment's backend.hcl."
  value       = google_storage_bucket.tfstate.name
}

output "image_repository" {
  description = "Push the Vowra image here: <this>/vowra:<tag>."
  value       = "${google_artifact_registry_repository.vowra.location}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.vowra.repository_id}"
}

output "runtime_service_account" {
  description = "Use as service_account_email in the environment."
  value       = google_service_account.runtime.email
}

output "github_workload_identity_provider" {
  description = "For google-github-actions/auth `workload_identity_provider`."
  value       = var.github_repository == null ? null : google_iam_workload_identity_pool_provider.github["enabled"].name
}

output "github_build_service_account" {
  value = var.github_repository == null ? null : google_service_account.ci_build["enabled"].email
}

output "github_deployer_service_account" {
  value = var.github_repository == null ? null : google_service_account.deployer["enabled"].email
}
