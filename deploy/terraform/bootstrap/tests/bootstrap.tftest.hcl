mock_provider "google" {
  # Realistic shapes, so the provider's own IAM format checks pass on apply.
  mock_resource "google_service_account" {
    defaults = {
      name   = "projects/vowra-test/serviceAccounts/vowra-mock@vowra-test.iam.gserviceaccount.com"
      email  = "vowra-mock@vowra-test.iam.gserviceaccount.com"
      member = "serviceAccount:vowra-mock@vowra-test.iam.gserviceaccount.com"
    }
  }

  mock_resource "google_iam_workload_identity_pool" {
    defaults = {
      name = "projects/123456789/locations/global/workloadIdentityPools/github"
    }
  }
}

variables {
  project_id  = "vowra-test"
  region      = "europe-west2"
  environment = "staging"
}

run "state_bucket_is_private_and_versioned" {
  command = plan

  assert {
    condition     = google_storage_bucket.tfstate.public_access_prevention == "enforced" && google_storage_bucket.tfstate.uniform_bucket_level_access
    error_message = "The state bucket must be private with uniform access."
  }

  assert {
    condition     = google_storage_bucket.tfstate.versioning[0].enabled
    error_message = "State must be versioned."
  }
}

run "runtime_account_has_only_log_metric_and_pull" {
  command = plan

  assert {
    condition     = toset(keys(google_project_iam_member.runtime)) == toset(["roles/logging.logWriter", "roles/monitoring.metricWriter"])
    error_message = "The runtime account may only write logs and metrics at project level."
  }

  assert {
    condition     = google_artifact_registry_repository_iam_member.runtime_pull.role == "roles/artifactregistry.reader"
    error_message = "The runtime account may only read images."
  }

  assert {
    condition     = google_artifact_registry_repository.vowra.docker_config[0].immutable_tags
    error_message = "Image tags must be immutable."
  }
}

run "no_ci_identities_without_a_repository" {
  command = plan

  assert {
    condition     = length(google_iam_workload_identity_pool.github) == 0 && length(google_service_account.deployer) == 0
    error_message = "CI identities exist only when github_repository is set."
  }
}

run "ci_is_bound_to_one_repository_and_the_deploy_ref" {
  # apply against the mock provider: the member string is only known after apply.
  command = apply

  variables {
    github_repository = "acme/vowra"
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.github["enabled"].attribute_condition == "assertion.repository == \"acme/vowra\""
    error_message = "Only the named repository may authenticate."
  }

  assert {
    condition     = endswith(google_service_account_iam_member.deployer_wif["enabled"].member, "/attribute.ref/refs/heads/main")
    error_message = "Only the deploy ref may impersonate the deployer."
  }

  assert {
    condition     = !contains(keys(google_project_iam_member.deployer), "roles/owner") && !contains(keys(google_project_iam_member.deployer), "roles/editor") && !contains(keys(google_project_iam_member.deployer), "roles/resourcemanager.projectIamAdmin")
    error_message = "The deployer must not hold owner, editor or IAM admin."
  }
}
