# Run per environment: terraform test -var-file=envs/<env>.tfvars
mock_provider "google" {
  mock_data "google_compute_image" {
    defaults = {
      self_link = "https://www.googleapis.com/compute/v1/projects/cos-cloud/global/images/cos-stable-0"
    }
  }
}

variables {
  vowra_image = "europe-west2-docker.pkg.dev/p/vowra/vowra@sha256:1111111111111111111111111111111111111111111111111111111111111111"
}

run "environment_plans" {
  command = plan

  assert {
    condition     = output.url == "https://${var.domain}"
    error_message = "The environment must serve on its domain."
  }

  assert {
    condition     = module.vowra.instance_name == "vowra-${var.environment}"
    error_message = "Resources must be named after the environment."
  }
}
