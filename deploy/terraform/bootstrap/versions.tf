terraform {
  required_version = ">= 1.9"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.0, < 8.0"
    }
  }

  # Bootstrap creates the state bucket, so it starts with local state.
  # Afterwards you can move it into the bucket (see docs/DEPLOYMENT.md).
}

provider "google" {
  project = var.project_id
  region  = var.region
}
