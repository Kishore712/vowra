# `terraform test` with a mocked Google provider: checks the plan's
# security-relevant shape without credentials or a real project.

mock_provider "google" {
  mock_data "google_compute_image" {
    defaults = {
      self_link = "https://www.googleapis.com/compute/v1/projects/cos-cloud/global/images/cos-stable-0"
    }
  }
}

variables {
  project_id            = "vowra-test"
  region                = "europe-west2"
  zone                  = "europe-west2-a"
  environment           = "staging"
  domain                = "vowra.example.com"
  vowra_image           = "europe-west2-docker.pkg.dev/vowra-test/vowra/vowra@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  service_account_email = "vowra-runtime@vowra-test.iam.gserviceaccount.com"
}

run "only_https_and_iap_ssh_are_open" {
  command = plan

  assert {
    condition     = google_compute_firewall.https.source_ranges == toset(["0.0.0.0/0"])
    error_message = "HTTPS must be reachable from the internet."
  }

  assert {
    condition     = toset(flatten([for a in google_compute_firewall.https.allow : a.ports])) == toset(["80", "443"])
    error_message = "Only 80 and 443 may be open to the internet."
  }

  assert {
    condition     = google_compute_firewall.iap_ssh[0].source_ranges == toset(["35.235.240.0/20"])
    error_message = "SSH must be limited to the IAP range."
  }
}

run "iap_ssh_can_be_disabled" {
  command = plan

  variables {
    allow_iap_ssh = false
  }

  assert {
    condition     = length(google_compute_firewall.iap_ssh) == 0
    error_message = "No SSH rule may exist when allow_iap_ssh is false."
  }
}

run "vm_is_hardened" {
  command = plan

  assert {
    condition     = google_compute_instance.this.shielded_instance_config[0].enable_secure_boot && google_compute_instance.this.shielded_instance_config[0].enable_vtpm && google_compute_instance.this.shielded_instance_config[0].enable_integrity_monitoring
    error_message = "Shielded VM features must be on."
  }

  assert {
    condition     = google_compute_instance.this.metadata["enable-oslogin"] == "TRUE" && google_compute_instance.this.metadata["block-project-ssh-keys"] == "TRUE" && google_compute_instance.this.metadata["serial-port-enable"] == "FALSE"
    error_message = "OS Login on, project SSH keys and the serial port off."
  }

  assert {
    condition     = google_compute_instance.this.service_account[0].email == var.service_account_email
    error_message = "The VM must run as the dedicated runtime service account."
  }
}

run "cloud_init_runs_the_pinned_image_behind_caddy" {
  command = plan

  assert {
    condition     = strcontains(google_compute_instance.this.metadata["user-data"], var.vowra_image)
    error_message = "The pinned image must be what the VM runs."
  }

  assert {
    condition     = strcontains(google_compute_instance.this.metadata["user-data"], "VOWRA_ALLOWED_HOSTS=vowra.example.com,127.0.0.1:8791")
    error_message = "The node must accept only its public domain (and its own health check)."
  }

  assert {
    condition     = strcontains(google_compute_instance.this.metadata["user-data"], "VOWRA_PUBLIC_URL=https://relay.vowra.example.com") && strcontains(google_compute_instance.this.metadata["user-data"], "--network-alias relay.vowra.example.com")
    error_message = "The relay must serve on relay.<domain>, reachable from the node through Caddy."
  }

  assert {
    condition     = strcontains(google_compute_instance.this.metadata["user-data"], "--name vowra-relay \\\n        --network vowra-internal") && strcontains(google_compute_instance.this.metadata["user-data"], "docker network create --internal vowra-internal")
    error_message = "The relay must sit on an internal-only Docker network."
  }

  assert {
    condition     = strcontains(google_compute_instance.this.metadata["user-data"], "--cap-drop ALL") && strcontains(google_compute_instance.this.metadata["user-data"], "--read-only")
    error_message = "Containers must drop capabilities and use a read-only root."
  }

  assert {
    condition     = strcontains(google_compute_instance.this.metadata["user-data"], "if ! blkid")
    error_message = "The data disk may only be formatted when it has no filesystem."
  }
}

run "public_host_defaults_to_the_domain" {
  command = plan

  assert {
    condition     = strcontains(google_compute_instance.this.metadata["user-data"], "VOWRA_PUBLIC_URL=https://vowra.example.com ") && output.mcp_url == "https://vowra.example.com/mcp"
    error_message = "Without a proxy the node must announce its own domain."
  }
}

run "public_host_behind_a_proxy" {
  command = plan

  variables {
    public_host = "agents.example.net"
  }

  assert {
    condition     = strcontains(google_compute_instance.this.metadata["user-data"], "VOWRA_PUBLIC_URL=https://agents.example.net ") && output.mcp_url == "https://agents.example.net/mcp"
    error_message = "Behind a proxy the node must announce the proxy's name."
  }

  assert {
    condition     = strcontains(google_compute_instance.this.metadata["user-data"], "VOWRA_ALLOWED_HOSTS=vowra.example.com,127.0.0.1:8791") && strcontains(google_compute_instance.this.metadata["user-data"], "VOWRA_RELAY_URL=https://relay.vowra.example.com")
    error_message = "The proxy forwards with the domain as Host, and the relay keeps its name."
  }
}

run "data_disk_is_snapshotted_daily" {
  command = plan

  assert {
    condition     = google_compute_resource_policy.snapshots.snapshot_schedule_policy[0].retention_policy[0].max_retention_days == 14
    error_message = "Snapshots must be kept 14 days by default."
  }

  assert {
    condition     = google_compute_resource_policy.snapshots.snapshot_schedule_policy[0].retention_policy[0].on_source_disk_delete == "KEEP_AUTO_SNAPSHOTS"
    error_message = "Snapshots must outlive the disk."
  }
}

run "dns_and_alerts_are_optional" {
  command = plan

  assert {
    condition     = length(google_dns_record_set.a) == 0 && length(google_monitoring_notification_channel.email) == 0
    error_message = "No DNS record or notification channel unless asked for."
  }
}

run "dns_and_alerts_when_configured" {
  command = plan

  variables {
    dns_managed_zone = "example-com"
    alert_email      = "oncall@example.com"
  }

  assert {
    condition     = google_dns_record_set.a[0].name == "vowra.example.com." && google_dns_record_set.a[0].type == "A"
    error_message = "The A record must be created for the domain."
  }

  assert {
    condition     = length(google_monitoring_notification_channel.email) == 1
    error_message = "An email channel must be created when alert_email is set."
  }
}

run "unpinned_images_are_refused" {
  command = plan

  variables {
    vowra_image = "europe-west2-docker.pkg.dev/vowra-test/vowra/vowra:latest"
  }

  expect_failures = [terraform_data.vm_config]
}

run "unpinned_images_allowed_when_explicitly_opted_out" {
  command = plan

  variables {
    vowra_image          = "europe-west2-docker.pkg.dev/vowra-test/vowra/vowra:dev"
    require_image_digest = false
  }

  assert {
    condition     = strcontains(google_compute_instance.this.metadata["user-data"], ":dev")
    error_message = "The tag must be used when digests are not required."
  }
}

run "bad_inputs_are_rejected" {
  command = plan

  variables {
    zone        = "us-central1-a"
    domain      = "Not A Domain"
    vowra_image = "docker.io/someone/vowra:latest"
  }

  expect_failures = [var.zone, var.domain, var.vowra_image]
}
