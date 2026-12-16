# One Vowra environment on Compute Engine:
#   VPC + subnet, firewall (HTTPS in, SSH from IAP only), static IP,
#   an encrypted persistent data disk with daily snapshots, and a
#   Container-Optimized OS VM that runs Vowra behind Caddy (TLS).
#
# Vowra v0.1 keeps its state, including the service signing keys and the
# transparency log, in one SQLite file. It must run as exactly one instance
# on one block disk, so this module deliberately creates a single VM.

locals {
  name = "vowra-${var.environment}"

  labels = merge(var.labels, {
    app         = "vowra"
    environment = var.environment
    managed-by  = "terraform"
  })

  registry_host = split("/", var.vowra_image)[0]
  network_tag   = local.name
  data_device   = "vowra-data"

  relay_domain = coalesce(var.relay_domain, "relay.${var.domain}")
  public_host  = coalesce(var.public_host, var.domain)
  cloud_init = templatefile("${path.module}/templates/cloud-init.yaml.tftpl", {
    domain        = var.domain
    relay_domain  = local.relay_domain
    public_host   = local.public_host
    signup        = var.signup
    vowra_image   = var.vowra_image
    caddy_image   = var.caddy_image
    registry_host = local.registry_host
    data_device   = local.data_device
    caddyfile_b64 = base64encode(file("${path.module}/../../../caddy/Caddyfile"))
  })
}

# A change to what runs on the VM (image, domain, settings) replaces the VM.
# The data disk and the IP are separate resources and survive the swap.
resource "terraform_data" "vm_config" {
  input = sha256(local.cloud_init)

  lifecycle {
    precondition {
      condition     = !var.require_image_digest || strcontains(var.vowra_image, "@sha256:")
      error_message = "vowra_image must be pinned by digest (…@sha256:…). Set require_image_digest = false only for development."
    }
  }
}

# ------------------------------------------------------------------ network

resource "google_compute_network" "this" {
  project                         = var.project_id
  name                            = local.name
  auto_create_subnetworks         = false
  routing_mode                    = "REGIONAL"
  delete_default_routes_on_create = false
}

resource "google_compute_subnetwork" "this" {
  project                  = var.project_id
  name                     = local.name
  region                   = var.region
  network                  = google_compute_network.this.id
  ip_cidr_range            = var.subnet_cidr
  private_ip_google_access = true

  log_config {
    aggregation_interval = "INTERVAL_10_MIN"
    flow_sampling        = 0.5
    metadata             = "INCLUDE_ALL_METADATA"
  }
}

# Ingress is denied by default in a VPC; these are the only openings.
resource "google_compute_firewall" "https" {
  project     = var.project_id
  name        = "${local.name}-allow-https"
  network     = google_compute_network.this.id
  description = "HTTP (redirect and ACME) and HTTPS to the Caddy proxy."
  direction   = "INGRESS"
  priority    = 1000

  source_ranges = ["0.0.0.0/0"]
  target_tags   = [local.network_tag]

  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }

  allow {
    protocol = "udp"
    ports    = ["443"]
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_firewall" "iap_ssh" {
  count = var.allow_iap_ssh ? 1 : 0

  project     = var.project_id
  name        = "${local.name}-allow-iap-ssh"
  network     = google_compute_network.this.id
  description = "SSH from Identity-Aware Proxy only; there is no SSH from the internet."
  direction   = "INGRESS"
  priority    = 1000

  source_ranges = ["35.235.240.0/20"]
  target_tags   = [local.network_tag]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_address" "this" {
  project      = var.project_id
  name         = local.name
  region       = var.region
  address_type = "EXTERNAL"
  network_tier = "PREMIUM"
  labels       = local.labels
}

# ------------------------------------------------------------------ storage

resource "google_compute_resource_policy" "snapshots" {
  project = var.project_id
  name    = "${local.name}-daily"
  region  = var.region

  snapshot_schedule_policy {
    schedule {
      daily_schedule {
        days_in_cycle = 1
        start_time    = var.snapshot_start_time
      }
    }

    retention_policy {
      max_retention_days    = var.snapshot_retention_days
      on_source_disk_delete = "KEEP_AUTO_SNAPSHOTS"
    }

    snapshot_properties {
      labels            = local.labels
      storage_locations = [var.region]
      guest_flush       = false
    }
  }
}

# The disk holds the service signing keys and the transparency log. It cannot
# be destroyed by Terraform; see docs/DEPLOYMENT.md for retiring an environment.
resource "google_compute_disk" "data" {
  project = var.project_id
  name    = "${local.name}-data"
  zone    = var.zone
  type    = var.data_disk_type
  size    = var.data_disk_size_gb
  labels  = local.labels

  dynamic "disk_encryption_key" {
    for_each = var.kms_key_self_link == null ? [] : [var.kms_key_self_link]
    content {
      kms_key_self_link = disk_encryption_key.value
    }
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_compute_disk_resource_policy_attachment" "data" {
  project = var.project_id
  name    = google_compute_resource_policy.snapshots.name
  disk    = google_compute_disk.data.name
  zone    = var.zone
}

# ----------------------------------------------------------------------- VM

data "google_compute_image" "cos" {
  project = "cos-cloud"
  family  = "cos-stable"
}

resource "google_compute_instance" "this" {
  project      = var.project_id
  name         = local.name
  zone         = var.zone
  machine_type = var.machine_type
  tags         = [local.network_tag]
  labels       = local.labels

  allow_stopping_for_update = true

  boot_disk {
    auto_delete = true

    initialize_params {
      image  = data.google_compute_image.cos.self_link
      size   = 20
      type   = "pd-balanced"
      labels = local.labels
    }

    kms_key_self_link = var.kms_key_self_link
  }

  attached_disk {
    source      = google_compute_disk.data.id
    device_name = local.data_device
    mode        = "READ_WRITE"
  }

  network_interface {
    subnetwork = google_compute_subnetwork.this.id

    # Accepted exception: Caddy terminates TLS on this VM, so it needs a public
    # address. The firewall admits only 80/443 (and SSH from IAP). Fronting the
    # VM with an external HTTPS load balancer instead is described in
    # docs/DEPLOYMENT.md.
    #trivy:ignore:GCP-0031
    access_config {
      nat_ip       = google_compute_address.this.address
      network_tier = "PREMIUM"
    }
  }

  service_account {
    email  = var.service_account_email
    scopes = ["cloud-platform"] # access is limited by the account's IAM roles
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  metadata = {
    user-data                 = local.cloud_init
    enable-oslogin            = "TRUE"
    block-project-ssh-keys    = "TRUE"
    serial-port-enable        = "FALSE"
    google-logging-enabled    = "true"
    google-monitoring-enabled = "true"
    cos-update-strategy       = "update_enabled"
  }

  scheduling {
    automatic_restart   = true
    on_host_maintenance = "MIGRATE"
    preemptible         = false
  }

  lifecycle {
    # COS updates itself in place; a newer image in the family must not
    # replace the VM on the next plan.
    ignore_changes       = [boot_disk[0].initialize_params[0].image]
    replace_triggered_by = [terraform_data.vm_config]
  }
}
