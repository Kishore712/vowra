resource "google_dns_record_set" "a" {
  count = var.dns_managed_zone == null ? 0 : 1

  project      = var.project_id
  managed_zone = var.dns_managed_zone
  name         = "${var.domain}."
  type         = "A"
  ttl          = 300
  rrdatas      = [google_compute_address.this.address]
}

resource "google_dns_record_set" "relay" {
  count = var.dns_managed_zone == null ? 0 : 1

  project      = var.project_id
  managed_zone = var.dns_managed_zone
  name         = "${local.relay_domain}."
  type         = "A"
  ttl          = 300
  rrdatas      = [google_compute_address.this.address]
}
