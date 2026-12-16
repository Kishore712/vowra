module "vowra" {
  source = "../modules/vowra"

  project_id              = var.project_id
  region                  = var.region
  zone                    = var.zone
  environment             = var.environment
  domain                  = var.domain
  public_host             = var.public_host
  vowra_image             = var.vowra_image
  service_account_email   = var.service_account_email
  machine_type            = var.machine_type
  data_disk_size_gb       = var.data_disk_size_gb
  snapshot_retention_days = var.snapshot_retention_days
  kms_key_self_link       = var.kms_key_self_link
  dns_managed_zone        = var.dns_managed_zone
  alert_email             = var.alert_email
  allow_iap_ssh           = var.allow_iap_ssh
  subnet_cidr             = var.subnet_cidr
}
