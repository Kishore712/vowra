# Example values. Put your real ones in production.local.tfvars (git-ignored); `make plan`
# and the deploy workflow use the .local file when it exists.
project_id            = "my-vowra-production"
region                = "europe-west2"
zone                  = "europe-west2-a"
environment           = "production"
domain                = "vowra.example.com"
service_account_email = "vowra-runtime@my-vowra-production.iam.gserviceaccount.com" # bootstrap output runtime_service_account

machine_type            = "e2-medium"
data_disk_size_gb       = 20
snapshot_retention_days = 30

# Optional
# dns_managed_zone  = "example-com"         # Cloud DNS zone in this project; otherwise point DNS at output ip_address
# alert_email       = "oncall@example.com"
# kms_key_self_link = "projects/.../locations/europe-west2/keyRings/vowra/cryptoKeys/disks"
