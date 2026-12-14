# Example values. Put your real ones in staging.local.tfvars (git-ignored); `make plan`
# and the deploy workflow use the .local file when it exists.
project_id            = "my-vowra-staging"
region                = "europe-west2"
zone                  = "europe-west2-a"
environment           = "staging"
domain                = "vowra-staging.example.com"
service_account_email = "vowra-runtime@my-vowra-staging.iam.gserviceaccount.com" # bootstrap output runtime_service_account

machine_type            = "e2-small"
data_disk_size_gb       = 10
snapshot_retention_days = 7

# Optional
# dns_managed_zone  = "example-com"         # Cloud DNS zone in this project; otherwise point DNS at output ip_address
# alert_email       = "oncall@example.com"
# kms_key_self_link = "projects/.../locations/europe-west2/keyRings/vowra/cryptoKeys/disks"
