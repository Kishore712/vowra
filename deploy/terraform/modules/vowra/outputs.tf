output "ip_address" {
  description = "Static external IP. Point var.domain's A record here if Terraform does not manage DNS."
  value       = google_compute_address.this.address
}

output "url" {
  description = "Public base URL."
  value       = "https://${local.public_host}"
}

output "relay_url" {
  description = "The relay's public URL."
  value       = "https://${local.relay_domain}"
}

output "mcp_url" {
  description = "MCP endpoint for assistants (OAuth sign-in, or Authorization: Bearer <agent token>)."
  value       = "https://${local.public_host}/mcp"
}

output "instance_name" {
  value = google_compute_instance.this.name
}

output "data_disk_name" {
  value = google_compute_disk.data.name
}

output "ssh_command" {
  description = "SSH through IAP (needs roles/iap.tunnelResourceAccessor and OS Login)."
  value       = "gcloud compute ssh ${google_compute_instance.this.name} --project ${var.project_id} --zone ${var.zone} --tunnel-through-iap"
}
