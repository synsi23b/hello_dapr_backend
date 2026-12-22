output "checkpoint_receiver_url" {
  description = "Public HTTPS URL of the checkpoint receiver Container App."
  value       = "https://${azurerm_container_app.checkpoint_receiver.ingress[0].fqdn}"
}

output "nginx_url" {
  description = "Public HTTPS URL of the nginx frontend/proxy."
  value       = "https://${azurerm_container_app.nginx.ingress[0].fqdn}"
}

output "time_tracker_internal_fqdn" {
  description = "Internal FQDN of time-tracker."
  value       = azurerm_container_app.time_tracker.ingress[0].fqdn
}

output "worktype_mirror_internal_fqdn" {
  description = "Internal FQDN of worktype-mirror."
  value       = azurerm_container_app.worktype_mirror.ingress[0].fqdn
}

output "ledger_chaos_internal_fqdn" {
  description = "Internal FQDN of ledger-chaos."
  value       = azurerm_container_app.ledger_chaos.ingress[0].fqdn
}
