output "servicebus_namespace_name" {
  description = "Azure Service Bus namespace name."
  value       = azurerm_servicebus_namespace.this.name
}

output "servicebus_namespace_id" {
  description = "Azure Service Bus namespace resource ID (scope for Azure Service Bus Data Owner)."
  value       = azurerm_servicebus_namespace.this.id
}
