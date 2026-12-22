data "terraform_remote_state" "base" {
  backend = "local"
  config = {
    path = var.base_state_path
  }
}

data "terraform_remote_state" "cae" {
  backend = "local"
  config = {
    path = var.cae_state_path
  }
}

resource "random_string" "suffix" {
  length  = 6
  upper   = false
  special = false
}

# -----------------------------------------------------------------------------
# Ephemeral Azure Service Bus (Standard SKU required for topics / Dapr pubsub)
# Destroy this stack when idle to stop the ~$10/mo Service Bus base charge.
# -----------------------------------------------------------------------------
resource "azurerm_servicebus_namespace" "this" {
  name                          = "sb-hellodapr-${random_string.suffix.result}"
  location                      = data.terraform_remote_state.base.outputs.location
  resource_group_name           = data.terraform_remote_state.base.outputs.resource_group_name
  sku                           = "Standard"
  public_network_access_enabled = true
  tags                          = var.tags
}

resource "azurerm_servicebus_topic" "ledger_entries" {
  name         = "ledger-entries"
  namespace_id = azurerm_servicebus_namespace.this.id
}

# -----------------------------------------------------------------------------
# Dapr Component: pubsub (Azure Service Bus Topics, UAMI via id-dapr-pubsub)
# -----------------------------------------------------------------------------
resource "azurerm_container_app_environment_dapr_component" "pubsub" {
  name                         = "pubsub"
  container_app_environment_id = data.terraform_remote_state.cae.outputs.container_app_environment_id
  component_type               = "pubsub.azure.servicebus.topics"
  version                      = "v1"

  metadata {
    name  = "namespaceName"
    value = "${azurerm_servicebus_namespace.this.name}.servicebus.windows.net"
  }
  metadata {
    name  = "azureClientId"
    value = data.terraform_remote_state.base.outputs.identities.dapr_pubsub.client_id
  }
  metadata {
    name  = "lockDurationInSec"
    value = "300"
  }
  metadata {
    name  = "lockRenewalInSec"
    value = "60"
  }
  metadata {
    name  = "maxDeliveryCount"
    value = "10"
  }
  metadata {
    name  = "maxConcurrentHandlers"
    value = "4"
  }
  metadata {
    name  = "enableDeadLettering"
    value = "true"
  }

  scopes = [
    "time-tracker",
    "worktype-mirror",
    "ledger-chaos",
    "ledger-checkpoint",
  ]
}
