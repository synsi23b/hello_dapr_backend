data "terraform_remote_state" "base" {
  backend = "local"
  config = {
    path = var.base_state_path
  }
}

# -----------------------------------------------------------------------------
# Container Apps Environment (Consumption-only, no Log Analytics to save cost)
# -----------------------------------------------------------------------------
resource "azurerm_container_app_environment" "this" {
  name                = var.container_app_environment_name
  location            = data.terraform_remote_state.base.outputs.location
  resource_group_name = data.terraform_remote_state.base.outputs.resource_group_name
  tags                = var.tags
}


# -----------------------------------------------------------------------------
# Dapr Component: statestore (Azure Blob Storage; scoped to ledger-chaos only)
# -----------------------------------------------------------------------------
resource "azurerm_container_app_environment_dapr_component" "statestore" {
  name                         = "statestore"
  container_app_environment_id = azurerm_container_app_environment.this.id
  component_type               = "state.azure.blobstorage"
  version                      = "v1"

  metadata {
    name  = "accountName"
    value = data.terraform_remote_state.base.outputs.storage_account_name
  }
  metadata {
    name  = "containerName"
    value = data.terraform_remote_state.base.outputs.dapr_state_container_name
  }
  metadata {
    name  = "azureClientId"
    value = data.terraform_remote_state.base.outputs.identities.ledger_chaos.client_id
  }

  scopes = [
    "ledger-chaos",
  ]
}
