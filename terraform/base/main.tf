resource "random_string" "suffix" {
  length  = 6
  upper   = false
  special = false
}

resource "azurerm_resource_group" "this" {
  name     = var.resource_group_name
  location = var.location
  tags     = var.tags
}

resource "azurerm_resource_group" "identities" {
  name     = var.identities_resource_group_name
  location = var.location
  tags     = var.tags
}

# -----------------------------------------------------------------------------
# Storage Account (Standard LRS, public network access, 3 receiver containers)
# -----------------------------------------------------------------------------
resource "azurerm_storage_account" "checkpoints" {
  name                            = "sthellodapr${random_string.suffix.result}"
  resource_group_name             = azurerm_resource_group.this.name
  location                        = azurerm_resource_group.this.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  account_kind                    = "StorageV2"
  min_tls_version                 = "TLS1_2"
  public_network_access_enabled   = true
  allow_nested_items_to_be_public = false
  tags                            = var.tags
}

resource "azurerm_storage_container" "checkpoints" {
  name                  = "checkpoints"
  storage_account_id    = azurerm_storage_account.checkpoints.id
  container_access_type = "private"
}

resource "azurerm_storage_container" "incidents" {
  name                  = "incidents"
  storage_account_id    = azurerm_storage_account.checkpoints.id
  container_access_type = "private"
}

resource "azurerm_storage_container" "receiver_state" {
  name                  = "receiver-state"
  storage_account_id    = azurerm_storage_account.checkpoints.id
  container_access_type = "private"
}

resource "azurerm_storage_container" "dapr_state" {
  name                  = "dapr-state"
  storage_account_id    = azurerm_storage_account.checkpoints.id
  container_access_type = "private"
}


# -----------------------------------------------------------------------------
# Key Vault (Standard tier, RBAC auth, public network access)
# Keys are uploaded/managed manually by the operator (no Crypto Officer needed
# by Terraform).
# -----------------------------------------------------------------------------
data "azurerm_client_config" "current" {}

resource "azurerm_key_vault" "this" {
  name                          = "kv-hellodapr-${random_string.suffix.result}"
  location                      = azurerm_resource_group.this.location
  resource_group_name           = azurerm_resource_group.this.name
  tenant_id                     = data.azurerm_client_config.current.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  public_network_access_enabled = true
  soft_delete_retention_days    = 7
  purge_protection_enabled      = false
  tags                          = var.tags
}


# -----------------------------------------------------------------------------
# User-Assigned Managed Identities (all in dedicated identities RG;
# RBAC role assignments are applied manually)
# -----------------------------------------------------------------------------
resource "azurerm_user_assigned_identity" "dapr_pubsub" {
  name                = "id-dapr-pubsub"
  location            = azurerm_resource_group.identities.location
  resource_group_name = azurerm_resource_group.identities.name
  tags                = var.tags
}

resource "azurerm_user_assigned_identity" "checkpoint_receiver" {
  name                = "id-ca-checkpoint-receiver"
  location            = azurerm_resource_group.identities.location
  resource_group_name = azurerm_resource_group.identities.name
  tags                = var.tags
}

resource "azurerm_user_assigned_identity" "time_tracker" {
  name                = "id-ca-time-tracker"
  location            = azurerm_resource_group.identities.location
  resource_group_name = azurerm_resource_group.identities.name
  tags                = var.tags
}

resource "azurerm_user_assigned_identity" "worktype_mirror" {
  name                = "id-ca-worktype-mirror"
  location            = azurerm_resource_group.identities.location
  resource_group_name = azurerm_resource_group.identities.name
  tags                = var.tags
}

resource "azurerm_user_assigned_identity" "ledger_chaos" {
  name                = "id-ca-ledger-chaos"
  location            = azurerm_resource_group.identities.location
  resource_group_name = azurerm_resource_group.identities.name
  tags                = var.tags
}
