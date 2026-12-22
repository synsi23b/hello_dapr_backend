output "resource_group_name" {
  description = "Base infrastructure resource group name."
  value       = azurerm_resource_group.this.name
}

output "identities_resource_group_name" {
  description = "Resource group holding all user-assigned managed identities."
  value       = azurerm_resource_group.identities.name
}

output "location" {
  description = "Azure region."
  value       = azurerm_resource_group.this.location
}

output "storage_account_name" {
  description = "Created storage account name."
  value       = azurerm_storage_account.checkpoints.name
}

output "storage_primary_blob_endpoint" {
  description = "Primary Blob endpoint URL."
  value       = azurerm_storage_account.checkpoints.primary_blob_endpoint
}

output "dapr_state_container_name" {
  description = "Blob container name used by Dapr statestore."
  value       = azurerm_storage_container.dapr_state.name
}


output "key_vault_id" {
  description = "Key Vault resource ID."
  value       = azurerm_key_vault.this.id
}

output "key_vault_name" {
  description = "Created Key Vault name."
  value       = azurerm_key_vault.this.name
}

output "key_vault_uri" {
  description = "Key Vault URI."
  value       = azurerm_key_vault.this.vault_uri
}


output "identities" {
  description = "User-assigned managed identities (id, client_id, principal_id)."
  value = {
    dapr_pubsub = {
      id           = azurerm_user_assigned_identity.dapr_pubsub.id
      client_id    = azurerm_user_assigned_identity.dapr_pubsub.client_id
      principal_id = azurerm_user_assigned_identity.dapr_pubsub.principal_id
    }
    checkpoint_receiver = {
      id           = azurerm_user_assigned_identity.checkpoint_receiver.id
      client_id    = azurerm_user_assigned_identity.checkpoint_receiver.client_id
      principal_id = azurerm_user_assigned_identity.checkpoint_receiver.principal_id
    }
    time_tracker = {
      id           = azurerm_user_assigned_identity.time_tracker.id
      client_id    = azurerm_user_assigned_identity.time_tracker.client_id
      principal_id = azurerm_user_assigned_identity.time_tracker.principal_id
    }
    worktype_mirror = {
      id           = azurerm_user_assigned_identity.worktype_mirror.id
      client_id    = azurerm_user_assigned_identity.worktype_mirror.client_id
      principal_id = azurerm_user_assigned_identity.worktype_mirror.principal_id
    }
    ledger_chaos = {
      id           = azurerm_user_assigned_identity.ledger_chaos.id
      client_id    = azurerm_user_assigned_identity.ledger_chaos.client_id
      principal_id = azurerm_user_assigned_identity.ledger_chaos.principal_id
    }
  }
}
