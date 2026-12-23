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

data "azurerm_client_config" "current" {}

locals {
  rg_name        = data.terraform_remote_state.base.outputs.resource_group_name
  cae_id         = data.terraform_remote_state.cae.outputs.container_app_environment_id
  kv_uri         = data.terraform_remote_state.base.outputs.key_vault_uri
  kv_host        = "${data.terraform_remote_state.base.outputs.key_vault_name}.vault.azure.net"
  blob_endpoint  = data.terraform_remote_state.base.outputs.storage_primary_blob_endpoint
  mongo_uri      = var.mongo_uri
  mongo_db       = var.mongo_db
  identities     = data.terraform_remote_state.base.outputs.identities
  dapr_pubsub_id = local.identities.dapr_pubsub.id
}

# -----------------------------------------------------------------------------
# Container App: checkpoint-receiver (internal HTTPS ingress, Dapr enabled)
# -----------------------------------------------------------------------------
resource "azurerm_container_app" "checkpoint_receiver" {
  name                         = "ca-checkpoint-receiver"
  container_app_environment_id = local.cae_id
  resource_group_name          = local.rg_name
  revision_mode                = "Single"
  tags                         = var.tags

  identity {
    type = "UserAssigned"
    identity_ids = [
      local.identities.checkpoint_receiver.id,
      local.dapr_pubsub_id,
    ]
  }

  dapr {
    app_id       = "ledger-checkpoint"
    app_port     = 8000
    app_protocol = "http"
  }

  ingress {
    external_enabled = false
    target_port      = 8000
    transport        = "auto"

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    min_replicas = var.subscriber_min_replicas
    max_replicas = var.max_replicas

    container {
      name   = "ledger-checkpoint"
      image  = var.checkpoint_receiver_image
      cpu    = 0.25
      memory = "0.5Gi"

      env {
        name  = "AZURE_CLIENT_ID"
        value = local.identities.checkpoint_receiver.client_id
      }
      env {
        name  = "CHECKPOINT_STORAGE_BACKEND"
        value = "azure"
      }
      env {
        name  = "AZURE_STORAGE_ACCOUNT_URL"
        value = local.blob_endpoint
      }
      env {
        name  = "CHECKPOINTS_CONTAINER"
        value = "checkpoints"
      }
      env {
        name  = "INCIDENTS_CONTAINER"
        value = "incidents"
      }
      env {
        name  = "RECEIVER_STATE_CONTAINER"
        value = "receiver-state"
      }
      env {
        name  = "KEY_RESOLVER_BACKEND"
        value = "azure"
      }
      env {
        name  = "KEY_VAULT_ALLOWED_HOSTS"
        value = local.kv_host
      }
      env {
        name  = "KEY_VAULT_ALLOWED_KEY_NAMES"
        value = var.key_vault_key_name
      }
      env {
        name  = "AUTH_MODE"
        value = var.auth_mode
      }
      env {
        name  = "ENTRA_TENANT_ID"
        value = data.azurerm_client_config.current.tenant_id
      }
      env {
        name  = "ENTRA_CLIENT_ID"
        value = var.entra_client_id
      }
      dynamic "env" {
        for_each = var.read_role != "" ? [var.read_role] : []
        content {
          name  = "READ_ROLE"
          value = env.value
        }
      }
      env {
        name  = "LOG_FORMAT"
        value = var.log_format
      }
      env {
        name  = "DASHBOARD_ENABLED"
        value = "1"
      }
      env {
        name  = "ALLOWLIST_JSON"
        value = var.allowlist_json
      }
      env {
        name  = "DAPR_PUBSUB_NAME"
        value = "pubsub"
      }
      env {
        name  = "LEDGER_TOPIC"
        value = "ledger-entries"
      }
    }
  }
}

# -----------------------------------------------------------------------------
# Container App: time-tracker (internal ingress, Dapr enabled, ACR pull)
# -----------------------------------------------------------------------------
resource "azurerm_container_app" "time_tracker" {
  name                         = "ca-time-tracker"
  container_app_environment_id = local.cae_id
  resource_group_name          = local.rg_name
  revision_mode                = "Single"
  tags                         = var.tags

  lifecycle {
    ignore_changes = [template[0].container[0].image]
  }

  identity {
    type = "UserAssigned"
    identity_ids = [
      local.identities.time_tracker.id,
      local.dapr_pubsub_id,
    ]
  }

  secret {
    name  = "mongo-uri"
    value = local.mongo_uri
  }

  dapr {
    app_id       = "time-tracker"
    app_port     = 8000
    app_protocol = "http"
  }

  ingress {
    external_enabled = false
    target_port      = 8000
    transport        = "auto"

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    min_replicas = var.min_replicas
    max_replicas = var.max_replicas

    container {
      name   = "time-tracker"
      image  = "${var.registry_prefix}/time-tracker:${var.image_tag}"
      cpu    = 0.25
      memory = "0.5Gi"

      env {
        name  = "AZURE_CLIENT_ID"
        value = local.identities.time_tracker.client_id
      }
      env {
        name        = "MONGO_URI"
        secret_name = "mongo-uri"
      }
      env {
        name  = "MONGO_DB"
        value = local.mongo_db
      }
      env {
        name  = "APP_ID"
        value = "time-tracker"
      }
      env {
        name  = "DAPR_PUBSUB_NAME"
        value = "pubsub"
      }
      env {
        name  = "LEDGER_TOPIC"
        value = "ledger-entries"
      }
      env {
        name  = "SIGNER_BACKEND"
        value = "azure"
      }
      env {
        name  = "KEY_RESOLVER_BACKEND"
        value = "azure"
      }
      env {
        name  = "KEY_VAULT_URL"
        value = local.kv_uri
      }
      env {
        name  = "KEY_VAULT_KEY_NAME"
        value = var.key_vault_key_name
      }
      env {
        name  = "KEY_VAULT_ALLOWED_HOSTS"
        value = local.kv_host
      }
      env {
        name  = "KEY_VAULT_ALLOWED_KEY_NAMES"
        value = var.key_vault_key_name
      }
      env {
        name  = "AUTH_MODE"
        value = var.auth_mode
      }
      env {
        name  = "ENTRA_TENANT_ID"
        value = data.azurerm_client_config.current.tenant_id
      }
      env {
        name  = "ENTRA_CLIENT_ID"
        value = var.entra_client_id
      }
    }
  }
}

# -----------------------------------------------------------------------------
# Container App: worktype-mirror (internal ingress, Dapr enabled, ACR pull)
# -----------------------------------------------------------------------------
resource "azurerm_container_app" "worktype_mirror" {
  name                         = "ca-worktype-mirror"
  container_app_environment_id = local.cae_id
  resource_group_name          = local.rg_name
  revision_mode                = "Single"
  tags                         = var.tags

  lifecycle {
    ignore_changes = [template[0].container[0].image]
  }

  identity {
    type = "UserAssigned"
    identity_ids = [
      local.identities.worktype_mirror.id,
      local.dapr_pubsub_id,
    ]
  }

  dapr {
    app_id       = "worktype-mirror"
    app_port     = 8000
    app_protocol = "http"
  }

  ingress {
    external_enabled = false
    target_port      = 8000
    transport        = "auto"

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    min_replicas = var.subscriber_min_replicas
    max_replicas = var.max_replicas

    container {
      name   = "worktype-mirror"
      image  = "${var.registry_prefix}/worktype-mirror:${var.image_tag}"
      cpu    = 0.25
      memory = "0.5Gi"

      env {
        name  = "AZURE_CLIENT_ID"
        value = local.identities.worktype_mirror.client_id
      }
      env {
        name  = "KEY_RESOLVER_BACKEND"
        value = "azure"
      }
      env {
        name  = "KEY_VAULT_ALLOWED_HOSTS"
        value = local.kv_host
      }
      env {
        name  = "KEY_VAULT_ALLOWED_KEY_NAMES"
        value = var.key_vault_key_name
      }
      env {
        name  = "ALLOWLIST_JSON"
        value = var.allowlist_json
      }
      env {
        name  = "EXPECTED_APP_ID"
        value = "time-tracker"
      }
      env {
        name  = "EXPECTED_LEDGER_ID"
        value = "work_types"
      }
      env {
        name  = "DAPR_PUBSUB_NAME"
        value = "pubsub"
      }
      env {
        name  = "LEDGER_TOPIC"
        value = "ledger-entries"
      }
    }
  }
}

# -----------------------------------------------------------------------------
# Container App: ledger-chaos (internal ingress, Dapr enabled, ACR pull)
# -----------------------------------------------------------------------------
resource "azurerm_container_app" "ledger_chaos" {
  name                         = "ca-ledger-chaos"
  container_app_environment_id = local.cae_id
  resource_group_name          = local.rg_name
  revision_mode                = "Single"
  tags                         = var.tags

  lifecycle {
    ignore_changes = [template[0].container[0].image]
  }

  identity {
    type = "UserAssigned"
    identity_ids = [
      local.identities.ledger_chaos.id,
      local.dapr_pubsub_id,
    ]
  }

  secret {
    name  = "mongo-uri"
    value = local.mongo_uri
  }

  dapr {
    app_id       = "ledger-chaos"
    app_port     = 8000
    app_protocol = "http"
  }

  ingress {
    external_enabled = false
    target_port      = 8000
    transport        = "auto"

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    min_replicas = var.min_replicas
    max_replicas = var.max_replicas

    container {
      name   = "ledger-chaos"
      image  = "${var.registry_prefix}/ledger-chaos:${var.image_tag}"
      cpu    = 0.25
      memory = "0.5Gi"

      env {
        name  = "AZURE_CLIENT_ID"
        value = local.identities.ledger_chaos.client_id
      }
      env {
        name        = "MONGO_URI"
        secret_name = "mongo-uri"
      }
      env {
        name  = "MONGO_DB"
        value = local.mongo_db
      }
      env {
        name  = "LEDGER_COLLECTIONS"
        value = "work_types,verified_days"
      }
      env {
        name  = "TARGET_APP_ID"
        value = "time-tracker"
      }
      env {
        name  = "LEDGER_TOPIC"
        value = "ledger-entries"
      }
      env {
        name  = "DAPR_PUBSUB_NAME"
        value = "pubsub"
      }
      env {
        name  = "DAPR_STATESTORE_NAME"
        value = "statestore"
      }
      env {
        name  = "SIGNER_BACKEND"
        value = "azure"
      }
      env {
        name  = "KEY_VAULT_URL"
        value = local.kv_uri
      }
      env {
        name  = "KEY_VAULT_KEY_NAME"
        value = var.key_vault_key_name
      }
      env {
        name  = "REPLICA_URLS"
        value = "https://${azurerm_container_app.time_tracker.ingress[0].fqdn}"
      }
    }
  }
}

# -----------------------------------------------------------------------------
# Container App: nginx (public HTTPS ingress, no Dapr sidecar)
# -----------------------------------------------------------------------------
resource "azurerm_container_app" "nginx" {
  name                         = "ca-nginx"
  container_app_environment_id = local.cae_id
  resource_group_name          = local.rg_name
  revision_mode                = "Single"
  tags                         = var.tags

  lifecycle {
    ignore_changes = [template[0].container[0].image]
  }

  ingress {
    external_enabled = true
    target_port      = 80
    transport        = "auto"

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    min_replicas = var.min_replicas
    max_replicas = var.max_replicas

    container {
      name   = "nginx"
      image  = "${var.registry_prefix}/nginx:${var.image_tag}"
      cpu    = 0.25
      memory = "0.5Gi"

      env {
        name  = "NGINX_ENVSUBST_FILTER"
        value = "(_URL$|^UI_AUTH_MODE$|^ENTRA_)"
      }
      env {
        name  = "UI_AUTH_MODE"
        value = var.auth_mode
      }
      env {
        name  = "ENTRA_TENANT_ID"
        value = data.azurerm_client_config.current.tenant_id
      }
      env {
        name  = "ENTRA_CLIENT_ID"
        value = var.entra_client_id
      }
      env {
        name  = "ENTRA_SCOPE"
        value = var.entra_scope != "" ? var.entra_scope : (var.entra_client_id != "" ? "api://${var.entra_client_id}/access_as_user" : "")
      }
      env {
        name  = "TIME_TRACKER_URL"
        value = "https://${azurerm_container_app.time_tracker.ingress[0].fqdn}"
      }
      env {
        name  = "WORKTYPE_MIRROR_URL"
        value = "https://${azurerm_container_app.worktype_mirror.ingress[0].fqdn}"
      }
      env {
        name  = "LEDGER_CHAOS_URL"
        value = "https://${azurerm_container_app.ledger_chaos.ingress[0].fqdn}"
      }
      env {
        name  = "LEDGER_CHECKPOINT_URL"
        value = "https://${azurerm_container_app.checkpoint_receiver.ingress[0].fqdn}"
      }
    }
  }
}
