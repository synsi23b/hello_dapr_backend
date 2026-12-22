variable "subscription_id" {
  description = "Azure subscription ID (or set via TF_VAR_subscription_id / ARM_SUBSCRIPTION_ID)."
  type        = string
}

variable "base_state_path" {
  description = "Path to the base layer's local terraform.tfstate."
  type        = string
  default     = "../base/terraform.tfstate"
}

variable "cae_state_path" {
  description = "Path to the CAE layer's local terraform.tfstate."
  type        = string
  default     = "../cae/terraform.tfstate"
}

variable "checkpoint_receiver_image" {
  description = "Container image for checkpoint receiver."
  type        = string
  default     = "ghcr.io/synsi23b/dapr-ledger-checkpoint:0.4.0"
}

variable "registry_prefix" {
  description = "Public container registry prefix for custom app images (e.g. 'ghcr.io/<your-org>' or 'docker.io/<your-user>')."
  type        = string
}

variable "image_tag" {
  description = "Default tag for custom app images (time-tracker, worktype-mirror, ledger-chaos, nginx)."
  type        = string
  default     = "latest"
}

variable "key_vault_key_name" {
  description = "Key Vault EC P-256 signing key name uploaded by the operator."
  type        = string
  default     = "time-tracker-signing"
}

variable "auth_mode" {
  description = "Authentication mode for checkpoint-receiver and time-tracker ('entra' recommended for public ingress; 'easyauth' only if ACA Easy Auth is configured)."
  type        = string
  default     = "entra"
}

variable "entra_client_id" {
  description = "Microsoft Entra ID application (client) ID / audience when auth_mode = 'entra'."
  type        = string
  default     = ""
}

variable "app_api_token" {
  description = "Optional Dapr app-api-token for checkpoint-receiver. Leave empty + set insecure_dev=true for ACA managed Dapr."
  type        = string
  default     = ""
  sensitive   = true
}

variable "insecure_dev" {
  description = "Sets DAPR_LEDGER_INSECURE_DEV=1 on checkpoint-receiver (needed if APP_API_TOKEN is unset for ACA managed Dapr)."
  type        = bool
  default     = false
}

variable "mongo_uri" {
  description = "MongoDB connection string (e.g. MongoDB Atlas M0 free tier mongodb+srv://...)."
  type        = string
  sensitive   = true
}

variable "mongo_db" {
  description = "MongoDB database name."
  type        = string
  default     = "hello_dapr"
}

variable "allowlist_json" {
  description = "JSON allowlist policy mapping app_id to allowed ledgers and versioned Key Vault key IDs."
  type        = string
  default     = "{\"allow_all_local\":false,\"apps\":{}}"
}

variable "min_replicas" {
  description = "Minimum replicas for HTTP-only container apps (0 scales to zero to minimize cost)."
  type        = number
  default     = 0
}

variable "subscriber_min_replicas" {
  description = "Minimum replicas for Service Bus pub/sub subscribers (1 keeps Dapr sidecars consuming without a KEDA scale rule)."
  type        = number
  default     = 1
}

variable "max_replicas" {
  description = "Maximum replicas per container app."
  type        = number
  default     = 1
}

variable "tags" {
  description = "Tags applied to all resources."
  type        = map(string)
  default = {
    project = "hello-dapr"
  }
}
