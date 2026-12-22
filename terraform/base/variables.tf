variable "subscription_id" {
  description = "Azure subscription ID (or set via TF_VAR_subscription_id / ARM_SUBSCRIPTION_ID)."
  type        = string
}

variable "location" {
  description = "Azure region for all resources."
  type        = string
  default     = "westeurope"
}

variable "resource_group_name" {
  description = "Name of the resource group for base infrastructure."
  type        = string
  default     = "rg-hello-dapr-base"
}

variable "identities_resource_group_name" {
  description = "Name of the separate resource group for user-assigned managed identities."
  type        = string
  default     = "rg-hello-dapr-identities"
}


variable "tags" {
  description = "Tags applied to all resources."
  type        = map(string)
  default = {
    project = "hello-dapr"
  }
}
