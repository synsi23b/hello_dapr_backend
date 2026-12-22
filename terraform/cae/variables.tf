variable "subscription_id" {
  description = "Azure subscription ID (or set via TF_VAR_subscription_id / ARM_SUBSCRIPTION_ID)."
  type        = string
}

variable "base_state_path" {
  description = "Path to the base layer's local terraform.tfstate."
  type        = string
  default     = "../base/terraform.tfstate"
}

variable "container_app_environment_name" {
  description = "Name of the Azure Container Apps environment."
  type        = string
  default     = "cae-hello-dapr-base"
}

variable "tags" {
  description = "Tags applied to all resources."
  type        = map(string)
  default = {
    project = "hello-dapr"
  }
}
