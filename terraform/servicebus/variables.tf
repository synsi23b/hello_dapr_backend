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

variable "tags" {
  description = "Tags applied to all resources."
  type        = map(string)
  default = {
    project = "hello-dapr"
  }
}
