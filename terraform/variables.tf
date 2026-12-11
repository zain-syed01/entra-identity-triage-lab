variable "subscription_id" {
  type        = string
  description = "Azure subscription ID used by the azurerm provider."
}

variable "location" {
  type        = string
  description = "Azure region for the lab resource group."
  default     = "eastus"
}

variable "resource_group_name" {
  type        = string
  description = "Name of the lab resource group."
  default     = "rg-entra-identity-triage"
}

variable "app_display_name" {
  type        = string
  description = "Display name for the Entra app registration."
  default     = "entra-identity-triage-lab"
}
