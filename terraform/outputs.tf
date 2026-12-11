output "tenant_id" {
  description = "Entra tenant ID for .env"
  value       = data.azuread_client_config.current.tenant_id
}

output "client_id" {
  description = "App registration client ID for .env"
  value       = azuread_application.triage.client_id
}

output "client_secret" {
  description = "App client secret (store in .env only; never commit)"
  value       = azuread_application_password.triage.value
  sensitive   = true
}

output "resource_group_name" {
  description = "Lab resource group name"
  value       = azurerm_resource_group.lab.name
}

output "service_principal_object_id" {
  description = "Service principal object ID"
  value       = azuread_service_principal.triage.object_id
}
