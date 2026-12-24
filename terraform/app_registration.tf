data "azuread_client_config" "current" {}

data "azuread_application_published_app_ids" "well_known" {}

resource "azuread_application" "triage" {
  display_name     = var.app_display_name
  sign_in_audience = "AzureADMyOrg"
  owners           = [data.azuread_client_config.current.object_id]

  # Least-privilege Microsoft Graph application permissions for this lab.
  required_resource_access {
    resource_app_id = data.azuread_application_published_app_ids.well_known.result["MicrosoftGraph"]

    resource_access {
      # AuditLog.Read.All
      id   = "b0afded3-3588-46d8-8b3d-9842eff778da"
      type = "Role"
    }

    resource_access {
      # Directory.Read.All
      id   = "7ab1d382-f21e-4acd-a863-ba3e13f7da61"
      type = "Role"
    }

    resource_access {
      # IdentityRiskyUser.Read.All (optional at runtime if P2 unavailable)
      id   = "dc5007c0-2d7d-4c42-879c-2dab87571379"
      type = "Role"
    }
  }
}

resource "azuread_service_principal" "triage" {
  client_id                    = azuread_application.triage.client_id
  app_role_assignment_required = false
  owners                       = [data.azuread_client_config.current.object_id]
}

resource "azuread_application_password" "triage" {
  application_id = azuread_application.triage.id
  display_name   = "entra-identity-triage-lab"
}

# Read-only Azure RBAC on the lab resource group (no subscription-wide Contributor).
resource "azurerm_role_assignment" "rg_reader" {
  scope                = azurerm_resource_group.lab.id
  role_definition_name = "Reader"
  principal_id         = azuread_service_principal.triage.object_id
}
