output "resource_group_name" {
  description = "Resource group holding every resource in the lab."
  value       = azurerm_resource_group.main.name
}

output "virtual_network_name" {
  value = azurerm_virtual_network.main.name
}

output "subnet_ids" {
  description = "Subnet IDs per tier."
  value       = { for k, s in azurerm_subnet.tier : k => s.id }
}

output "key_vault_name" {
  value = azurerm_key_vault.main.name
}

output "storage_account_name" {
  value = azurerm_storage_account.logs.name
}

output "vm_private_ip" {
  description = "The VM has no public IP by design. Reach it through Bastion."
  value       = azurerm_network_interface.app.private_ip_address
}

output "log_analytics_workspace_id" {
  value = azurerm_log_analytics_workspace.main.id
}

output "audit_command" {
  description = "Run this after apply to produce the posture report."
  value       = "python3 scripts/azure_audit.py --resource-group ${azurerm_resource_group.main.name} --output docs/audit-report.md"
}
