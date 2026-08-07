########################################
# Application VM
#
# Deliberate choices:
#   - no public IP, the NIC only lives on the app subnet
#   - password authentication disabled, SSH key only
#   - system assigned managed identity instead of a stored secret
#   - baseline hardening applied at first boot through cloud-init
########################################

resource "azurerm_network_interface" "app" {
  name                = "nic-${local.name_prefix}-app01"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.common_tags

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.tier["app"].id
    private_ip_address_allocation = "Dynamic"
  }
}

resource "azurerm_linux_virtual_machine" "app" {
  name                  = "vm-${local.name_prefix}-app01"
  location              = azurerm_resource_group.main.location
  resource_group_name   = azurerm_resource_group.main.name
  size                  = var.vm_size
  admin_username        = var.admin_username
  network_interface_ids = [azurerm_network_interface.app.id]
  tags                  = local.common_tags

  # No password fallback. If the key is lost, the VM is rebuilt.
  disable_password_authentication = true

  admin_ssh_key {
    username   = var.admin_username
    public_key = var.admin_ssh_public_key
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  identity {
    type = "SystemAssigned"
  }

  custom_data = base64encode(file("${path.module}/../scripts/cloud-init-hardening.yaml"))

  boot_diagnostics {}
}

# The VM reads secrets through its own identity. No credentials on disk,
# and the grant is scoped to this single vault.
resource "azurerm_role_assignment" "vm_reads_secrets" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_linux_virtual_machine.app.identity[0].principal_id
}
