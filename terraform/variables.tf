variable "subscription_id" {
  description = "Azure subscription ID to deploy into."
  type        = string
}

variable "project" {
  description = "Short project name used as a prefix for resource names."
  type        = string
  default     = "slz"

  validation {
    condition     = can(regex("^[a-z0-9]{2,8}$", var.project))
    error_message = "Project must be 2 to 8 lowercase letters or digits (storage account names are restrictive)."
  }
}

variable "environment" {
  description = "Environment tag, for example lab, dev or prod."
  type        = string
  default     = "lab"
}

variable "location" {
  description = "Azure region."
  type        = string
  default     = "norwayeast"
}

variable "address_space" {
  description = "CIDR block for the virtual network."
  type        = string
  default     = "10.20.0.0/16"
}

variable "subnet_prefixes" {
  description = "CIDR block per tier. Keys are used to build resource names."
  type        = map(string)

  default = {
    web  = "10.20.1.0/24"
    app  = "10.20.2.0/24"
    data = "10.20.3.0/24"
  }
}

variable "bastion_subnet_prefix" {
  description = "CIDR for AzureBastionSubnet. Azure requires /26 or larger."
  type        = string
  default     = "10.20.250.0/26"
}

variable "admin_username" {
  description = "Admin user for the application VM."
  type        = string
  default     = "azureadmin"
}

variable "admin_ssh_public_key" {
  description = "SSH public key used for the VM admin user. Passwords are disabled by design."
  type        = string
}

variable "vm_size" {
  description = "VM SKU. Standard_B2s stays inside most student and free tier budgets."
  type        = string
  default     = "Standard_B2s"
}

variable "deploy_bastion" {
  description = "Azure Bastion is convenient but costs money per hour. Set to false to keep the lab cheap."
  type        = bool
  default     = false
}

variable "log_retention_days" {
  description = "Retention for the Log Analytics workspace."
  type        = number
  default     = 30
}

variable "tags" {
  description = "Extra tags merged onto every resource."
  type        = map(string)
  default     = {}
}
