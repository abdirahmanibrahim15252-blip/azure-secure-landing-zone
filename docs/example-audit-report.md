# Azure posture report

Resource group: `rg-demo-insecure`

| Severity | Count |
| --- | --- |
| HIGH | 10 |
| MEDIUM | 5 |
| LOW | 2 |

## Findings

### [HIGH] PostgreSQL exposed to the internet

- Resource: `nsg-db/allow-postgres-from-anywhere`
- Detail: Rule 'allow-postgres-from-anywhere' (priority 100) allows inbound PostgreSQL on port 5432 from 0.0.0.0/0.
- Control: CIS Azure 6.1/6.2, NIST CSF PR.AC-5, ISO 27001 A.8.20
- Remediation: Remove the rule and reach the host through Bastion or a jump host, or narrow the source to a known admin prefix.

### [HIGH] SSH exposed to the internet

- Resource: `nsg-legacy-web/allow-any-any`
- Detail: Rule 'allow-any-any' (priority 100) allows inbound SSH on port 22 from Internet.
- Control: CIS Azure 6.1/6.2, NIST CSF PR.AC-5, ISO 27001 A.8.20
- Remediation: Remove the rule and reach the host through Bastion or a jump host, or narrow the source to a known admin prefix.

### [HIGH] MSSQL exposed to the internet

- Resource: `nsg-legacy-web/allow-any-any`
- Detail: Rule 'allow-any-any' (priority 100) allows inbound MSSQL on port 1433 from Internet.
- Control: CIS Azure 6.1/6.2, NIST CSF PR.AC-5, ISO 27001 A.8.20
- Remediation: Remove the rule and reach the host through Bastion or a jump host, or narrow the source to a known admin prefix.

### [HIGH] MySQL exposed to the internet

- Resource: `nsg-legacy-web/allow-any-any`
- Detail: Rule 'allow-any-any' (priority 100) allows inbound MySQL on port 3306 from Internet.
- Control: CIS Azure 6.1/6.2, NIST CSF PR.AC-5, ISO 27001 A.8.20
- Remediation: Remove the rule and reach the host through Bastion or a jump host, or narrow the source to a known admin prefix.

### [HIGH] RDP exposed to the internet

- Resource: `nsg-legacy-web/allow-any-any`
- Detail: Rule 'allow-any-any' (priority 100) allows inbound RDP on port 3389 from Internet.
- Control: CIS Azure 6.1/6.2, NIST CSF PR.AC-5, ISO 27001 A.8.20
- Remediation: Remove the rule and reach the host through Bastion or a jump host, or narrow the source to a known admin prefix.

### [HIGH] PostgreSQL exposed to the internet

- Resource: `nsg-legacy-web/allow-any-any`
- Detail: Rule 'allow-any-any' (priority 100) allows inbound PostgreSQL on port 5432 from Internet.
- Control: CIS Azure 6.1/6.2, NIST CSF PR.AC-5, ISO 27001 A.8.20
- Remediation: Remove the rule and reach the host through Bastion or a jump host, or narrow the source to a known admin prefix.

### [HIGH] All ports open to the internet

- Resource: `nsg-legacy-web/allow-any-any`
- Detail: Rule 'allow-any-any' allows every destination port from Internet.
- Control: CIS Azure 6.x, NIST CSF PR.AC-5
- Remediation: Replace the wildcard with the specific ports the workload needs.

### [HIGH] RDP exposed to the internet

- Resource: `nsg-legacy-web/rdp-for-support`
- Detail: Rule 'rdp-for-support' (priority 110) allows inbound RDP on port 3389 from *.
- Control: CIS Azure 6.1/6.2, NIST CSF PR.AC-5, ISO 27001 A.8.20
- Remediation: Remove the rule and reach the host through Bastion or a jump host, or narrow the source to a known admin prefix.

### [HIGH] Storage account accepts plain HTTP

- Resource: `stlegacybackups`
- Detail: Traffic to this account is not forced onto TLS.
- Control: CIS Azure 3.1, NIST CSF PR.DS-2, ISO 27001 A.8.24
- Remediation: Set https_traffic_only_enabled = true.

### [HIGH] Anonymous blob access allowed

- Resource: `stlegacybackups`
- Detail: Containers in this account can be made publicly readable.
- Control: CIS Azure 3.7, NIST CSF PR.AC-3
- Remediation: Set allow_nested_items_to_be_public = false.

### [MEDIUM] Purge protection not enabled

- Resource: `kv-legacy`
- Detail: A deleted vault can be purged before the retention window ends, which destroys both the secrets and the audit trail.
- Control: CIS Azure 8.5, ISO 27001 A.8.10
- Remediation: Set purge_protection_enabled = true.

### [MEDIUM] Key Vault reachable from all networks

- Resource: `kv-legacy`
- Detail: The vault firewall does not restrict source networks.
- Control: CIS Azure 8.6, NIST CSF PR.AC-5
- Remediation: Set default_action = Deny and allow only the app subnet.

### [MEDIUM] Public IP address in the resource group

- Resource: `pip-vm-db01`
- Detail: Public IP 'pip-vm-db01' (20.31.44.2) enlarges the internet facing surface.
- Control: NIST CSF PR.AC-5, ISO 27001 A.8.20
- Remediation: Confirm it is required. Prefer Bastion or Private Link for access.

### [MEDIUM] Weak minimum TLS version (TLS1_0)

- Resource: `stlegacybackups`
- Detail: Clients may negotiate a deprecated TLS version.
- Control: CIS Azure 3.15, ISO 27001 A.8.24
- Remediation: Set min_tls_version = TLS1_2.

### [MEDIUM] Storage firewall allows all networks

- Resource: `stlegacybackups`
- Detail: The account is reachable from any network by default.
- Control: CIS Azure 3.8, NIST CSF PR.AC-5
- Remediation: Set default_action = Deny and allow only the subnets that need access.

### [LOW] Vault uses legacy access policies

- Resource: `kv-legacy`
- Detail: Access policies are harder to review and cannot be inherited or scoped like RBAC.
- Control: NIST CSF PR.AC-4
- Remediation: Set enable_rbac_authorization = true and grant built in Key Vault roles.

### [LOW] No explicit inbound deny rule

- Resource: `nsg-legacy-web`
- Detail: The NSG relies on the implicit default deny. An explicit deny at the end of the rule list makes the intent reviewable.
- Control: ISO 27001 A.8.20
- Remediation: Add a deny all inbound rule at priority 4096.

## Scope checked

- NSG nsg-legacy-web
- NSG nsg-db
- Storage stlegacybackups
- Key Vault kv-legacy
- 1 public IP address(es)
