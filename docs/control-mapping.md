# Control mapping

Each technical control in the lab, mapped to the frameworks a reviewer is likely to ask
about. CIS references are to the Azure Foundations Benchmark, ISO references are to
27001:2022 Annex A.

| # | Control in this lab | Where | CIS Azure | NIST CSF | ISO 27001:2022 |
| --- | --- | --- | --- | --- | --- |
| 1 | Tiered subnets, traffic only flows inward one hop | `network.tf` | 6.x | PR.AC-5 | A.8.20, A.8.22 |
| 2 | No management ports reachable from the internet | `network.tf` | 6.1, 6.2 | PR.AC-3, PR.AC-5 | A.8.20 |
| 3 | Explicit deny all inbound on every NSG | `network.tf` | 6.x | PR.AC-5 | A.8.20 |
| 4 | Data tier denied outbound internet access | `network.tf` | 6.x | PR.DS-5 | A.8.12 |
| 5 | VM has no public IP, access through Bastion | `compute.tf` | 8.x | PR.AC-3 | A.8.20 |
| 6 | SSH key only, password authentication disabled | `compute.tf`, cloud-init | 9.x | PR.AC-1, PR.AC-7 | A.5.17, A.8.5 |
| 7 | Managed identity instead of stored credentials | `compute.tf` | 1.x | PR.AC-1 | A.5.17 |
| 8 | Key Vault RBAC rather than access policies | `data.tf` | 8.x | PR.AC-4 | A.5.15, A.5.18 |
| 9 | Key Vault soft delete and purge protection | `data.tf` | 8.4, 8.5 | PR.IP-4, PR.DS-1 | A.8.10, A.8.13 |
| 10 | Key Vault network ACLs default deny | `data.tf` | 8.6 | PR.AC-5 | A.8.20 |
| 11 | Storage forces HTTPS | `data.tf` | 3.1 | PR.DS-2 | A.8.24 |
| 12 | Storage minimum TLS 1.2 | `data.tf` | 3.15 | PR.DS-2 | A.8.24 |
| 13 | Anonymous blob access disabled | `data.tf` | 3.7 | PR.AC-3 | A.5.10 |
| 14 | Storage firewall default deny | `data.tf` | 3.8 | PR.AC-5 | A.8.20 |
| 15 | Shared access keys disabled, Entra ID only | `data.tf` | 3.x | PR.AC-1 | A.5.16 |
| 16 | Blob versioning and soft delete | `data.tf` | 3.x | PR.IP-4 | A.8.13 |
| 17 | Automatic security updates on the host | cloud-init | 2.x | PR.IP-12, ID.RA-1 | A.8.8 |
| 18 | Host firewall behind the NSG | cloud-init | 9.x | PR.AC-5, PR.PT-4 | A.8.20 |
| 19 | auditd rules on identity and privilege files | cloud-init | 5.x | DE.CM-1, PR.PT-1 | A.8.15 |
| 20 | Diagnostics centralised in Log Analytics | `network.tf`, `data.tf` | 5.1, 5.3 | DE.AE-3, PR.PT-1 | A.8.15, A.8.16 |
| 21 | Configuration drift detected by the audit script | `scripts/azure_audit.py` | 5.x | DE.CM-8, ID.RA-1 | A.8.8, A.5.36 |

## Reading the map the other way

If someone asks which NIST CSF functions the lab actually exercises:

- **Identify:** the control mapping itself, plus the audit script inventory
- **Protect:** controls 1 to 19, the bulk of the lab
- **Detect:** central logging, auditd, and the drift check in control 21
- **Respond, Recover:** partially, through soft delete, purge protection and blob
  versioning, which are the controls that decide whether recovery is possible

Respond and Recover are the thin parts. A production environment would add an incident
runbook, backup with tested restores, and alert rules on the workspace. Naming that gap
is more useful than pretending the lab covers everything.

## What this lab does not cover

- No identity governance: no Conditional Access, PIM or access review
- No WAF or DDoS protection
- No secrets rotation schedule
- No evidence collection or retention policy for audit purposes
- Nothing about the physical, supplier or human sides of ISO 27001
