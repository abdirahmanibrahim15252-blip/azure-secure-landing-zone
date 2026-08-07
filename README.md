# Secure Azure Landing Zone (lab)

[![CI](https://github.com/abdirahmanibrahim15252-blip/azure-secure-landing-zone/actions/workflows/ci.yml/badge.svg)](https://github.com/abdirahmanibrahim15252-blip/azure-secure-landing-zone/actions/workflows/ci.yml)

A small, opinionated Azure environment built with Terraform, plus a Python tool that
audits it afterwards and writes a findings report mapped to CIS, NIST CSF and ISO 27001.

The point of the lab is not the size of it. It is that every setting in here is a
decision I can defend, and that the audit tool proves the environment actually looks
the way the code claims it does.

## What it builds

```
                        Internet
                            │
                      443 only │ (no management ports)
                            ▼
        ┌───────────────────────────────────────────┐
        │  vnet 10.20.0.0/16                        │
        │                                           │
        │   snet-web   10.20.1.0/24   nsg-web       │
        │        │ 8080 only                        │
        │        ▼                                  │
        │   snet-app   10.20.2.0/24   nsg-app       │
        │        │ 5432 only          VM (no public IP)
        │        ▼                    managed identity
        │   snet-data  10.20.3.0/24   nsg-data      │
        │                             no outbound to internet
        │                                           │
        │   AzureBastionSubnet (optional)           │
        └───────────────────────────────────────────┘
                            │
                   diagnostics ▼
              Log Analytics workspace
```

Alongside the network: a Key Vault using RBAC with purge protection on, a storage
account with every public door closed, and a Linux VM that is hardened at first boot
through cloud-init and authenticates to the vault with a managed identity rather than
a stored secret.

## Repository layout

```
terraform/                infrastructure as code
  network.tf              vnet, subnets, NSGs, diagnostics
  compute.tf              VM, NIC, managed identity role assignment
  data.tf                 Key Vault, storage account
scripts/
  cloud-init-hardening.yaml   host hardening applied on first boot
  azure_audit.py              posture check, writes a markdown report
  test_azure_audit.py         19 unit tests, no subscription needed
  sample-inventory.json       deliberately broken environment to test against
docs/
  design-decisions.md     why each control is set the way it is
  control-mapping.md      each control mapped to CIS, NIST CSF and ISO 27001
  example-audit-report.md what the tool produces against the broken sample
```

## Running it

Prerequisites: an Azure subscription, Terraform 1.5 or newer, the az CLI, Python 3.10 or newer.

```bash
# 1. Audit logic works without any cloud spend. Start here.
# (-t is required on Python 3.12+, which dropped namespace package discovery)
python3 -m unittest discover -s scripts -t scripts -v
python3 scripts/azure_audit.py --resource-group rg-demo-insecure \
    --from-json scripts/sample-inventory.json

# 2. Deploy
cd terraform
cp terraform.tfvars.example terraform.tfvars   # fill in subscription ID and SSH key
terraform init
terraform validate
terraform plan
terraform apply

# 3. Audit what you actually deployed
cd ..
python3 scripts/azure_audit.py --resource-group rg-slz-lab --output docs/audit-report.md

# 4. Tear it down so it stops costing money
cd terraform && terraform destroy
```

Cost note: with `deploy_bastion = false` the running cost is essentially one B2s VM.
Bastion is the expensive part, so it is off by default and turned on only when needed.

## The audit tool

`azure_audit.py` is split so the security logic never touches the network:

- `collect_*` shells out to the az CLI and returns dictionaries
- `check_*` are pure functions from dictionary to findings

That split is what makes the 19 unit tests possible. Run them with no subscription,
no credentials and no cost. On Windows the command is `python` rather than `python3`. It also means `--from-json` can replay a saved inventory,
which is how the example report in `docs/` was produced.

Findings carry a severity, the resource, what is wrong, the control it maps to, and
what to do about it. `--fail-on HIGH` returns a non zero exit code, so the same script
works as a pipeline gate.

Checks currently implemented:

| Area | Checks |
| --- | --- |
| NSG | management ports open to the internet, wildcard port rules, missing explicit deny |
| Storage | plain HTTP allowed, weak TLS floor, anonymous blob access, open storage firewall |
| Key Vault | soft delete, purge protection, RBAC vs legacy access policies, network ACLs |
| Public IP | unexpected internet facing addresses |

## What it looks like when it runs

**The check logic under test.** Nineteen tests describe the security rules as
executable statements. `test_ssh_open_to_internet_is_high` is both a test name and a
policy. They run in milliseconds, with no subscription and no credentials.

![Unit tests passing](screenshots/01-tests-passing.png)

**A finding.** Every finding names the resource, states what is wrong in one sentence,
maps to the control it violates, and says what to do about it. The mapping is the part
that makes the output usable by someone who is not an engineer.

![Audit findings with control mapping](screenshots/03-finding-detail.png)

**The summary.** Run against the deliberately broken sample environment in
`scripts/sample-inventory.json`: ten high, five medium, two low, and a list of exactly
what was inspected. The scope list matters as much as the findings, because a report
that does not say what it looked at cannot be trusted.

![Audit summary](screenshots/02-audit-summary.png)

**Detecting a fix.** Narrowing the database rule from `0.0.0.0/0` to the application
subnet and rerunning drops the count to nine. Same tool, same environment, one control
corrected.

![Fix verified](screenshots/04-fix-verified.png)

## Design decisions

Written up in [docs/design-decisions.md](docs/design-decisions.md). The short version:

- **No public IP on the VM.** Management access goes through Bastion. A host that is
  not addressable from the internet cannot be brute forced from the internet.
- **Deny rules are written out explicitly.** Azure denies by default, but a reviewer
  reading the rule list should see the intent, not have to remember the implicit rule.
- **The data tier has no outbound internet route.** Exfiltration needs a path out.
- **Managed identity instead of secrets.** There is no credential on the VM to steal.
- **Purge protection on the vault.** A deleted vault cannot be purged to destroy the
  audit trail along with the secrets.

## Control mapping

Every control is mapped to CIS Azure Foundations, NIST CSF and ISO 27001 Annex A in
[docs/control-mapping.md](docs/control-mapping.md), so the lab can be read either as
an engineering artifact or as a compliance one.

## Known limitations

Being honest about scope, because a lab that claims too much is worse than a small one:

- Single region, no failover, no availability zones.
- NSG flow logs are not enabled. Diagnostic settings cover NSG events only.
- No WAF or Azure Firewall in front of the web tier.
- The audit tool checks configuration, not runtime behaviour. It will not see a
  compromised host.
- Private Link would be the production answer for storage and Key Vault. This lab uses
  service endpoints and network ACLs instead, to stay within lab budget.

## Next steps

- Enable NSG flow logs and write KQL queries against the workspace
- Add Azure Policy to deny non compliant resources at deploy time instead of detecting
  them afterwards
- Run the audit script in GitHub Actions against a short lived environment
