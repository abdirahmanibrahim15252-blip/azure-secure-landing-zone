# Design decisions

Each section states the decision, the reasoning, and what it costs. A control with no
tradeoff is usually a control nobody thought about.

## 1. Three tiers, one direction of travel

Web accepts 443 from the internet. App accepts 8080 from web only. Data accepts 5432
from app only. Nothing skips a tier.

The reason is blast radius. If the web host is compromised, the attacker has reached a
subnet that can talk to exactly one port on one other subnet. Flat networks are the
reason a single phished laptop can end up reaching a database.

Cost: legitimate traffic that does not fit the pattern needs a rule change, which is
slower than a flat network. That friction is the point.

## 2. No public IP on the VM

The VM has a NIC on the app subnet and nothing else. Administrative access goes through
Azure Bastion, which terminates the session in the browser.

Roughly speaking, an SSH port left open on a public IP starts collecting automated login
attempts within hours. Removing the address removes that entire class of attack rather
than trying to filter it.

Cost: Bastion is billed per hour, which is why `deploy_bastion` defaults to false in the
lab and gets switched on only for a session.

## 3. Explicit deny rules even though Azure denies by default

Every NSG ends with a deny all inbound rule at priority 4096, which is functionally
identical to Azure's implicit default.

It is there for the human reading the rule list. An auditor should be able to see the
intended posture in the rules, not have to know which implicit rules exist. The data
tier also carries an explicit outbound deny to the internet, which is not the default.

Cost: three extra rules per NSG to maintain.

## 4. Managed identity instead of a stored secret

The VM has a system assigned identity, and that identity holds the Key Vault Secrets
User role scoped to this one vault. There is no connection string on disk, no secret in
an environment variable, and nothing in the Terraform state that grants access to the
vault.

Cost: only works for Azure resources. Anything outside Azure still needs a credential.

## 5. Key Vault: RBAC, soft delete, purge protection

RBAC rather than legacy access policies, because roles can be scoped, inherited and
reviewed the same way as the rest of the subscription.

Purge protection matters for a reason that is easy to miss: without it, an attacker who
gains sufficient rights can delete the vault and then purge it, which destroys the
secrets and the audit trail in one move. With purge protection, the vault survives in a
recoverable state for the retention window.

Cost: purge protection cannot be turned off once enabled, and a vault name stays
reserved during soft delete retention. That is inconvenient in a lab you rebuild often.

## 6. Storage: closing what Azure leaves open

Four settings, each closing a default:

| Setting | Default | Here |
| --- | --- | --- |
| `https_traffic_only_enabled` | true in recent API versions, false historically | true |
| `min_tls_version` | TLS1_0 on older accounts | TLS1_2 |
| `allow_nested_items_to_be_public` | true | false |
| `network_rules.default_action` | Allow | Deny |

`shared_access_key_enabled` is also false, which forces Entra ID authentication instead
of account keys. Account keys are shared secrets that rarely get rotated and grant full
access to the account.

Cost: tooling that expects account keys stops working and has to be reconfigured.

## 7. Hardening at first boot, not by hand

`cloud-init-hardening.yaml` runs on first boot: SSH keys only, no root login, automatic
security updates, auditd rules on the files worth reconstructing after an incident, and
ufw as a host firewall behind the NSG.

Doing it in cloud-init rather than manually means every rebuild produces the same host.
Manual hardening drifts the moment someone is in a hurry.

The host firewall duplicates the NSG on purpose. If an NSG rule is loosened by mistake,
ufw is still in the way.

Cost: changing the baseline means replacing the VM rather than editing it. That is the
intended workflow, but it is a workflow.

## 8. Central logging

NSGs and the Key Vault send diagnostics to one Log Analytics workspace. During an
incident the first question is what happened and in what order, and that question is far
harder to answer when logs live in five places with five retention settings.

Cost: ingestion is billed per GB, so retention is set to 30 days in the lab.

## 9. Audit as code, separate from the deployment

The Terraform describes intent. The audit script checks reality. Keeping them separate
matters because drift is real: someone opens a port during an incident and never closes
it, and the Terraform still says the environment is fine.

The checks are pure functions over dictionaries, so they are unit tested without a
subscription, and `--fail-on HIGH` makes the same script usable as a pipeline gate.

Cost: the tool duplicates some knowledge that lives in the Terraform. That duplication is
deliberate, because a checker that reads only the Terraform cannot detect drift.
