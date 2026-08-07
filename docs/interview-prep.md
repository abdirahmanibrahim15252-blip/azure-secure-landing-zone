# Interview prep (your private notes)

This file is for you, not for the recruiter. Keep it local or delete it before pushing
if you prefer. Everything below is a question you are likely to get about this repo, and
the honest answer is written next to it. Read it once, run the lab once, and the answers
become yours rather than mine.

The one rule: never claim more than you did. "I built this in a lab, I have not run it in
production" is a completely respectable sentence, and it is the sentence that keeps you
credible when the follow up question comes.

---

**Walk me through the architecture.**

Three subnets in one vnet, one per tier. Web takes 443 from the internet. App takes 8080
from web only. Data takes 5432 from app only. The VM sits in the app tier with no public
IP, so administrative access has to go through Bastion. Diagnostics from the NSGs and the
Key Vault go to a single Log Analytics workspace.

**Why segment at all? The NSG already blocks things.**

Blast radius. A flat network means anything that compromises one host can reach every
other host. With tiers, a compromised web host has reached a subnet that can talk to
exactly one port on one other subnet. Segmentation does not stop the first compromise, it
limits what the first compromise is worth.

**Why write explicit deny rules when Azure denies by default?**

For the person reading the rule list. The implicit rule is invisible, so a reviewer has to
know it exists to know the posture is correct. Writing it out makes the intent auditable.
The outbound deny on the data tier is not a default at all, so that one is doing real work.

**Why no public IP on the VM?**

An SSH port on a public address starts collecting automated login attempts almost
immediately. Removing the address removes the entire attack class instead of filtering it.
The tradeoff is that Bastion costs money per hour, which is why it is off by default in
the lab and I switch it on for a session.

**What is a managed identity and why use one?**

Azure issues the VM an identity in Entra ID, and I grant that identity the Key Vault
Secrets User role scoped to one vault. The VM asks the platform for a token at runtime.
The point is that there is no credential sitting on the disk for an attacker to steal, and
nothing in the Terraform state that grants vault access.

**Why does purge protection matter?**

Without it, someone with enough rights can delete the vault and then purge it, which
destroys the secrets and the audit trail together. With it, the vault stays recoverable
for the retention window. The tradeoff is that you cannot turn it off again, which is
annoying in a lab you rebuild often.

**Tell me about the audit script.**

It is split in two. The collect functions shell out to the az CLI and return
dictionaries. The check functions are pure: dictionary in, findings out. That split is
why there are 19 unit tests that run with no subscription and no cost. Each finding
carries a severity, the resource, what is wrong, the control it maps to, and the fix.
`--fail-on HIGH` exits non zero so it works as a pipeline gate.

**Why not just read the Terraform to check compliance?**

Because that cannot detect drift. Someone opens a port during an incident and forgets to
close it, and the Terraform still claims the environment is fine. The script checks what
is actually deployed, which is the only thing that matters.

**What would you do differently in production?**

Private Link instead of service endpoints for storage and Key Vault. Azure Policy so non
compliant resources are denied at deploy time rather than detected afterwards. NSG flow
logs with KQL queries and alert rules. A WAF in front of the web tier. And on the identity
side, Conditional Access and PIM, none of which this lab touches.

**What is weakest about this lab?**

Detect, Respond and Recover are thin. There is logging but no alerting, and no incident
runbook or tested restore. Configuration is checked but runtime behaviour is not, so a
compromised host would not show up. Single region, no failover.

**Where does IEC 62443 fit?** (relevant for Aker BP and anything industrial)

62443 is the standard for industrial automation and control systems, and its core idea is
zones and conduits: group assets by risk into zones, and control the defined paths between
them. The tiered subnets here are the IT flavoured version of exactly that idea. What OT
adds is that availability and safety usually outrank confidentiality, which inverts some
of the tradeoffs. Be honest that you know the concept from study, not from an offshore
installation.

---

## Before you talk about this repo, do these

- [ ] Run `python3 -m unittest discover -s scripts -t scripts -v` and watch 19 tests pass
- [ ] Run the audit against `sample-inventory.json` and read the report it produces
- [ ] Deploy it once, look at the NSG rules in the portal, then destroy it
- [ ] Change one thing on purpose (open 22 to the internet), rerun the audit, watch it
      get caught, then fix it. That story is worth more in an interview than the whole
      architecture description.
- [ ] Take three or four screenshots of your own run and put them in `screenshots/`
- [ ] Add one paragraph to the README about something that surprised or annoyed you

That last point is the tell. Anyone can describe an architecture. Only the person who
actually ran it knows what went wrong on the way.
