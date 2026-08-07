#!/usr/bin/env python3
"""Posture check for an Azure resource group.

The script is split in two halves on purpose:

  collect_*   talk to Azure through the az CLI and return plain dictionaries
  check_*     pure functions that turn those dictionaries into findings

Only the second half holds the security logic, which means it can be unit
tested without a subscription. See test_azure_audit.py.

Usage:
    az login
    python3 azure_audit.py --resource-group rg-slz-lab
    python3 azure_audit.py --resource-group rg-slz-lab --output docs/audit-report.md
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any, Iterable

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

# Ports that should never be reachable straight from the internet.
MANAGEMENT_PORTS = {22: "SSH", 3389: "RDP", 5432: "PostgreSQL", 3306: "MySQL", 1433: "MSSQL"}

# Source values Azure uses to mean "anywhere".
ANY_SOURCES = {"*", "internet", "any", "0.0.0.0/0", "::/0"}


@dataclass
class Finding:
    """One thing that is wrong, described so a reader can act on it."""

    severity: str
    resource: str
    title: str
    detail: str
    control: str
    remediation: str


@dataclass
class Report:
    resource_group: str
    findings: list[Finding] = field(default_factory=list)
    checked: list[str] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    @property
    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.resource))

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def as_list(value: Any) -> list[Any]:
    """Azure returns either a single value or a list depending on the field."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def port_matches(port: int, spec: str) -> bool:
    """True if `spec` (an Azure port range string) covers `port`."""
    spec = str(spec).strip()
    if spec in {"*", "0-65535"}:
        return True
    if "-" in spec:
        try:
            low, high = (int(p) for p in spec.split("-", 1))
        except ValueError:
            return False
        return low <= port <= high
    try:
        return int(spec) == port
    except ValueError:
        return False


def rule_ports(rule: dict) -> list[str]:
    ports = as_list(rule.get("destinationPortRange"))
    ports += as_list(rule.get("destinationPortRanges"))
    return [str(p) for p in ports if p is not None]


def rule_sources(rule: dict) -> list[str]:
    sources = as_list(rule.get("sourceAddressPrefix"))
    sources += as_list(rule.get("sourceAddressPrefixes"))
    return [str(s) for s in sources if s is not None]


def is_from_anywhere(rule: dict) -> bool:
    return any(s.strip().lower() in ANY_SOURCES for s in rule_sources(rule))


def prop(resource: dict, *names: str, default: Any = None) -> Any:
    """Read a field that the az CLI may expose flat or nested under properties."""
    for name in names:
        if name in resource and resource[name] is not None:
            return resource[name]
    nested = resource.get("properties") or {}
    for name in names:
        if name in nested and nested[name] is not None:
            return nested[name]
    return default


# ---------------------------------------------------------------------------
# Checks (pure, unit tested)
# ---------------------------------------------------------------------------


def check_nsg(nsg: dict) -> list[Finding]:
    """Flag inbound allow rules that expose sensitive ports to the internet."""
    findings: list[Finding] = []
    name = nsg.get("name", "unknown-nsg")

    for rule in nsg.get("securityRules") or []:
        if str(rule.get("direction", "")).lower() != "inbound":
            continue
        if str(rule.get("access", "")).lower() != "allow":
            continue
        if not is_from_anywhere(rule):
            continue

        specs = rule_ports(rule)
        rule_name = rule.get("name", "unnamed-rule")

        for port, label in sorted(MANAGEMENT_PORTS.items()):
            if any(port_matches(port, spec) for spec in specs):
                findings.append(
                    Finding(
                        severity="HIGH",
                        resource=f"{name}/{rule_name}",
                        title=f"{label} exposed to the internet",
                        detail=(
                            f"Rule '{rule_name}' (priority {rule.get('priority', '?')}) allows "
                            f"inbound {label} on port {port} from {', '.join(rule_sources(rule))}."
                        ),
                        control="CIS Azure 6.1/6.2, NIST CSF PR.AC-5, ISO 27001 A.8.20",
                        remediation=(
                            "Remove the rule and reach the host through Bastion or a jump host, "
                            "or narrow the source to a known admin prefix."
                        ),
                    )
                )

        if any(spec in {"*", "0-65535"} for spec in specs):
            findings.append(
                Finding(
                    severity="HIGH",
                    resource=f"{name}/{rule_name}",
                    title="All ports open to the internet",
                    detail=(
                        f"Rule '{rule_name}' allows every destination port from "
                        f"{', '.join(rule_sources(rule))}."
                    ),
                    control="CIS Azure 6.x, NIST CSF PR.AC-5",
                    remediation="Replace the wildcard with the specific ports the workload needs.",
                )
            )

    if not any(
        str(r.get("access", "")).lower() == "deny"
        and str(r.get("direction", "")).lower() == "inbound"
        for r in nsg.get("securityRules") or []
    ):
        findings.append(
            Finding(
                severity="LOW",
                resource=name,
                title="No explicit inbound deny rule",
                detail=(
                    "The NSG relies on the implicit default deny. An explicit deny at the end "
                    "of the rule list makes the intent reviewable."
                ),
                control="ISO 27001 A.8.20",
                remediation="Add a deny all inbound rule at priority 4096.",
            )
        )

    return findings


def check_storage_account(account: dict) -> list[Finding]:
    findings: list[Finding] = []
    name = account.get("name", "unknown-storage")

    https_only = prop(account, "enableHttpsTrafficOnly", "httpsTrafficOnlyEnabled", "supportsHttpsTrafficOnly")
    if https_only is False:
        findings.append(
            Finding(
                severity="HIGH",
                resource=name,
                title="Storage account accepts plain HTTP",
                detail="Traffic to this account is not forced onto TLS.",
                control="CIS Azure 3.1, NIST CSF PR.DS-2, ISO 27001 A.8.24",
                remediation="Set https_traffic_only_enabled = true.",
            )
        )

    tls = str(prop(account, "minimumTlsVersion", "minTlsVersion", default="") or "")
    if tls and tls.upper().replace("_", "") not in {"TLS12", "TLS13"}:
        findings.append(
            Finding(
                severity="MEDIUM",
                resource=name,
                title=f"Weak minimum TLS version ({tls})",
                detail="Clients may negotiate a deprecated TLS version.",
                control="CIS Azure 3.15, ISO 27001 A.8.24",
                remediation="Set min_tls_version = TLS1_2.",
            )
        )

    if prop(account, "allowBlobPublicAccess", "allowNestedItemsToBePublic") is True:
        findings.append(
            Finding(
                severity="HIGH",
                resource=name,
                title="Anonymous blob access allowed",
                detail="Containers in this account can be made publicly readable.",
                control="CIS Azure 3.7, NIST CSF PR.AC-3",
                remediation="Set allow_nested_items_to_be_public = false.",
            )
        )

    network = prop(account, "networkRuleSet", "networkAcls", default={}) or {}
    if str(network.get("defaultAction", "")).lower() == "allow":
        findings.append(
            Finding(
                severity="MEDIUM",
                resource=name,
                title="Storage firewall allows all networks",
                detail="The account is reachable from any network by default.",
                control="CIS Azure 3.8, NIST CSF PR.AC-5",
                remediation="Set default_action = Deny and allow only the subnets that need access.",
            )
        )

    return findings


def check_key_vault(vault: dict) -> list[Finding]:
    findings: list[Finding] = []
    name = vault.get("name", "unknown-vault")

    if prop(vault, "enableSoftDelete", "softDeleteEnabled") is False:
        findings.append(
            Finding(
                severity="HIGH",
                resource=name,
                title="Soft delete disabled",
                detail="Deleted secrets and the vault itself cannot be recovered.",
                control="CIS Azure 8.4, NIST CSF PR.IP-4",
                remediation="Enable soft delete. It cannot be turned off again afterwards.",
            )
        )

    if prop(vault, "enablePurgeProtection", "purgeProtectionEnabled") is not True:
        findings.append(
            Finding(
                severity="MEDIUM",
                resource=name,
                title="Purge protection not enabled",
                detail=(
                    "A deleted vault can be purged before the retention window ends, which "
                    "destroys both the secrets and the audit trail."
                ),
                control="CIS Azure 8.5, ISO 27001 A.8.10",
                remediation="Set purge_protection_enabled = true.",
            )
        )

    if prop(vault, "enableRbacAuthorization", "rbacAuthorizationEnabled") is False:
        findings.append(
            Finding(
                severity="LOW",
                resource=name,
                title="Vault uses legacy access policies",
                detail="Access policies are harder to review and cannot be inherited or scoped like RBAC.",
                control="NIST CSF PR.AC-4",
                remediation="Set enable_rbac_authorization = true and grant built in Key Vault roles.",
            )
        )

    acls = prop(vault, "networkAcls", default={}) or {}
    if str(acls.get("defaultAction", "")).lower() == "allow":
        findings.append(
            Finding(
                severity="MEDIUM",
                resource=name,
                title="Key Vault reachable from all networks",
                detail="The vault firewall does not restrict source networks.",
                control="CIS Azure 8.6, NIST CSF PR.AC-5",
                remediation="Set default_action = Deny and allow only the app subnet.",
            )
        )

    return findings


def check_public_ips(public_ips: Iterable[dict]) -> list[Finding]:
    findings: list[Finding] = []
    for pip in public_ips:
        name = pip.get("name", "unknown-ip")
        # A Bastion host is supposed to have one. Anything else is worth a look.
        if "bastion" in name.lower() or "bas-" in name.lower():
            continue
        findings.append(
            Finding(
                severity="MEDIUM",
                resource=name,
                title="Public IP address in the resource group",
                detail=(
                    f"Public IP '{name}' ({prop(pip, 'ipAddress', default='unassigned')}) enlarges "
                    "the internet facing surface."
                ),
                control="NIST CSF PR.AC-5, ISO 27001 A.8.20",
                remediation="Confirm it is required. Prefer Bastion or Private Link for access.",
            )
        )
    return findings


def build_report(resource_group: str, inventory: dict) -> Report:
    report = Report(resource_group=resource_group)

    for nsg in inventory.get("nsgs", []):
        report.checked.append(f"NSG {nsg.get('name')}")
        for finding in check_nsg(nsg):
            report.add(finding)

    for account in inventory.get("storage_accounts", []):
        report.checked.append(f"Storage {account.get('name')}")
        for finding in check_storage_account(account):
            report.add(finding)

    for vault in inventory.get("key_vaults", []):
        report.checked.append(f"Key Vault {vault.get('name')}")
        for finding in check_key_vault(vault):
            report.add(finding)

    public_ips = inventory.get("public_ips", [])
    if public_ips:
        report.checked.append(f"{len(public_ips)} public IP address(es)")
    for finding in check_public_ips(public_ips):
        report.add(finding)

    return report


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def render_markdown(report: Report) -> str:
    lines = [
        "# Azure posture report",
        "",
        f"Resource group: `{report.resource_group}`",
        "",
        "| Severity | Count |",
        "| --- | --- |",
        f"| HIGH | {report.count('HIGH')} |",
        f"| MEDIUM | {report.count('MEDIUM')} |",
        f"| LOW | {report.count('LOW')} |",
        "",
    ]

    if not report.findings:
        lines += ["No findings. Every checked resource matched the expected baseline.", ""]
    else:
        lines += ["## Findings", ""]
        for finding in report.sorted_findings:
            lines += [
                f"### [{finding.severity}] {finding.title}",
                "",
                f"- Resource: `{finding.resource}`",
                f"- Detail: {finding.detail}",
                f"- Control: {finding.control}",
                f"- Remediation: {finding.remediation}",
                "",
            ]

    lines += ["## Scope checked", ""]
    lines += [f"- {item}" for item in report.checked] or ["- nothing found in this resource group"]
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Collection (talks to Azure)
# ---------------------------------------------------------------------------


def az(*args: str) -> Any:
    if shutil.which("az") is None:
        raise SystemExit("The az CLI was not found on PATH. Install it and run 'az login' first.")
    result = subprocess.run(
        ["az", *args, "-o", "json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(f"az {' '.join(args)} failed:\n{result.stderr.strip()}")
    return json.loads(result.stdout or "[]")


def collect(resource_group: str) -> dict:
    return {
        "nsgs": az("network", "nsg", "list", "-g", resource_group),
        "storage_accounts": az("storage", "account", "list", "-g", resource_group),
        "key_vaults": az("keyvault", "list", "-g", resource_group),
        "public_ips": az("network", "public-ip", "list", "-g", resource_group),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit an Azure resource group against a security baseline.")
    parser.add_argument("--resource-group", required=True, help="Resource group to audit.")
    parser.add_argument("--output", help="Write the markdown report here instead of stdout.")
    parser.add_argument("--from-json", help="Read a saved inventory JSON instead of calling Azure.")
    parser.add_argument(
        "--fail-on",
        choices=["HIGH", "MEDIUM", "LOW", "never"],
        default="never",
        help="Exit non zero when a finding at this severity or worse exists. Useful in CI.",
    )
    args = parser.parse_args()

    if args.from_json:
        with open(args.from_json, encoding="utf-8") as handle:
            inventory = json.load(handle)
    else:
        inventory = collect(args.resource_group)

    report = build_report(args.resource_group, inventory)
    markdown = render_markdown(report)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(markdown)
        print(f"Wrote {args.output}")
    else:
        print(markdown)

    print(
        f"Summary: {report.count('HIGH')} high, {report.count('MEDIUM')} medium, "
        f"{report.count('LOW')} low.",
        file=sys.stderr,
    )

    if args.fail_on != "never":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f.severity, 9) <= threshold for f in report.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
