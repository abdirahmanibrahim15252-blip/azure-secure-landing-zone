#!/usr/bin/env python3
"""Unit tests for the audit logic.

These run without an Azure subscription, which is the whole point of keeping
the checks as pure functions:

    python3 -m unittest discover -s scripts -v
"""

import unittest

from azure_audit import (
    build_report,
    check_key_vault,
    check_nsg,
    check_public_ips,
    check_storage_account,
    port_matches,
    render_markdown,
)


class PortMatching(unittest.TestCase):
    def test_exact_port(self):
        self.assertTrue(port_matches(22, "22"))
        self.assertFalse(port_matches(22, "2222"))

    def test_wildcard(self):
        self.assertTrue(port_matches(3389, "*"))
        self.assertTrue(port_matches(1, "0-65535"))

    def test_range(self):
        self.assertTrue(port_matches(25, "20-30"))
        self.assertFalse(port_matches(31, "20-30"))

    def test_garbage_does_not_crash(self):
        self.assertFalse(port_matches(22, "not-a-port"))


class NsgChecks(unittest.TestCase):
    def test_ssh_open_to_internet_is_high(self):
        nsg = {
            "name": "nsg-bad",
            "securityRules": [
                {
                    "name": "allow-ssh",
                    "direction": "Inbound",
                    "access": "Allow",
                    "protocol": "Tcp",
                    "destinationPortRange": "22",
                    "sourceAddressPrefix": "Internet",
                    "priority": 100,
                },
                {
                    "name": "deny-all",
                    "direction": "Inbound",
                    "access": "Deny",
                    "destinationPortRange": "*",
                    "sourceAddressPrefix": "*",
                    "priority": 4096,
                },
            ],
        }
        findings = check_nsg(nsg)
        self.assertTrue(any(f.severity == "HIGH" and "SSH" in f.title for f in findings))

    def test_ssh_from_known_prefix_is_not_flagged(self):
        nsg = {
            "name": "nsg-good",
            "securityRules": [
                {
                    "name": "allow-ssh-from-bastion",
                    "direction": "Inbound",
                    "access": "Allow",
                    "destinationPortRange": "22",
                    "sourceAddressPrefix": "10.20.250.0/26",
                    "priority": 200,
                },
                {
                    "name": "deny-all",
                    "direction": "Inbound",
                    "access": "Deny",
                    "destinationPortRange": "*",
                    "sourceAddressPrefix": "*",
                    "priority": 4096,
                },
            ],
        }
        self.assertEqual(check_nsg(nsg), [])

    def test_outbound_rules_are_ignored(self):
        nsg = {
            "name": "nsg-outbound",
            "securityRules": [
                {
                    "name": "allow-out",
                    "direction": "Outbound",
                    "access": "Allow",
                    "destinationPortRange": "*",
                    "sourceAddressPrefix": "*",
                    "priority": 100,
                },
                {
                    "name": "deny-in",
                    "direction": "Inbound",
                    "access": "Deny",
                    "destinationPortRange": "*",
                    "sourceAddressPrefix": "*",
                    "priority": 4096,
                },
            ],
        }
        self.assertEqual(check_nsg(nsg), [])

    def test_wildcard_port_from_internet_is_flagged(self):
        nsg = {
            "name": "nsg-wide",
            "securityRules": [
                {
                    "name": "allow-everything",
                    "direction": "Inbound",
                    "access": "Allow",
                    "destinationPortRange": "*",
                    "sourceAddressPrefix": "0.0.0.0/0",
                    "priority": 100,
                },
                {
                    "name": "deny-all",
                    "direction": "Inbound",
                    "access": "Deny",
                    "destinationPortRange": "*",
                    "sourceAddressPrefix": "*",
                    "priority": 4096,
                },
            ],
        }
        titles = [f.title for f in check_nsg(nsg)]
        self.assertIn("All ports open to the internet", titles)

    def test_port_ranges_plural_field(self):
        nsg = {
            "name": "nsg-plural",
            "securityRules": [
                {
                    "name": "allow-rdp",
                    "direction": "Inbound",
                    "access": "Allow",
                    "destinationPortRanges": ["80", "3389"],
                    "sourceAddressPrefix": "*",
                    "priority": 100,
                },
                {
                    "name": "deny-all",
                    "direction": "Inbound",
                    "access": "Deny",
                    "destinationPortRange": "*",
                    "sourceAddressPrefix": "*",
                    "priority": 4096,
                },
            ],
        }
        self.assertTrue(any("RDP" in f.title for f in check_nsg(nsg)))

    def test_missing_explicit_deny_is_low(self):
        nsg = {"name": "nsg-nodeny", "securityRules": []}
        findings = check_nsg(nsg)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "LOW")


class StorageChecks(unittest.TestCase):
    def test_hardened_account_is_clean(self):
        account = {
            "name": "stgood",
            "enableHttpsTrafficOnly": True,
            "minimumTlsVersion": "TLS1_2",
            "allowBlobPublicAccess": False,
            "networkRuleSet": {"defaultAction": "Deny"},
        }
        self.assertEqual(check_storage_account(account), [])

    def test_plain_http_and_public_blobs_are_high(self):
        account = {
            "name": "stbad",
            "enableHttpsTrafficOnly": False,
            "minimumTlsVersion": "TLS1_0",
            "allowBlobPublicAccess": True,
            "networkRuleSet": {"defaultAction": "Allow"},
        }
        findings = check_storage_account(account)
        severities = [f.severity for f in findings]
        self.assertEqual(severities.count("HIGH"), 2)
        self.assertEqual(severities.count("MEDIUM"), 2)

    def test_nested_properties_shape(self):
        account = {
            "name": "stnested",
            "properties": {
                "supportsHttpsTrafficOnly": False,
                "minimumTlsVersion": "TLS1_2",
                "allowBlobPublicAccess": False,
                "networkRuleSet": {"defaultAction": "Deny"},
            },
        }
        findings = check_storage_account(account)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")


class KeyVaultChecks(unittest.TestCase):
    def test_hardened_vault_is_clean(self):
        vault = {
            "name": "kvgood",
            "properties": {
                "enableSoftDelete": True,
                "enablePurgeProtection": True,
                "enableRbacAuthorization": True,
                "networkAcls": {"defaultAction": "Deny"},
            },
        }
        self.assertEqual(check_key_vault(vault), [])

    def test_missing_purge_protection_is_medium(self):
        vault = {
            "name": "kvbad",
            "properties": {
                "enableSoftDelete": True,
                "enablePurgeProtection": None,
                "enableRbacAuthorization": True,
                "networkAcls": {"defaultAction": "Deny"},
            },
        }
        findings = check_key_vault(vault)
        self.assertEqual([f.severity for f in findings], ["MEDIUM"])


class PublicIpChecks(unittest.TestCase):
    def test_bastion_ip_is_expected(self):
        self.assertEqual(check_public_ips([{"name": "pip-slz-lab-bastion"}]), [])

    def test_other_public_ip_is_flagged(self):
        findings = check_public_ips([{"name": "pip-vm-app01", "ipAddress": "20.1.2.3"}])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "MEDIUM")


class ReportRendering(unittest.TestCase):
    def test_clean_report_says_so(self):
        report = build_report("rg-empty", {})
        self.assertIn("No findings", render_markdown(report))

    def test_findings_are_sorted_by_severity(self):
        inventory = {
            "storage_accounts": [
                {
                    "name": "stbad",
                    "enableHttpsTrafficOnly": False,
                    "minimumTlsVersion": "TLS1_0",
                    "allowBlobPublicAccess": False,
                    "networkRuleSet": {"defaultAction": "Deny"},
                }
            ]
        }
        report = build_report("rg-test", inventory)
        severities = [f.severity for f in report.sorted_findings]
        self.assertEqual(severities, ["HIGH", "MEDIUM"])


if __name__ == "__main__":
    unittest.main()
