"""Exposure analysis reads Resource Graph data only; no Azure call is made."""
import unittest

from azure_php_scout.exposure import ExposureMap, evaluate_nsg

VM = "/subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/web1"
NIC = VM.replace("Microsoft.Compute/virtualMachines/web1", "Microsoft.Network/networkInterfaces/web1-nic")
PIP = VM.replace("Microsoft.Compute/virtualMachines/web1", "Microsoft.Network/publicIPAddresses/web1-ip")
NSG = VM.replace("Microsoft.Compute/virtualMachines/web1", "Microsoft.Network/networkSecurityGroups/web-nsg")
DEFAULTS = [dict(properties=dict(priority=65000, direction="Inbound", access="Allow", protocol="*", sourceAddressPrefix="VirtualNetwork", destinationPortRange="*")),
            dict(properties=dict(priority=65500, direction="Inbound", access="Deny", protocol="*", sourceAddressPrefix="*", destinationPortRange="*"))]


def rule(priority, access="Allow", source="*", port="443", protocol="Tcp", direction="Inbound"):
    return dict(properties=dict(priority=priority, access=access, sourceAddressPrefix=source, destinationPortRange=port, protocol=protocol, direction=direction))


def world(rules, public=True, balancer=False, nsg_on_nic=True, errors=()):
    config = dict(properties=dict(subnet=dict(id="/subnets/a"), publicIPAddress=dict(id=PIP) if public else None,
                                  loadBalancerBackendAddressPools=[dict(id="pool")] if balancer else []))
    nics = [dict(id=NIC, vm=VM, nsg=NSG if nsg_on_nic else "", configs=[config])]
    pips = [dict(id=PIP, address="203.0.113.9", fqdn="")]
    nsgs = [dict(id=NSG, rules=rules, defaults=DEFAULTS, subnets=[], nics=[])]
    return ExposureMap(nics, pips, nsgs, errors)


class ExposureTests(unittest.TestCase):
    def test_priority_decides_between_allow_and_deny(self):
        nsg = dict(rules=[rule(200, "Allow", "*", "443"), rule(100, "Deny", "*", "443")], defaults=DEFAULTS)
        self.assertEqual(evaluate_nsg(nsg, 443), "blocked")
        nsg = dict(rules=[rule(100, "Allow", "Internet", "80-90")], defaults=DEFAULTS)
        self.assertEqual((evaluate_nsg(nsg, 80), evaluate_nsg(nsg, 91)), ("internet", "blocked"))

    def test_specific_sources_are_restricted_not_internet(self):
        nsg = dict(rules=[rule(100, "Allow", "198.51.100.0/24", "3389")], defaults=DEFAULTS)
        self.assertEqual(evaluate_nsg(nsg, 3389), "restricted")
        nsg = dict(rules=[rule(100, "Allow", "VirtualNetwork", "443")], defaults=DEFAULTS)
        self.assertEqual(evaluate_nsg(nsg, 443), "blocked")

    def test_public_ip_with_open_web_ports_is_internet_exposed(self):
        result = world([rule(100, port="443"), rule(110, port="80")]).describe(VM)
        self.assertEqual((result["exposure"], result["publicIps"], result["exposedPorts"]), ("internet_exposed", "203.0.113.9", "80,443"))
        self.assertIn("203.0.113.9", result["exposureBasis"])

    def test_guest_observed_custom_port_is_evaluated(self):
        mapping = world([rule(100, port="8181")])
        self.assertEqual(mapping.describe(VM)["exposure"], "public_no_inbound")
        self.assertEqual(mapping.describe(VM, ["8181"])["exposedPorts"], "8181")

    def test_public_ip_without_inbound_rules_private_and_balancer_cases(self):
        self.assertEqual(world([]).describe(VM)["exposure"], "public_no_inbound")
        self.assertEqual(world([], public=False).describe(VM)["exposure"], "private")
        self.assertEqual(world([], public=False, balancer=True).describe(VM)["exposure"], "behind_load_balancer")

    def test_missing_nsg_means_open_and_unknown_vm_is_unknown(self):
        self.assertEqual(world([], nsg_on_nic=False).describe(VM)["exposedPorts"], "22,80,443,445,3389,5985,5986,8080,8443")
        self.assertEqual(world([]).describe(VM.replace("web1", "other"))["exposure"], "unknown")

    def test_subnet_nsg_must_also_allow_the_port(self):
        mapping = world([rule(100, port="443")])
        subnet_nsg = NSG.replace("web-nsg", "subnet-nsg")
        mapping.nsgs[subnet_nsg.casefold()] = dict(id=subnet_nsg, rules=[rule(100, "Deny", "*", "443")], defaults=DEFAULTS, subnets=[dict(id="/subnets/a")], nics=[])
        mapping.subnet_nsgs.setdefault("/subnets/a", []).append(subnet_nsg.casefold())
        self.assertEqual(mapping.describe(VM)["exposure"], "public_no_inbound")


if __name__ == "__main__":
    unittest.main()
