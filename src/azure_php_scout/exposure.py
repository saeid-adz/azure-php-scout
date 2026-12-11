"""Network exposure of Azure VMs from Resource Graph: public IPs and inbound NSG rules. Read-only.

This is configuration analysis, not a port scan. It cannot see Azure Firewall, Application Gateway,
Front Door, NAT/DNAT appliances or guest firewalls, so results are labelled "potential".
"""
from ipaddress import ip_network
import re

from .inventory import resource_records

# Ports that make a Windows/IIS or Linux web host reachable or administrable from the Internet.
WEB_PORTS = (80, 443, 8080, 8443)
ADMIN_PORTS = (22, 3389, 5985, 5986, 445)
PORTS_OF_INTEREST = WEB_PORTS + ADMIN_PORTS

NIC_QUERY = """Resources
| where type =~ 'microsoft.network/networkinterfaces'
| project id, vm=tostring(properties.virtualMachine.id), nsg=tostring(properties.networkSecurityGroup.id),
    configs=properties.ipConfigurations
| order by id asc"""
PIP_QUERY = """Resources
| where type =~ 'microsoft.network/publicipaddresses'
| project id, address=tostring(properties.ipAddress), allocation=tostring(properties.publicIPAllocationMethod),
    fqdn=tostring(properties.dnsSettings.fqdn)
| order by id asc"""
NSG_QUERY = """Resources
| where type =~ 'microsoft.network/networksecuritygroups'
| project id, rules=properties.securityRules, defaults=properties.defaultSecurityRules,
    subnets=properties.subnets, nics=properties.networkInterfaces
| order by id asc"""

_ANY_SOURCES = {"*", "internet", "any", "0.0.0.0/0", "::/0"}


def _lower(value):
    return str(value or "").strip().casefold()


def _values(rule, single, many):
    items = list(rule.get(many) or [])
    if rule.get(single):
        items.append(rule[single])
    return [str(item) for item in items]


def _source_kind(prefixes):
    """'internet' if any source is the whole Internet, 'restricted' if only specific ranges, else 'internal'."""
    kinds = set()
    for prefix in (_lower(item) for item in prefixes):
        if prefix in _ANY_SOURCES:
            kinds.add("internet")
        elif prefix in ("virtualnetwork", "azureloadbalancer", "vnet") or prefix.startswith("azure"):
            kinds.add("internal")
        else:
            try:
                network = ip_network(prefix, strict=False)
            except ValueError:
                kinds.add("restricted")
                continue
            # A very wide range (for example /1) is effectively open to the Internet.
            kinds.add("internet" if network.version == 4 and network.prefixlen <= 4 else "restricted")
    for kind in ("internet", "restricted", "internal"):
        if kind in kinds:
            return kind
    return "internal"


def _covers(rule, port):
    for item in _values(rule, "destinationPortRange", "destinationPortRanges"):
        item = item.strip()
        if item == "*":
            return True
        match = re.fullmatch(r"(\d+)-(\d+)", item)
        if match and int(match[1]) <= port <= int(match[2]):
            return True
        if item.isdigit() and int(item) == port:
            return True
    return False


def evaluate_nsg(nsg, port):
    """First matching inbound rule by priority: returns 'internet', 'restricted' or 'blocked'."""
    rules = []
    for rule in list(nsg.get("rules") or []) + list(nsg.get("defaults") or []):
        props = rule.get("properties", rule)
        if _lower(props.get("direction")) != "inbound" or _lower(props.get("protocol")) not in ("tcp", "*"):
            continue
        rules.append(props)
    for props in sorted(rules, key=lambda item: int(item.get("priority") or 65535)):
        if not _covers(props, port):
            continue
        sources = _values(props, "sourceAddressPrefix", "sourceAddressPrefixes")
        kind = _source_kind(sources)
        if kind == "internal":
            continue  # VirtualNetwork / load balancer probes do not make a port public.
        return ("internet" if kind == "internet" else "restricted") if _lower(props.get("access")) == "allow" else "blocked"
    return "blocked"


class ExposureMap:
    def __init__(self, nics, pips, nsgs, errors=None):
        self.errors = list(errors or [])
        self.pips = {item["id"].casefold(): item for item in pips}
        self.nsgs = {item["id"].casefold(): item for item in nsgs}
        self.nics_by_vm = {}
        for nic in nics:
            if nic.get("vm"):
                self.nics_by_vm.setdefault(nic["vm"].casefold(), []).append(nic)
        # NSGs attached to subnets also filter the NIC.
        self.subnet_nsgs = {}
        for key, nsg in self.nsgs.items():
            for subnet in nsg.get("subnets") or []:
                self.subnet_nsgs.setdefault(str(subnet.get("id", "")).casefold(), []).append(key)

    @classmethod
    def load(cls, subscription_ids, runner):
        errors, data = [], {}
        for name, query in (("nics", NIC_QUERY), ("pips", PIP_QUERY), ("nsgs", NSG_QUERY)):
            try:
                records, _, problems = resource_records(query, sorted(set(subscription_ids)), runner)
            except (RuntimeError, ValueError) as exc:
                records, problems = [], [str(exc)]
            data[name] = records
            errors.extend(problems)
        return cls(data["nics"], data["pips"], data["nsgs"], errors)

    def describe(self, resource_id, extra_ports=()):
        """Exposure summary for one VM; `extra_ports` adds guest-observed listener/binding ports."""
        nics = self.nics_by_vm.get(resource_id.casefold())
        if self.errors and not nics:
            return dict(exposure="unknown", publicIps="", exposedPorts="", restrictedPorts="",
                        exposureBasis="Network configuration could not be read; exposure is unknown.")
        if not nics:
            return dict(exposure="unknown", publicIps="", exposedPorts="", restrictedPorts="",
                        exposureBasis="No network interface was found for this VM in Resource Graph; exposure is unknown.")
        public, via_balancer, filters = [], False, []
        for nic in nics:
            if nic.get("nsg"):
                filters.append(nic["nsg"].casefold())
            for config in nic.get("configs") or []:
                props = config.get("properties", {})
                pip = (props.get("publicIPAddress") or {}).get("id")
                if pip:
                    item = self.pips.get(pip.casefold(), {})
                    public.append(item.get("address") or item.get("fqdn") or "(allocated, no address)")
                via_balancer |= bool(props.get("loadBalancerBackendAddressPools") or props.get("applicationGatewayBackendAddressPools"))
                filters.extend(self.subnet_nsgs.get(str((props.get("subnet") or {}).get("id", "")).casefold(), []))
        filters = list(dict.fromkeys(filters))
        ports = sorted(set(PORTS_OF_INTEREST) | {int(port) for port in extra_ports if str(port).isdigit()})
        internet, restricted = [], []
        for port in ports:
            outcomes = [evaluate_nsg(self.nsgs[key], port) for key in filters if key in self.nsgs] or ["internet"]
            # A packet must pass every applicable NSG; the most restrictive outcome wins.
            outcome = "blocked" if "blocked" in outcomes else "restricted" if "restricted" in outcomes else "internet"
            (internet if outcome == "internet" else restricted if outcome == "restricted" else []).append(port)
        unfiltered = not filters
        public = [item for item in dict.fromkeys(public) if item]
        if public and internet:
            state = "internet_exposed"
            basis = "Public IP {} with inbound TCP {} allowed from any source{}.".format(
                ", ".join(public), ", ".join(map(str, internet)), " (no network security group)" if unfiltered else "")
        elif public and restricted:
            state = "public_restricted"
            basis = "Public IP {}; inbound TCP {} is allowed only from specific source ranges.".format(", ".join(public), ", ".join(map(str, restricted)))
        elif public:
            state = "public_no_inbound"
            basis = "Public IP {} is attached but no checked inbound port is allowed by the network security groups.".format(", ".join(public))
        elif via_balancer:
            state = "behind_load_balancer"
            basis = "No public IP on the VM, but it is in a load balancer or Application Gateway backend pool; the frontend may expose it. Check the balancer rules."
        else:
            state = "private"
            basis = "No public IP address and not in a load balancer backend pool."
        basis += " Configuration analysis only: Azure Firewall, NAT appliances and guest firewalls are not evaluated."
        return dict(exposure=state, publicIps=", ".join(public), exposedPorts=",".join(map(str, internet)) if public or via_balancer else "",
                    restrictedPorts=",".join(map(str, restricted)) if public or via_balancer else "", exposureBasis=basis)

    def effective(self, resource_id, port):
        """Reachability of one port for the VM from the Internet (used for IIS binding ports)."""
        return self.describe(resource_id, (port,))
