import ipaddress
from dataclasses import dataclass

from lynexpt.core.logging import get_logger

logger = get_logger(__name__)


@dataclass
class ScopeResult:
    in_scope: bool
    reason: str


class ScopeEngine:
    """Validates whether a host/IP is within an authorized scope."""

    def __init__(self, allowed_domains: list[str], allowed_cidrs: list[str], excluded: list[str]):
        self.allowed_domains = [d.lower().lstrip("*.") for d in allowed_domains]
        self.excluded = [e.lower() for e in excluded]
        self.allowed_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for cidr in allowed_cidrs:
            try:
                self.allowed_networks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                logger.warning("invalid_cidr", cidr=cidr)

    def check(self, host: str) -> ScopeResult:
        host = host.lower().strip()

        if host in self.excluded or any(host.endswith("." + e) for e in self.excluded):
            return ScopeResult(False, f"Host {host!r} is in the excluded list")

        # IP check
        try:
            addr = ipaddress.ip_address(host)
            for net in self.allowed_networks:
                if addr in net:
                    return ScopeResult(True, f"IP {host} is within allowed network {net}")
            return ScopeResult(False, f"IP {host} is not in any allowed network")
        except ValueError:
            pass

        # Domain check
        for domain in self.allowed_domains:
            if host == domain or host.endswith("." + domain):
                return ScopeResult(True, f"Host {host!r} matches allowed domain {domain!r}")

        return ScopeResult(False, f"Host {host!r} does not match any allowed scope")
