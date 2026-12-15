import xml.etree.ElementTree as ET
from typing import Any


def parse_nmap_xml(xml_content: str) -> list[dict[str, Any]]:
    """Parse Nmap XML output into structured service records."""
    if not xml_content or not xml_content.strip():
        return []

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError:
        return []

    services = []
    for host_elem in root.findall("host"):
        # Get IP
        addr_elem = host_elem.find("address[@addrtype='ipv4']")
        if addr_elem is None:
            addr_elem = host_elem.find("address[@addrtype='ipv6']")
        ip = addr_elem.get("addr", "") if addr_elem is not None else ""

        # Get hostname
        hostname = ""
        hostnames_elem = host_elem.find("hostnames")
        if hostnames_elem is not None:
            hn = hostnames_elem.find("hostname")
            if hn is not None:
                hostname = hn.get("name", "")

        ports_elem = host_elem.find("ports")
        if ports_elem is None:
            continue

        for port_elem in ports_elem.findall("port"):
            # The parser stays faithful to the XML: every <port> element is
            # reported with whatever state it carries, including "closed",
            # "filtered", "open|filtered", or none at all. Deciding which of
            # those counts as an open port belongs to the importer.
            state_elem = port_elem.find("state")
            state = state_elem.get("state", "") if state_elem is not None else ""

            service_elem = port_elem.find("service")
            service_name = ""
            product = ""
            version = ""
            extra_info = ""
            if service_elem is not None:
                service_name = service_elem.get("name", "")
                product = service_elem.get("product", "")
                version = service_elem.get("version", "")
                extra_info = service_elem.get("extrainfo", "")

            # `reason` and `reason_ttl` are not domain data, but they are what
            # distinguishes a genuine SYN-ACK from a middlebox answering on the
            # host's behalf. The scan-quality heuristics read them.
            reason = state_elem.get("reason", "") if state_elem is not None else ""
            reason_ttl = state_elem.get("reason_ttl", "") if state_elem is not None else ""

            services.append(
                {
                    "ip": ip,
                    "hostname": hostname,
                    "port": int(port_elem.get("portid", 0)),
                    "protocol": port_elem.get("protocol", "tcp"),
                    "state": state,
                    "reason": reason,
                    "reason_ttl": reason_ttl,
                    "service_name": service_name,
                    "product": product,
                    "version": version,
                    "extra_info": extra_info,
                    "service_method": service_elem.get("method", "")
                    if service_elem is not None
                    else "",
                    "service_conf": service_elem.get("conf", "")
                    if service_elem is not None
                    else "",
                }
            )

    return services


def parse_nmap_scan_metadata(xml_content: str) -> dict[str, Any]:
    """
    Extract scan-level metadata used by the quality heuristics.

    Kept separate from `parse_nmap_xml` so the domain parser's contract is
    unchanged: this returns information about the scan itself (how many ports
    were requested, round-trip time, how the host was discovered) rather than
    about any service.
    """
    empty: dict[str, Any] = {
        "scan_type": "",
        "num_services_requested": 0,
        "srtt_us": None,
        "rttvar_us": None,
        "elapsed_seconds": None,
        "hosthint_reason": "",
        "host_reason": "",
        "resolved_ips": [],
        "nmap_version": "",
    }
    if not xml_content or not xml_content.strip():
        return empty

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError:
        return empty

    meta = dict(empty)
    meta["nmap_version"] = root.get("version", "")

    scaninfo = root.find("scaninfo")
    if scaninfo is not None:
        meta["scan_type"] = scaninfo.get("type", "")
        try:
            meta["num_services_requested"] = int(scaninfo.get("numservices", 0))
        except (TypeError, ValueError):
            meta["num_services_requested"] = 0

    hosthint = root.find(".//hosthint/status")
    if hosthint is not None:
        meta["hosthint_reason"] = hosthint.get("reason", "")

    host_status = root.find(".//host/status")
    if host_status is not None:
        meta["host_reason"] = host_status.get("reason", "")

    times = root.find(".//times")
    if times is not None:
        for key, attr in (("srtt_us", "srtt"), ("rttvar_us", "rttvar")):
            try:
                meta[key] = int(times.get(attr))
            except (TypeError, ValueError):
                meta[key] = None

    finished = root.find(".//runstats/finished")
    if finished is not None:
        try:
            meta["elapsed_seconds"] = float(finished.get("elapsed"))
        except (TypeError, ValueError):
            meta["elapsed_seconds"] = None

    ips = []
    for addr in root.iter("address"):
        if addr.get("addrtype") in ("ipv4", "ipv6"):
            value = addr.get("addr", "")
            if value and value not in ips:
                ips.append(value)
    meta["resolved_ips"] = ips

    return meta
