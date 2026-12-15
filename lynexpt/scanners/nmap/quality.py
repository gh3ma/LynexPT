"""
Scan-quality heuristics for Nmap output.

These detect output patterns that are *consistent with* on-path TCP interception
(a transparent proxy, captive portal, or security middlebox completing the
handshake for every port). They are signals, not proof: the same patterns can
occur legitimately — a host on the local network genuinely has a sub-millisecond
RTT, and a honeypot genuinely does open every port.

So the wording is always hedged, and nothing here ever suppresses a result or
converts an observation into a finding. The output is a warning attached
alongside the data, leaving the analyst to judge.

Origin: Scan #8 reported all 20 probed ports open with `reason_ttl=0` and a
0.45 ms RTT to an AWS host in Ireland — physically impossible, and the first
case these heuristics are calibrated against.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# A response from genuinely remote infrastructure effectively never round-trips
# this fast. Anything at or below this is answering from very close by.
LOCAL_RTT_THRESHOLD_US = 2_000  # 2 ms

# Below this many probed ports, "100% open" is too small a sample to mean much.
MIN_PORTS_FOR_RATE_HEURISTIC = 5

# RFC1918 / loopback / link-local prefixes, where a sub-millisecond RTT is normal.
_PRIVATE_PREFIXES = ("10.", "192.168.", "127.", "169.254.", "::1", "fe80:", "fc", "fd")


@dataclass
class QualityReport:
    """Outcome of evaluating one nmap run."""

    warnings: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)  # machine-readable codes
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def suspicious(self) -> bool:
        return bool(self.warnings)

    @property
    def summary(self) -> str:
        return " ".join(self.warnings)


def _looks_private(ip: str) -> bool:
    if not ip:
        return False
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except (IndexError, ValueError):
            return False
    return ip.startswith(_PRIVATE_PREFIXES)


def evaluate_nmap_quality(
    port_records: list[dict],
    metadata: dict | None = None,
) -> QualityReport:
    """
    Assess whether an nmap result looks trustworthy.

    `port_records` are the dicts from `parse_nmap_xml`; `metadata` is from
    `parse_nmap_scan_metadata`.
    """
    metadata = metadata or {}
    report = QualityReport()

    open_ports = [r for r in port_records if (r.get("state") or "").lower() == "open"]
    requested = metadata.get("num_services_requested") or 0
    report.details.update(
        {
            "ports_reported": len(port_records),
            "ports_open": len(open_ports),
            "ports_requested": requested,
        }
    )

    # --- 1. Every probed port reported open -------------------------------
    # `--open` suppresses non-open ports from the XML, so the comparison is
    # against how many were requested, not how many were reported.
    if requested >= MIN_PORTS_FOR_RATE_HEURISTIC and len(open_ports) == requested:
        report.signals.append("all_ports_open")
        report.warnings.append(
            f"All {requested} probed ports reported open. Possible TCP interception "
            "or middlebox behavior; open-port results may be unreliable."
        )

    # --- 2. reason_ttl == 0 across the open ports -------------------------
    # A genuine remote SYN-ACK carries a non-zero TTL. Zero across the board
    # points at something answering locally.
    if open_ports:
        zero_ttl = [r for r in open_ports if str(r.get("reason_ttl", "")).strip() == "0"]
        report.details["open_ports_with_zero_ttl"] = len(zero_ttl)
        if len(zero_ttl) == len(open_ports) and len(open_ports) >= MIN_PORTS_FOR_RATE_HEURISTIC:
            report.signals.append("zero_reason_ttl")
            report.warnings.append(
                f"All {len(open_ports)} open ports responded with reason_ttl=0, which is "
                "not typical of genuinely remote hosts. Possible TCP interception or "
                "middlebox behavior; open-port results may be unreliable."
            )

    # --- 3. Implausibly low RTT for a remote target -----------------------
    srtt = metadata.get("srtt_us")
    ips = metadata.get("resolved_ips") or []
    remote = bool(ips) and not any(_looks_private(ip) for ip in ips)
    if srtt is not None and remote and srtt <= LOCAL_RTT_THRESHOLD_US:
        report.signals.append("implausible_rtt")
        report.details["srtt_ms"] = round(srtt / 1000, 3)
        report.warnings.append(
            f"Round-trip time to {ips[0]} was {srtt / 1000:.2f} ms, which is implausibly "
            "low for a remote host. Possible TCP interception or middlebox behavior; "
            "open-port results may be unreliable."
        )

    # --- 4. Host discovery returned an unrecognised response --------------
    hosthint = (metadata.get("hosthint_reason") or "").lower()
    if hosthint == "unknown-response":
        report.signals.append("unknown_discovery_response")
        report.warnings.append(
            "Host discovery returned an unrecognised response (unknown-response). "
            "Possible TCP interception or middlebox behavior; results may be unreliable."
        )

    # --- 5. Service names came only from the static port table ------------
    # Reported on its own, this is an accuracy caveat rather than an
    # interception signal — so it is raised only alongside another signal,
    # where it explains why the false services looked plausible.
    if open_ports and report.signals:
        table_only = [r for r in open_ports if (r.get("service_method") or "").lower() == "table"]
        if len(table_only) == len(open_ports):
            report.signals.append("service_names_unverified")
            report.warnings.append(
                "Service names were taken from nmap's static port table, not from "
                "version probing, so they indicate only what usually runs on each "
                "port. Enable service detection to verify them."
            )

    return report
