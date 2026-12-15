"""
Scan profile definitions. Each profile is a dict of per-tool settings.
No destructive checks, no brute force, no credential attacks.
"""

from __future__ import annotations

import copy
from typing import Any

PROFILE_DEFAULTS: dict[str, dict[str, Any]] = {
    "safe": {
        "subfinder": {"enabled": True, "timeout": 60},
        "httpx": {
            "enabled": True,
            "timeout": 30,
            "threads": 10,
            "follow_redirects": True,
            "tech_detect": True,
        },
        # Genuinely lightweight: connect scan, top 20 ports, NO version
        # probing. Completes in well under a second against a normal host.
        "nmap": {
            "enabled": True,
            "timeout": 120,
            "host_timeout": 90,
            "scan_type": "connect",
            "service_detection": False,
            "version_light": False,
            "port_profile": "common",
        },
        "nuclei": {
            "enabled": True,
            "timeout": 60,
            "rate_limit": 10,
            "severities": ["critical", "high"],
        },
        "ffuf": {
            "enabled": False,
            "rate_limit": 30,
            "threads": 5,
            "timeout": 30,
            "wordlist": "",
            "extensions": "",
        },
        # Off by default in every profile: it calls a third-party LLM API with
        # (redacted) finding data and costs real money per finding. Turn it on
        # per-scan via stage_config, same as ffuf above.
        "agent": {
            "enabled": False,
            "min_severity": "high",
            "max_findings": 3,
            "max_tool_calls": 6,
        },
    },
    "balanced": {
        "subfinder": {"enabled": True, "timeout": 120},
        "httpx": {
            "enabled": True,
            "timeout": 60,
            "threads": 25,
            "follow_redirects": True,
            "tech_detect": True,
        },
        # Version detection limited to --version-light (probe intensity 2).
        # Full -sV over 100 ports is what exhausted the 300s budget on a host
        # whose every port appeared open.
        "nmap": {
            "enabled": True,
            "timeout": 300,
            "host_timeout": 240,
            "scan_type": "connect",
            "service_detection": True,
            "version_light": True,
            "port_profile": "top100",
        },
        "nuclei": {
            "enabled": True,
            "timeout": 120,
            "rate_limit": 150,
            "severities": ["critical", "high", "medium"],
        },
        "ffuf": {
            "enabled": True,
            "rate_limit": 60,
            "threads": 20,
            "timeout": 60,
            "wordlist": "",
            "extensions": ".php,.html,.js",
        },
        "agent": {
            "enabled": False,
            "min_severity": "medium",
            "max_findings": 5,
            "max_tool_calls": 8,
        },
    },
    "deep": {
        "subfinder": {"enabled": True, "timeout": 300},
        "httpx": {
            "enabled": True,
            "timeout": 120,
            "threads": 50,
            "follow_redirects": True,
            "tech_detect": True,
        },
        # Full version detection over 1000 ports. Ten times Balanced's port
        # count with heavier probing, so the budget is raised accordingly.
        "nmap": {
            "enabled": True,
            "timeout": 900,
            "host_timeout": 840,
            "scan_type": "connect",
            "service_detection": True,
            "version_light": False,
            "port_profile": "top1000",
        },
        "nuclei": {
            "enabled": True,
            "timeout": 300,
            "rate_limit": 300,
            "severities": ["critical", "high", "medium", "low"],
        },
        "ffuf": {
            "enabled": True,
            "rate_limit": 100,
            "threads": 40,
            "timeout": 120,
            "wordlist": "",
            "extensions": ".php,.html,.js,.txt,.bak",
        },
        "agent": {
            "enabled": False,
            "min_severity": "low",
            "max_findings": 10,
            "max_tool_calls": 10,
        },
    },
}

PROFILE_DESCRIPTIONS: dict[str, str] = {
    "safe": "Conservative — minimal enumeration, low rates. Suitable for production targets.",
    "balanced": "Standard — moderate discovery, full Nuclei coverage, measured rates.",
    "deep": "Thorough — broader enumeration, extended timeouts, wider Nuclei coverage.",
    "custom": "Configure each scanner manually.",
}

PROFILE_COLORS: dict[str, str] = {
    "safe": "green",
    "balanced": "purple",
    "deep": "orange",
    "custom": "blue",
}


def get_profile_settings(profile: str, overrides: dict | None = None) -> dict:
    """
    Return merged scanner settings for a given profile.
    `overrides` is a dict of {scanner_name: {key: value}} that overrides defaults.
    Falls back to 'balanced' for unknown profile names.
    """
    base = copy.deepcopy(PROFILE_DEFAULTS.get(profile, PROFILE_DEFAULTS["balanced"]))
    if overrides:
        for scanner, settings in overrides.items():
            if scanner in base and isinstance(settings, dict):
                base[scanner].update(settings)
            elif isinstance(settings, dict):
                base[scanner] = settings
    return base


def validate_stage_config(config: dict) -> list[str]:
    """
    Return a list of validation error messages, or [] if config is valid.
    Does NOT allow destructive scan types.
    """
    errors: list[str] = []
    if "nuclei" in config:
        nc = config["nuclei"]
        rate = nc.get("rate_limit", 150)
        if not isinstance(rate, int) or rate < 1 or rate > 1000:
            errors.append("nuclei.rate_limit must be an integer between 1 and 1000")
    if "ffuf" in config:
        fc = config["ffuf"]
        rate = fc.get("rate_limit", 60)
        if not isinstance(rate, int) or rate < 1 or rate > 500:
            errors.append("ffuf.rate_limit must be an integer between 1 and 500")
        threads = fc.get("threads", 20)
        if not isinstance(threads, int) or threads < 1 or threads > 100:
            errors.append("ffuf.threads must be an integer between 1 and 100")
    if "nmap" in config:
        nc = config["nmap"]
        port_profile = nc.get("port_profile", "common")
        if port_profile not in ("common", "top100", "top1000"):
            errors.append("nmap.port_profile must be one of: common, top100, top1000")
        scan_type = nc.get("scan_type", "connect")
        # Only unprivileged TCP connect scanning is permitted. Raw-socket scan
        # types are not offered.
        if scan_type not in ("connect",):
            errors.append("nmap.scan_type must be 'connect'")
        timeout = nc.get("timeout", 300)
        if not isinstance(timeout, int) or timeout < 10 or timeout > 3600:
            errors.append("nmap.timeout must be an integer between 10 and 3600 seconds")
        host_timeout = nc.get("host_timeout")
        if host_timeout is not None:
            if not isinstance(host_timeout, int) or host_timeout < 10:
                errors.append("nmap.host_timeout must be an integer of at least 10 seconds")
            elif isinstance(timeout, int) and host_timeout >= timeout:
                errors.append(
                    "nmap.host_timeout must be smaller than nmap.timeout so nmap can "
                    "exit cleanly with partial results before the process is killed"
                )
    if "agent" in config:
        ac = config["agent"]
        min_severity = ac.get("min_severity", "medium")
        if min_severity not in ("info", "low", "medium", "high", "critical"):
            errors.append("agent.min_severity must be one of: info, low, medium, high, critical")
        max_findings = ac.get("max_findings", 5)
        if not isinstance(max_findings, int) or max_findings < 1 or max_findings > 25:
            errors.append("agent.max_findings must be an integer between 1 and 25")
        max_tool_calls = ac.get("max_tool_calls", 8)
        # Hard-capped well below Settings.agent_max_tool_calls too, so no
        # profile or override can turn this into an unbounded request loop.
        if not isinstance(max_tool_calls, int) or max_tool_calls < 1 or max_tool_calls > 20:
            errors.append("agent.max_tool_calls must be an integer between 1 and 20")
    return errors
