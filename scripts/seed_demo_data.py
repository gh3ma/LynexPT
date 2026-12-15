#!/usr/bin/env python3
"""
Create clearly labelled SAMPLE data in a separate database, for UI development
and screenshots. Nothing here is a real scan result; every record says so, and
all hosts use reserved example domains and documentation IP ranges.

Usage (always point it at a throwaway database):

    DATABASE_URL=sqlite+aiosqlite:////tmp/lynexpt-demo.db \\
        uv run python scripts/seed_demo_data.py

The script refuses to write to a database that already contains targets, so it
cannot pollute a real LynexPT database.
"""

from __future__ import annotations

import asyncio
import sys
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

SAMPLE = "[SAMPLE DATA]"


async def main() -> int:
    from lynexpt.core.database import async_session_factory, init_db
    from lynexpt.models.asset import Asset, AssetType
    from lynexpt.models.finding import Confidence, Finding, FindingStatus, Severity
    from lynexpt.models.scan import Scan, ScanStage, ScanStatus, StageStatus
    from lynexpt.models.scan_log import ScanLog
    from lynexpt.models.service import Service
    from lynexpt.models.target import Target, TargetType

    await init_db()
    async with async_session_factory() as session:
        if (await session.execute(select(func.count(Target.id)))).scalar_one():
            print("Refusing to seed: this database already contains targets.", file=sys.stderr)
            return 1

        now = datetime.now(UTC).replace(tzinfo=None)
        demo = Target(
            name=f"Demo web app {SAMPLE}",
            target="demo.example.com",
            target_type=TargetType.DOMAIN,
            description="Synthetic sample target for UI screenshots. Not a real system.",
            authorized=True,
            scope="demo.example.com",
        )
        pending = Target(
            name=f"Staging API {SAMPLE}",
            target="https://api.example.net/",
            target_type=TargetType.URL,
            description="Synthetic sample target awaiting authorization.",
            scope="api.example.net",
        )
        session.add_all([demo, pending])
        await session.flush()

        scan = Scan(
            target_id=demo.id,
            status=ScanStatus.COMPLETED,
            profile="safe",
            started_at=now - timedelta(minutes=4),
            completed_at=now - timedelta(minutes=1),
        )
        session.add(scan)
        await session.flush()

        stage_plan = [
            ("validation", None, StageStatus.COMPLETED),
            ("subfinder", "subfinder", StageStatus.COMPLETED),
            ("httpx", "httpx", StageStatus.COMPLETED),
            ("nmap", "nmap", StageStatus.COMPLETED),
            ("nuclei", "nuclei", StageStatus.COMPLETED),
            ("ffuf", "ffuf", StageStatus.SKIPPED),
            ("agent_validation", None, StageStatus.SKIPPED),
            ("normalization", None, StageStatus.COMPLETED),
            ("deduplication", None, StageStatus.COMPLETED),
            ("correlation", None, StageStatus.COMPLETED),
            ("reporting", None, StageStatus.COMPLETED),
        ]
        for i, (name, tool, status) in enumerate(stage_plan):
            session.add(
                ScanStage(
                    scan_id=scan.id,
                    name=name,
                    tool=tool,
                    status=status,
                    started_at=scan.started_at + timedelta(seconds=10 * i),
                    completed_at=scan.started_at + timedelta(seconds=10 * i + 8),
                    execution_time=8.0 if status == StageStatus.COMPLETED else None,
                    error="disabled by profile" if status == StageStatus.SKIPPED else None,
                )
            )

        asset = Asset(
            target_id=demo.id,
            hostname="demo.example.com",
            ip_address="192.0.2.10",
            asset_type=AssetType.DOMAIN,
            source="sample",
            in_scope=True,
            scope_reason=SAMPLE,
            first_seen=now,
            last_seen=now,
        )
        session.add(asset)
        await session.flush()
        for port, product in ((443, "nginx"), (80, "nginx")):
            session.add(
                Service(
                    asset_id=asset.id,
                    scan_id=scan.id,
                    port=port,
                    protocol="tcp",
                    state="open",
                    service_name="http",
                    product=product,
                )
            )

        findings = [
            (
                "Missing Content-Security-Policy header",
                Severity.LOW,
                "http-missing-security-headers",
            ),
            ("Exposed server version banner", Severity.INFO, "tech-detect"),
            ("Outdated TLS configuration", Severity.MEDIUM, "ssl-weak-protocols"),
            ("Directory listing enabled on /assets/", Severity.HIGH, "directory-listing"),
        ]
        for title, sev, rule in findings:
            session.add(
                Finding(
                    target_id=demo.id,
                    scan_id=scan.id,
                    asset_id=asset.id,
                    title=f"{title} {SAMPLE}",
                    description="Synthetic finding generated by scripts/seed_demo_data.py.",
                    severity=sev,
                    confidence=Confidence.MEDIUM,
                    status=FindingStatus.OPEN,
                    tool="nuclei",
                    tool_rule_id=rule,
                    template=rule,
                    host="demo.example.com",
                    url="https://demo.example.com/",
                    first_seen=now,
                    last_seen=now,
                )
            )

        for msg in (
            "Scan started — target: demo.example.com, profile: safe",
            f"{SAMPLE} subfinder found 0 in-scope subdomains",
            f"{SAMPLE} nmap total open services found: 2",
            "Scan complete — 4 findings",
        ):
            session.add(ScanLog(scan_id=scan.id, message=msg, level="info", created_at=now))

        await session.commit()
    print("Seeded sample data (2 targets, 1 scan, 4 findings).")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
