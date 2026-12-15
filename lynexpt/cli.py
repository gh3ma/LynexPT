import asyncio

import typer
from rich.console import Console
from rich.table import Table

app = typer.Typer(
    name="lynexpt",
    help="LynexPT - AI-assisted security assessment framework for authorized testing.",
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        from lynexpt import __version__

        console.print(f"LynexPT {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
    ),
) -> None:
    """LynexPT command-line interface."""


def _run(coro):
    return asyncio.run(coro)


@app.command("web")
def web(
    host: str = typer.Option("127.0.0.1", help="Host to bind"),
    port: int = typer.Option(8000, help="Port to bind"),
    reload: bool = typer.Option(False, help="Enable auto-reload"),
):
    """Start the LynexPT web server (local, single-user; binds to loopback by default)."""
    import ipaddress

    import uvicorn

    try:
        loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        console.print(
            f"[bold yellow]Warning:[/bold yellow] binding to {host!r}. LynexPT has no user "
            "authentication and is designed for local use. Only do this inside an isolated "
            "container or a network you fully control (see docs/security.md).",
        )
    uvicorn.run("lynexpt.main:app", host=host, port=port, reload=reload)


@app.command("target")
def target_cmd(
    action: str = typer.Argument(..., help="add|list"),
    name: str = typer.Option(None),
    target: str = typer.Option(None),
    type_: str = typer.Option("domain", "--type"),
):
    """Manage targets."""
    if action == "list":
        _list_targets()
    elif action == "add":
        if not name or not target:
            console.print("--name and --target are required for 'add'", style="red")
            raise typer.Exit(1)
        _add_target(name, target, type_)
    else:
        console.print(f"Unknown action: {action}", style="red")


def _list_targets():
    from sqlalchemy import select

    from lynexpt.core.database import async_session_factory
    from lynexpt.models.target import Target

    async def _fetch():
        async with async_session_factory() as session:
            result = await session.execute(select(Target))
            return result.scalars().all()

    targets = _run(_fetch())
    table = Table("ID", "Name", "Target", "Type", "Authorized")
    for t in targets:
        table.add_row(
            str(t.id), t.name, t.target, t.target_type.value, "✓" if t.authorized else "✗"
        )
    console.print(table)


def _add_target(name: str, target: str, type_: str):
    from lynexpt.core.database import async_session_factory, init_db
    from lynexpt.models.target import Target, TargetType

    async def _create():
        await init_db()
        async with async_session_factory() as session:
            t = Target(name=name, target=target, target_type=TargetType(type_))
            session.add(t)
            await session.commit()
            await session.refresh(t)
            return t

    t = _run(_create())
    console.print(f"[green]Added target #{t.id}: {t.name} ({t.target})[/green]")
    console.print("[yellow]Remember to authorize this target before scanning.[/yellow]")


@app.command("scan")
def scan_cmd(
    action: str = typer.Argument(..., help="start|status|list"),
    id_: int = typer.Argument(None, help="Target ID (for start) or Scan ID (for status)"),
):
    """Manage scans."""
    if action == "list":
        _list_scans()
    elif action == "status" and id_:
        _scan_status(id_)
    else:
        console.print("Usage: lynexpt scan list | lynexpt scan status SCAN_ID", style="yellow")


def _list_scans():
    from sqlalchemy import select

    from lynexpt.core.database import async_session_factory
    from lynexpt.models.scan import Scan

    async def _fetch():
        async with async_session_factory() as session:
            result = await session.execute(select(Scan).order_by(Scan.created_at.desc()))
            return result.scalars().all()

    scans = _run(_fetch())
    table = Table("ID", "Target", "Status", "Created")
    for s in scans:
        table.add_row(
            str(s.id),
            str(s.target_id),
            s.status.value,
            str(s.created_at)[:16] if s.created_at else "—",
        )
    console.print(table)


def _scan_status(scan_id: int):
    from sqlalchemy import select

    from lynexpt.core.database import async_session_factory
    from lynexpt.models.scan import Scan, ScanStage

    async def _fetch():
        async with async_session_factory() as session:
            scan = await session.get(Scan, scan_id)
            if not scan:
                return None, []
            stages_result = await session.execute(
                select(ScanStage).where(ScanStage.scan_id == scan_id).order_by(ScanStage.id)
            )
            return scan, stages_result.scalars().all()

    scan, stages = _run(_fetch())
    if not scan:
        console.print(f"Scan #{scan_id} not found", style="red")
        return
    console.print(f"\nScan #{scan.id} — Status: [bold]{scan.status.value}[/bold]")
    STATUS_ICONS = {"completed": "✓", "running": "●", "failed": "✗", "skipped": "—", "pending": "○"}
    for stage in stages:
        icon = STATUS_ICONS.get(stage.status.value, "○")
        console.print(f"  {icon} {stage.name}")


@app.command("report")
def report_cmd(
    scan_id: int = typer.Argument(...), format_: str = typer.Option("json", "--format", "-f")
):
    """Generate a report for a scan."""
    from lynexpt.core.config import get_settings
    from lynexpt.core.database import async_session_factory, init_db

    settings = get_settings()

    async def _gen():
        await init_db()
        async with async_session_factory() as session:
            if format_ == "html":
                from lynexpt.reporting.html_report import generate_html_report

                return await generate_html_report(scan_id, session, settings.report_directory)
            else:
                from lynexpt.reporting.json_report import generate_json_report

                return await generate_json_report(scan_id, session, settings.report_directory)

    path = _run(_gen())
    console.print(f"[green]Report saved: {path}[/green]")


@app.command("tools")
def tools_cmd():
    """Check installed security tool status."""
    from lynexpt.core.tool_checker import check_all_tools

    statuses = _run(check_all_tools(force=True))
    table = Table("Tool", "Installed", "Path", "Version")
    for s in statuses:
        installed = "[green]✓[/green]" if s.installed else "[red]✗[/red]"
        table.add_row(s.name, installed, s.path or "—", s.version or "—")
    console.print(table)


if __name__ == "__main__":
    app()
