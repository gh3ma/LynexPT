"""Shared Jinja2 template environment for the web UI and HTMX partials."""

from pathlib import Path

from fastapi.templating import Jinja2Templates

from lynexpt import __version__

TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"

templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
templates.env.globals["lynexpt_version"] = __version__
