#!/usr/bin/env python3
"""
Generate lynexpt/static/css/utilities.css from the classes used in templates.

LynexPT's templates use a small, Tailwind-style utility vocabulary. Earlier
versions loaded the Tailwind "Play CDN", which compiles CSS in the browser from a
remote script. That is unsuitable for a local-first security tool (remote code
on every page load, no offline use, no integrity pinning), so this script emits
a static stylesheet containing only the utilities the templates actually use,
mapped onto the LynexPT design tokens defined in lynexpt.css.

Usage (from the repository root):

    python scripts/build_utilities_css.py          # write the stylesheet
    python scripts/build_utilities_css.py --check  # exit 1 if it is out of date

Unknown classes are ignored; component classes (btn, card, badge-*, ...) live
in lynexpt/static/css/lynexpt.css. The script uses only the standard library.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = [
    *sorted((ROOT / "lynexpt" / "templates").rglob("*.html")),
    ROOT / "lynexpt" / "core" / "profiles.py",
]
OUTPUT = ROOT / "lynexpt" / "static" / "css" / "utilities.css"

# ---------------------------------------------------------------- design tokens
# "purple" was the historical accent; it now maps onto the LynexPT lime accent.
# "slate" maps onto a neutral zinc scale that matches the near-black surfaces.
COLORS: dict[str, dict[str, str]] = {
    "purple": {
        "300": "#d9ff66",
        "400": "#bfff00",
        "500": "#a8e000",
        "600": "#bfff00",
        "700": "#9acc00",
        "900": "#2b3a00",
    },
    "slate": {
        "200": "#e4e4e7",
        "300": "#d4d4d8",
        "400": "#a1a1aa",
        "500": "#8b8b94",
        "600": "#52525b",
        "700": "#27272a",
        "800": "#18181b",
        "900": "#0c0c0d",
    },
    "green": {
        "300": "#86efac",
        "400": "#4ade80",
        "500": "#22c55e",
        "700": "#15803d",
        "900": "#14532d",
    },
    "red": {
        "300": "#fca5a5",
        "400": "#f87171",
        "500": "#ef4444",
        "700": "#b91c1c",
        "800": "#991b1b",
        "900": "#7f1d1d",
    },
    "orange": {"400": "#fb923c", "500": "#f97316", "900": "#7c2d12"},
    "yellow": {
        "200": "#fef08a",
        "300": "#fde047",
        "400": "#facc15",
        "500": "#eab308",
        "900": "#713f12",
    },
    "amber": {"300": "#fcd34d", "400": "#fbbf24", "700": "#b45309", "900": "#78350f"},
    "blue": {"300": "#93c5fd", "400": "#60a5fa", "500": "#3b82f6", "900": "#1e3a8a"},
}
NAMED = {"white": "#ffffff", "black": "#000000"}

SPACING = {
    "0": "0",
    "0.5": "0.125rem",
    "1": "0.25rem",
    "1.5": "0.375rem",
    "2": "0.5rem",
    "2.5": "0.625rem",
    "3": "0.75rem",
    "4": "1rem",
    "5": "1.25rem",
    "6": "1.5rem",
    "8": "2rem",
    "10": "2.5rem",
    "12": "3rem",
    "14": "3.5rem",
    "16": "4rem",
    "32": "8rem",
}
FONT_SIZES = {
    "xs": ("0.75rem", "1rem"),
    "sm": ("0.875rem", "1.25rem"),
    "base": ("1rem", "1.5rem"),
    "lg": ("1.125rem", "1.75rem"),
    "xl": ("1.25rem", "1.75rem"),
    "2xl": ("1.5rem", "2rem"),
    "3xl": ("1.875rem", "2.25rem"),
}
MAX_W = {"xs": "20rem", "lg": "32rem", "7xl": "80rem"}
BREAKPOINTS = {"sm": "640px", "md": "768px", "lg": "1024px"}

STATIC: dict[str, str] = {
    "block": "display:block",
    "inline-block": "display:inline-block",
    "hidden": "display:none",
    "flex": "display:flex",
    "grid": "display:grid",
    "flex-1": "flex:1 1 0%",
    "flex-shrink-0": "flex-shrink:0",
    "flex-wrap": "flex-wrap:wrap",
    "items-center": "align-items:center",
    "items-start": "align-items:flex-start",
    "justify-between": "justify-content:space-between",
    "justify-center": "justify-content:center",
    "justify-end": "justify-content:flex-end",
    "fixed": "position:fixed",
    "inset-0": "inset:0",
    "z-50": "z-index:50",
    "overflow-hidden": "overflow:hidden",
    "overflow-y-auto": "overflow-y:auto",
    "mx-auto": "margin-left:auto;margin-right:auto",
    "w-full": "width:100%",
    "min-w-0": "min-width:0",
    "min-h-screen": "min-height:100vh",
    "font-mono": "font-family:var(--font-mono)",
    "font-normal": "font-weight:400",
    "font-medium": "font-weight:500",
    "font-semibold": "font-weight:600",
    "font-bold": "font-weight:700",
    "uppercase": "text-transform:uppercase",
    "capitalize": "text-transform:capitalize",
    "tracking-wider": "letter-spacing:0.05em",
    "tracking-widest": "letter-spacing:0.1em",
    "text-left": "text-align:left",
    "text-center": "text-align:center",
    "text-right": "text-align:right",
    "truncate": "overflow:hidden;text-overflow:ellipsis;white-space:nowrap",
    "break-all": "word-break:break-all",
    "break-words": "overflow-wrap:break-word",
    "whitespace-pre-wrap": "white-space:pre-wrap",
    "rounded": "border-radius:var(--radius-sm)",
    "rounded-lg": "border-radius:var(--radius-md)",
    "rounded-xl": "border-radius:var(--radius-lg)",
    "border": "border-width:1px;border-style:solid;border-color:var(--color-border)",
    "border-2": "border-width:2px;border-style:solid;border-color:var(--color-border)",
    "border-b": "border-bottom-width:1px;border-bottom-style:solid;border-bottom-color:var(--color-border)",
    "cursor-pointer": "cursor:pointer",
    "transition": "transition:all .15s ease",
    "transition-all": "transition:all .15s ease",
    "transition-colors": "transition:color .15s ease,background-color .15s ease,border-color .15s ease",
    "animate-pulse": "animation:lx-pulse 2s cubic-bezier(.4,0,.6,1) infinite",
    "outline-none": "outline:2px solid transparent;outline-offset:2px",
    "sr-only": (
        "position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;"
        "clip:rect(0,0,0,0);white-space:nowrap;border-width:0"
    ),
    "col-span-2": "grid-column:span 2/span 2",
}

PSEUDO = {"hover": ":hover", "focus": ":focus"}


def _hex_to_rgba(hex_color: str, alpha_pct: str | None) -> str:
    if alpha_pct is None:
        return hex_color
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) for i in (0, 2, 4))
    return f"rgba({r},{g},{b},{int(alpha_pct) / 100:g})"


def _color(value: str) -> str | None:
    """Resolve 'red-400', 'white/5', '[var(--x)]', '[var(--x)]/40' to a CSS color."""
    m = re.fullmatch(r"\[var\((--[a-z0-9-]+)\)\](?:/(\d+))?", value)
    if m:
        var, alpha = m.groups()
        if alpha is None:
            return f"var({var})"
        return f"color-mix(in srgb,var({var}) {alpha}%,transparent)"
    m = re.fullmatch(r"([a-z]+)(?:-(\d{3}))?(?:/(\d+))?", value)
    if not m:
        return None
    name, shade, alpha = m.groups()
    if shade is None:
        base = NAMED.get(name)
    else:
        base = COLORS.get(name, {}).get(shade)
    return _hex_to_rgba(base, alpha) if base else None


def _declaration(util: str) -> str | None:
    if util in STATIC:
        return STATIC[util]
    m = re.fullmatch(r"(p|px|py|pt|pb|m|mx|my|mt|mb|ml|mr)-([\d.]+)", util)
    if m and m.group(2) in SPACING:
        v = SPACING[m.group(2)]
        props = {
            "p": ["padding"],
            "px": ["padding-left", "padding-right"],
            "py": ["padding-top", "padding-bottom"],
            "pt": ["padding-top"],
            "pb": ["padding-bottom"],
            "m": ["margin"],
            "mx": ["margin-left", "margin-right"],
            "my": ["margin-top", "margin-bottom"],
            "mt": ["margin-top"],
            "mb": ["margin-bottom"],
            "ml": ["margin-left"],
            "mr": ["margin-right"],
        }[m.group(1)]
        return ";".join(f"{p}:{v}" for p in props)
    m = re.fullmatch(r"gap-([\d.]+)", util)
    if m and m.group(1) in SPACING:
        return f"gap:{SPACING[m.group(1)]}"
    m = re.fullmatch(r"(w|h)-([\d.]+)", util)
    if m and m.group(2) in SPACING:
        return f"{'width' if m.group(1) == 'w' else 'height'}:{SPACING[m.group(2)]}"
    m = re.fullmatch(r"max-h-(\d+)", util)
    if m:
        return f"max-height:{int(m.group(1)) * 0.25}rem"
    m = re.fullmatch(r"max-w-(\w+)", util)
    if m and m.group(1) in MAX_W:
        return f"max-width:{MAX_W[m.group(1)]}"
    m = re.fullmatch(r"grid-cols-(\d+)", util)
    if m:
        return f"grid-template-columns:repeat({m.group(1)},minmax(0,1fr))"
    m = re.fullmatch(r"text-(xs|sm|base|lg|xl|2xl|3xl)", util)
    if m:
        size, line = FONT_SIZES[m.group(1)]
        return f"font-size:{size};line-height:{line}"
    m = re.fullmatch(r"(bg|text|border|placeholder|divide)-(.+)", util)
    if m:
        color = _color(m.group(2))
        if color is None:
            return None
        return {
            "bg": f"background-color:{color}",
            "text": f"color:{color}",
            "border": f"border-color:{color}",
            "placeholder": f"color:{color}",
            "divide": f"border-color:{color}",
        }[m.group(1)]
    return None


def _escape(cls: str) -> str:
    return re.sub(
        r"([:/.\[\]()\-%])", lambda m: "\\" + m.group(1) if m.group(1) != "-" else "-", cls
    )


def _rule(cls: str) -> tuple[str | None, str] | None:
    """Return (media query or None, css rule) for one class token."""
    media = None
    parts = cls.split(":")
    variant = None
    util = parts[-1]
    for prefix in parts[:-1]:
        if prefix in BREAKPOINTS:
            media = BREAKPOINTS[prefix]
        elif prefix in PSEUDO:
            variant = prefix
        else:
            return None

    m = re.fullmatch(r"space-(x|y)-([\d.]+)", util)
    if m and m.group(2) in SPACING:
        side = "left" if m.group(1) == "x" else "top"
        sel = f".{_escape(cls)}>:not([hidden])~:not([hidden])"
        return media, f"{sel}{{margin-{side}:{SPACING[m.group(2)]}}}"
    if util.startswith("divide-y"):
        if util == "divide-y":
            sel = f".{_escape(cls)}>:not([hidden])~:not([hidden])"
            return media, f"{sel}{{border-top:1px solid var(--color-border)}}"
        decl = _declaration(util)
        if decl:
            return media, f".{_escape(cls)}>:not([hidden])~:not([hidden]){{{decl}}}"
        return None

    decl = _declaration(util)
    if decl is None:
        return None
    sel = f".{_escape(cls)}"
    if util.startswith("placeholder-"):
        sel += "::placeholder"
    if variant:
        sel += PSEUDO[variant]
    return media, f"{sel}{{{decl}}}"


def collect_classes() -> list[str]:
    token = re.compile(r"[A-Za-z0-9:\[\]()\-./_%]+")
    found: set[str] = set()
    for src in SOURCES:
        text = src.read_text(encoding="utf-8")
        for chunk in re.findall(r"class(?:Name)?\s*=\s*[\"']([^\"']*)[\"']", text):
            found.update(token.findall(chunk))
        for chunk in re.findall(r"classList\.\w+\('([^']*)'", text):
            found.update(token.findall(chunk))
        # Classes emitted from Jinja conditionals, e.g. {% if x %}bg-red-900/40 text-red-400
        for chunk in re.findall(r"%\}([^<{\"]*)", text):
            found.update(token.findall(chunk))
    return sorted(found)


def build() -> str:
    plain: list[str] = []
    by_media: dict[str, list[str]] = {}
    for cls in collect_classes():
        result = _rule(cls)
        if result is None:
            continue
        media, rule = result
        (by_media.setdefault(media, []) if media else plain).append(rule)
    out = [
        "/* Generated by scripts/build_utilities_css.py — do not edit by hand. */",
        "@keyframes lx-pulse{0%,100%{opacity:1}50%{opacity:.5}}",
        *plain,
    ]
    for bp in ("sm", "md", "lg"):
        width = BREAKPOINTS[bp]
        if by_media.get(width):
            out.append(f"@media (min-width:{width}){{" + "".join(by_media[width]) + "}")
    return "\n".join(out) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--check", action="store_true", help="fail if the stylesheet is stale")
    args = parser.parse_args()
    css = build()
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current != css:
            print(f"{OUTPUT.relative_to(ROOT)} is out of date; run scripts/build_utilities_css.py")
            return 1
        return 0
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(css, encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)} ({css.count(chr(10))} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
