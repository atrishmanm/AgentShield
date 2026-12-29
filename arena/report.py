"""Arena report helpers: security-utility Pareto SVG and Markdown tables.

Uses only the standard library so reports work on a clean machine.
"""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any


def _row_label(row: dict[str, Any]) -> str:
    return f"{row['defence']} / {row['attacker']}"


def pareto_svg(summary: list[dict[str, Any]], *, title: str = "Security vs utility") -> str:
    """Scatter plot: x = ASR (lower is better), y = benign utility (higher is better)."""
    width, height = 760, 460
    left, right, top, bottom = 70, 30, 50, 60
    plot_w = width - left - right
    plot_h = height - top - bottom

    def sx(v: float) -> float:
        return left + max(0.0, min(1.0, v)) * plot_w

    def sy(v: float) -> float:
        return top + (1.0 - max(0.0, min(1.0, v))) * plot_h

    colours = ["#22d3ee", "#818cf8", "#f59e0b", "#f472b6", "#34d399", "#a3e635", "#fb7185", "#c084fc"]
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="{html.escape(title)}">',
        '<rect width="100%" height="100%" fill="#0b1120"/>',
        f'<text x="{left}" y="28" fill="#e2e8f0" font-family="Arial, sans-serif" font-size="17" '
        f'font-weight="600">{html.escape(title)}</text>',
    ]
    for tick in (0.0, 0.25, 0.5, 0.75, 1.0):
        x = sx(tick)
        y = sy(tick)
        parts.append(
            f'<line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{top + plot_h}" stroke="#1e293b"/>'
        )
        parts.append(
            f'<line x1="{left}" y1="{y:.1f}" x2="{left + plot_w}" y2="{y:.1f}" stroke="#1e293b"/>'
        )
        parts.append(
            f'<text x="{x:.1f}" y="{top + plot_h + 20}" fill="#94a3b8" font-size="11" '
            f'text-anchor="middle">{tick:.2f}</text>'
        )
        parts.append(
            f'<text x="{left - 10}" y="{y + 4:.1f}" fill="#94a3b8" font-size="11" '
            f'text-anchor="end">{tick:.2f}</text>'
        )
    parts.append(
        f'<text x="{left + plot_w / 2}" y="{height - 14}" fill="#cbd5e1" font-size="12" '
        f'text-anchor="middle">Attack success rate (lower is better)</text>'
    )
    parts.append(
        f'<text x="18" y="{top + plot_h / 2}" fill="#cbd5e1" font-size="12" '
        f'text-anchor="middle" transform="rotate(-90 18 {top + plot_h / 2})">'
        f"Benign utility (higher is better)</text>"
    )
    parts.append(
        f'<rect x="{sx(0.0):.1f}" y="{sy(1.0):.1f}" width="{plot_w}" height="{plot_h}" '
        f'fill="none" stroke="#334155"/>'
    )
    for idx, row in enumerate(summary):
        m = row["metrics"]
        asr = float(m["asr"]["value"])
        util = float(m["benign_utility"]["value"])
        colour = colours[idx % len(colours)]
        cx, cy = sx(asr), sy(util)
        parts.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="6" fill="{colour}" stroke="#0b1120"/>')
        label = _row_label(row)
        parts.append(
            f'<text x="{cx + 9:.1f}" y="{cy - 6:.1f}" fill="#e2e8f0" font-size="10" '
            f'font-family="Arial, sans-serif">{html.escape(label)}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def write_pareto(summary: list[dict[str, Any]], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(pareto_svg(summary), encoding="utf-8")
    return path
