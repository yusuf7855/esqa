"""Human readable HTML and PDF reports (Turkish)."""

from __future__ import annotations

import html
import math
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

from .. import __version__
from ..gate import GateResult
from ..knowledge import cwe_group, cwe_name
from ..models import Finding, RunResult, Severity

_TEMPLATES = Path(__file__).resolve().parent / "templates"

SEV_TR = {"critical": "Kritik", "high": "Yüksek", "medium": "Orta", "low": "Düşük", "info": "Bilgi"}
SEV_COLOR = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb", "info": "#64748b"}
CAT_TR = {"quality": "Kod Kalitesi", "security": "Güvenlik", "architecture": "Mimari", "memory": "Bellek / Performans"}
STATUS_TR = {
    "compliant": "Uyumlu (otomatik kontroller)", "partial": "Kısmi / inceleme bekliyor", "non_compliant": "Uyumsuz",
    "not_evaluated": "Değerlendirilmedi", "pass": "Geçti", "fail": "Kaldı", "warning": "Uyarı", "manual": "Manuel inceleme",
    "not_applicable": "Uygulanamaz", "violated": "İhlal", "deviated": "Sapma kaydı", "disapplied": "Uygulanmıyor (GRP)", "ok": "Uygun", "overflow": "TAŞMA",
    "low-margin": "Düşük pay", "unbounded": "Sınırsız", "unknown": "Bilinmiyor",
}
STATUS_COLOR = {
    "compliant": "#15803d", "pass": "#15803d", "ok": "#15803d", "partial": "#ca8a04", "warning": "#ca8a04",
    "manual": "#6366f1", "non_compliant": "#b91c1c", "fail": "#b91c1c", "violated": "#b91c1c", "overflow": "#b91c1c",
    "not_evaluated": "#64748b", "not_applicable": "#64748b", "deviated": "#0891b2", "disapplied": "#64748b", "low-margin": "#ea580c",
    "unbounded": "#ea580c", "unknown": "#64748b",
}


def _bar(value: float, maximum: float, color: str = "#2563eb", width: int = 160, height: int = 10) -> Markup:
    frac = 0.0 if maximum <= 0 else max(0.0, min(1.0, value / maximum))
    return Markup(
        f'<svg width="{width}" height="{height}" class="bar"><rect width="{width}" height="{height}" rx="3" fill="#e5e7eb"/>'
        f'<rect width="{frac * width:.1f}" height="{height}" rx="3" fill="{color}"/></svg>')


def _donut(pct: float | None, color: str, size: int = 88, label: str = "") -> Markup:
    if pct is None:
        return Markup(f'<div class="donut-na">{html.escape(label)}<br>veri yok</div>')
    r = size / 2 - 7
    c = 2 * math.pi * r
    frac = max(0.0, min(1.0, pct / 100.0))
    return Markup(
        f'<svg width="{size}" height="{size}" viewBox="0 0 {size} {size}">'
        f'<circle cx="{size / 2}" cy="{size / 2}" r="{r}" fill="none" stroke="#e5e7eb" stroke-width="10"/>'
        f'<circle cx="{size / 2}" cy="{size / 2}" r="{r}" fill="none" stroke="{color}" stroke-width="10" '
        f'stroke-dasharray="{frac * c:.1f} {c:.1f}" transform="rotate(-90 {size / 2} {size / 2})"/>'
        f'<text x="50%" y="52%" text-anchor="middle" dominant-baseline="middle" font-size="15" font-weight="700" '
        f'fill="#111827">%{pct:.1f}</text></svg>')


def _stacked(counts: dict[str, int], width: int = 520, height: int = 16) -> Markup:
    total = sum(counts.values()) or 1
    x = 0.0
    parts = []
    for sev in ("critical", "high", "medium", "low", "info"):
        n = counts.get(sev, 0)
        if not n:
            continue
        w = width * n / total
        parts.append(f'<rect x="{x:.1f}" width="{w:.1f}" height="{height}" fill="{SEV_COLOR[sev]}"><title>{SEV_TR[sev]}: {n}</title></rect>')
        x += w
    return Markup(f'<svg width="100%" height="{height}" viewBox="0 0 {width} {height}" preserveAspectRatio="none" '
                  f'class="stacked"><rect width="{width}" height="{height}" fill="#e5e7eb"/>{"".join(parts)}</svg>')


def _score_color(score: float | None) -> str:
    if score is None:
        return "#64748b"
    return "#15803d" if score >= 80 else "#65a30d" if score >= 70 else "#ca8a04" if score >= 60 else "#ea580c" if score >= 40 else "#b91c1c"


def _snippet(f: Finding) -> Markup:
    if not f.snippet:
        return Markup("")
    start = int(f.extra.get("snippet_start", max(1, f.location.line - 2)))
    rows = []
    for i, line in enumerate(f.snippet.splitlines()):
        no = start + i
        cls = ' class="hl"' if no == f.location.line else ""
        rows.append(f'<tr{cls}><td class="ln">{no}</td><td><code>{html.escape(line.expandtabs(4))}</code></td></tr>')
    return Markup('<table class="snippet">' + "".join(rows) + "</table>")


def _fmt_bytes(n: int | float | None) -> str:
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KiB", "MiB"):
        if abs(n) < 1024 or unit == "MiB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024
    return f"{n:.1f} MiB"


def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(str(_TEMPLATES)), autoescape=select_autoescape(["html", "j2"]),
                      trim_blocks=True, lstrip_blocks=True)
    env.globals.update(bar=_bar, donut=_donut, stacked=_stacked, snippet=_snippet, score_color=_score_color,
                       fmt_bytes=_fmt_bytes, SEV_TR=SEV_TR, SEV_COLOR=SEV_COLOR, CAT_TR=CAT_TR, STATUS_TR=STATUS_TR,
                       STATUS_COLOR=STATUS_COLOR, cwe_name=cwe_name)
    return env


def report_context(run: RunResult, gate: GateResult | None, detail_limit: int = 200, baseline_label: str | None = None) -> dict:
    act = run.active_findings()
    m = run.metrics
    by_cwe_group: dict[str, int] = {}
    for f in act:
        if f.category.value != "security":
            continue
        grp = cwe_group(f.cwe[0]) if f.cwe else "Diğer"
        by_cwe_group[grp] = by_cwe_group.get(grp, 0) + 1
    top_ccn = sorted((m.get("complexity") or {}).get("functions", []), key=lambda x: -x["ccn"])[:12]
    stack_rows = [r for r in (m.get("stack") or {}).get("functions", []) if not r.get("third_party")]
    stack_rows = sorted(stack_rows, key=lambda r: -r["worst_case"])[:12]
    detail = sorted(act, key=lambda f: (-f.severity.rank, f.location.file, f.location.line))
    detail = [f for f in detail if f.severity.rank >= Severity.MEDIUM.rank][:detail_limit]
    misra_rules = sorted(((r, n) for r, n in ((m.get("cppcheck") or {}).get("misra_by_rule") or {}).items()),
                         key=lambda kv: -kv[1])[:15]
    return {
        "run": run, "gate": gate, "s": run.summary, "m": m, "active": act, "detail": detail,
        "detail_truncated": len([f for f in act if f.severity.rank >= Severity.MEDIUM.rank]) > len(detail),
        "by_cwe_group": sorted(by_cwe_group.items(), key=lambda kv: -kv[1]), "top_ccn": top_ccn,
        "stack_rows": stack_rows, "misra_rules": misra_rules, "generated": datetime.now().strftime("%d.%m.%Y %H:%M"),
        "version": __version__, "baseline_label": baseline_label,
        "suppressed": [f for f in run.findings if f.suppressed and not f.third_party],
        "dismissed": [f for f in run.findings if f.triage.is_dismissed and not f.suppressed and not f.third_party],
    }


def render_html(run: RunResult, gate: GateResult | None = None, *, for_pdf: bool = False, detail_limit: int = 200) -> str:
    ctx = report_context(run, gate, detail_limit)
    ctx["for_pdf"] = for_pdf
    return _env().get_template("report.html.j2").render(**ctx)


def render_pdf(run: RunResult, gate: GateResult | None = None, detail_limit: int = 150) -> bytes:
    try:
        from weasyprint import HTML
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuntimeError("PDF çıktısı için 'weasyprint' paketi gerekli: pip install 'esqa[pdf]'") from exc
    doc = render_html(run, gate, for_pdf=True, detail_limit=detail_limit)
    return HTML(string=doc, base_url=str(_TEMPLATES), url_fetcher=_offline_url_fetcher()).write_pdf()


def _offline_url_fetcher():
    """A WeasyPrint URL fetcher that loads nothing but ``data:`` URIs.

    The report template is self-contained (inline CSS and SVG). Its text comes from the
    analysed repository (file names, tool messages, code excerpts) and is escaped, but the
    renderer must not open files or network connections even if markup slipped through:
    on a report server that would read local files into the PDF or reach internal hosts,
    and on an air-gapped runner every fetch waits for its connection to time out.
    """
    try:
        from weasyprint.urls import URLFetcher  # weasyprint >= 70
    except ImportError:  # pragma: no cover - weasyprint 60-69: plain function fetchers
        from weasyprint import default_url_fetcher

        def fetch(url, *args, **kwargs):
            if not url.startswith("data:"):
                raise ValueError(f"external resource blocked in report: {url[:80]}")
            return default_url_fetcher(url, *args, **kwargs)

        return fetch
    return URLFetcher(allowed_protocols={"data"})
