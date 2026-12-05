"""Plotly interactive visualizations styled with the MITM Sentinel dark navy & cyan theme."""

from __future__ import annotations

from typing import Any, Dict, List

import pandas as pd
import plotly.graph_objects as go

import config

_FONT_FAMILY = "Inter, Segoe UI, system-ui, sans-serif"


def _apply_dark_layout(fig: go.Figure, height: int = 300, title: str = "") -> go.Figure:
    fig.update_layout(
        title={"text": title, "font": {"size": 15, "color": config.THEME["text_primary"], "family": _FONT_FAMILY}},
        height=height,
        margin=dict(l=20, r=20, t=44 if title else 18, b=20),
        paper_bgcolor="rgba(16, 30, 61, 0.0)",
        plot_bgcolor="rgba(11, 22, 48, 0.55)",
        font={"color": config.THEME["text_primary"], "family": _FONT_FAMILY},
        legend={"bgcolor": "rgba(0,0,0,0)", "font": {"color": config.THEME["text_secondary"]}},
    )
    return fig


def build_risk_gauge(score: int, posture: str) -> go.Figure:
    """Create a 0-100 risk posture gauge chart."""
    bar_color = config.THEME["status_normal"]
    if posture == config.SEVERITY_HIGH_RISK:
        bar_color = config.THEME["status_high_risk"]
    elif posture == config.SEVERITY_SUSPICIOUS:
        bar_color = config.THEME["status_suspicious"]

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": " / 100", "font": {"size": 28, "color": config.THEME["text_primary"]}},
            title={"text": f"Posture: {posture}", "font": {"size": 14, "color": config.THEME["accent_cyan"]}},
            gauge={
                "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": config.THEME["text_secondary"]},
                "bar": {"color": bar_color, "thickness": 0.32},
                "bgcolor": config.THEME["bg_secondary"],
                "borderwidth": 1,
                "bordercolor": config.THEME["border"],
                "steps": [
                    {"range": [0, config.RISK_THRESHOLD_SUSPICIOUS], "color": "rgba(16, 185, 129, 0.18)"},
                    {
                        "range": [config.RISK_THRESHOLD_SUSPICIOUS, config.RISK_THRESHOLD_HIGH_RISK],
                        "color": "rgba(245, 158, 11, 0.20)",
                    },
                    {"range": [config.RISK_THRESHOLD_HIGH_RISK, 100], "color": "rgba(239, 68, 68, 0.22)"},
                ],
                "threshold": {
                    "line": {"color": config.THEME["accent_cyan"], "width": 3},
                    "thickness": 0.75,
                    "value": score,
                },
            },
        )
    )
    return _apply_dark_layout(fig, height=270)


def build_severity_donut(summary: Dict[str, Any]) -> go.Figure:
    """Create a donut chart breaking down Normal, Suspicious, and High Risk counts."""
    labels = [config.SEVERITY_NORMAL, config.SEVERITY_SUSPICIOUS, config.SEVERITY_HIGH_RISK]
    values = [
        summary.get("normal", 0),
        summary.get("suspicious", 0),
        summary.get("high_risk", 0),
    ]
    colors = [
        config.THEME["status_normal"],
        config.THEME["status_suspicious"],
        config.THEME["status_high_risk"],
    ]

    if sum(values) == 0:
        labels = ["No Events Logged"]
        values = [1]
        colors = [config.THEME["border"]]

    fig = go.Figure(
        data=[
            go.Pie(
                labels=labels,
                values=values,
                hole=0.58,
                marker={"colors": colors, "line": {"color": config.THEME["bg_primary"], "width": 2}},
                textinfo="label+value",
                textfont={"color": config.THEME["text_primary"], "size": 12},
            )
        ]
    )
    return _apply_dark_layout(fig, height=290, title="Events by Severity")


def build_module_bar_chart(summary: Dict[str, Any]) -> go.Figure:
    """Create a bar chart showing event counts across detection modules."""
    by_type = summary.get("by_type", {})
    categories = ["ARP", "GATEWAY", "DNS", "TLS", "CORRELATION"]
    counts = [by_type.get(c, 0) for c in categories]

    fig = go.Figure(
        data=[
            go.Bar(
                x=categories,
                y=counts,
                marker_color=[
                    config.THEME["accent_cyan"],
                    config.THEME["accent_blue"],
                    config.THEME["accent_teal"],
                    "#818CF8",
                    config.THEME["status_high_risk"],
                ],
                text=counts,
                textposition="auto",
            )
        ]
    )
    fig.update_xaxes(showgrid=False, color=config.THEME["text_secondary"])
    fig.update_yaxes(showgrid=True, gridcolor="rgba(30, 58, 95, 0.5)", color=config.THEME["text_secondary"], dtick=1)
    return _apply_dark_layout(fig, height=290, title="Events by Detection Module")


def build_risk_timeline(events: List[Dict[str, Any]]) -> go.Figure:
    """Plot risk score timeline distinguishing REAL vs SIMULATED observations."""
    if not events:
        fig = go.Figure()
        fig.add_annotation(
            text="No events recorded yet. Run an OS ARP scan, TLS check, or Demo Simulation.",
            xref="paper",
            yref="paper",
            x=0.5,
            y=0.5,
            showarrow=False,
            font={"color": config.THEME["text_secondary"], "size": 13},
        )
        return _apply_dark_layout(fig, height=280, title="Security Risk Score Timeline")

    df = pd.DataFrame(events)
    df = df.iloc[::-1].reset_index(drop=True)  # chronological order

    severity_color_map = {
        config.SEVERITY_NORMAL: config.THEME["status_normal"],
        config.SEVERITY_SUSPICIOUS: config.THEME["status_suspicious"],
        config.SEVERITY_HIGH_RISK: config.THEME["status_high_risk"],
    }

    fig = go.Figure()
    for mode, symbol, dash in [
        (config.SOURCE_REAL, "circle", "solid"),
        (config.SOURCE_SIMULATED, "diamond", "dot"),
    ]:
        sub = df[df["source_mode"] == mode]
        if sub.empty:
            continue
        fig.add_trace(
            go.Scatter(
                x=sub["timestamp"],
                y=sub["risk_score"],
                mode="lines+markers",
                name=f"{mode} Events",
                line={"color": config.THEME["accent_cyan"] if mode == config.SOURCE_REAL else config.THEME["badge_simulated"], "dash": dash, "width": 2},
                marker={
                    "size": 10,
                    "symbol": symbol,
                    "color": [severity_color_map.get(s, config.THEME["accent_cyan"]) for s in sub["severity"]],
                    "line": {"width": 1.5, "color": config.THEME["bg_primary"]},
                },
                text=[f"[{m}] {t} ({s})" for m, t, s in zip(sub["source_mode"], sub["title"], sub["severity"])],
                hovertemplate="%{text}<br>Score: %{y}/100<br>Time: %{x}<extra></extra>",
            )
        )

    fig.update_xaxes(showgrid=False, color=config.THEME["text_secondary"], tickangle=-20)
    fig.update_yaxes(range=[-5, 108], showgrid=True, gridcolor="rgba(30, 58, 95, 0.5)", title="Risk Score", color=config.THEME["text_secondary"])
    return _apply_dark_layout(fig, height=300, title="Security Risk Score Timeline (REAL vs SIMULATED)")
