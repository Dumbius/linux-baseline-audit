# -*- coding: utf-8 -*-
"""评分统计与 HTML/JSON 报告生成（单文件 HTML，无外部依赖，可离线打开）。"""
import html
import json
from collections import Counter
from datetime import datetime

from .models import PASS, FAIL, WARN, UNKNOWN, SEVERITY_LABEL, STATUS_LABEL

STATUS_COLOR = {PASS: "#16a34a", FAIL: "#dc2626", WARN: "#d97706", UNKNOWN: "#6b7280"}
GRADE_COLOR = {"A": "#16a34a", "B": "#65a30d", "C": "#d97706", "D": "#dc2626"}

_CSS = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: "Microsoft YaHei", "PingFang SC", sans-serif; background: #f1f5f9; color: #0f172a; }
.wrap { max-width: 1080px; margin: 24px auto; padding: 0 16px; }
.card { background: #fff; border-radius: 12px; box-shadow: 0 1px 4px rgba(15,23,42,.08); padding: 24px; margin-bottom: 20px; }
h1 { font-size: 22px; margin-bottom: 4px; }
h2 { font-size: 17px; margin-bottom: 12px; border-left: 4px solid #2563eb; padding-left: 10px; }
.meta { color: #64748b; font-size: 13px; margin-bottom: 16px; }
.head { display: flex; align-items: center; gap: 28px; flex-wrap: wrap; }
.chips { display: flex; gap: 10px; flex-wrap: wrap; }
.chip { padding: 6px 14px; border-radius: 999px; color: #fff; font-size: 13px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th { background: #f8fafc; text-align: left; padding: 8px 10px; border-bottom: 2px solid #e2e8f0; white-space: nowrap; }
td { padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
tr:hover td { background: #f8fafc; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 999px; color: #fff; font-size: 12px; }
.id { color: #64748b; font-family: Consolas, monospace; white-space: nowrap; }
.detail { font-family: Consolas, monospace; font-size: 12px; color: #334155; word-break: break-all; }
.advice { color: #475569; }
footer { color: #94a3b8; font-size: 12px; text-align: center; padding: 12px 0 28px; }
"""


def status_counts(results):
    """返回各状态的检查项数量 Counter。"""
    return Counter(r.status for r in results)


def score_ring_svg(score, grade):
    """纯 SVG 的评分圆环，无任何外部 JS/图表库。"""
    color = GRADE_COLOR[grade]
    circumference = 2 * 3.14159265 * 52
    dash = circumference * score / 100
    return f"""
    <svg width="130" height="130" viewBox="0 0 130 130" role="img" aria-label="安全评分">
      <circle cx="65" cy="65" r="52" fill="none" stroke="#e2e8f0" stroke-width="12"/>
      <circle cx="65" cy="65" r="52" fill="none" stroke="{color}" stroke-width="12"
              stroke-dasharray="{dash:.1f} {circumference:.1f}" stroke-linecap="round"
              transform="rotate(-90 65 65)"/>
      <text x="65" y="62" text-anchor="middle" font-size="30" font-weight="bold" fill="{color}">{score}</text>
      <text x="65" y="86" text-anchor="middle" font-size="14" fill="#64748b">等级 {grade}</text>
    </svg>"""


def _row(r):
    color = STATUS_COLOR[r.status]
    return f"""
    <tr>
      <td><span class="badge" style="background:{color}">{STATUS_LABEL[r.status]}</span></td>
      <td class="id">{html.escape(r.check_id)}</td>
      <td>{html.escape(r.name)}<br><span class="id">{SEVERITY_LABEL[r.severity]}</span></td>
      <td class="detail">{html.escape(r.detail or '-')}</td>
      <td class="advice">{html.escape(r.advice or '-')}</td>
    </tr>"""


def render_html(results, meta, score, grade):
    """渲染完整 HTML 报告字符串。"""
    counts = status_counts(results)
    chips = "".join(
        f'<span class="chip" style="background:{STATUS_COLOR[s]}">'
        f"{STATUS_LABEL[s]} {counts.get(s, 0)}</span>"
        for s in (PASS, FAIL, WARN, UNKNOWN) if counts.get(s)
    )
    # 按分组输出表格
    sections = []
    groups = []
    for r in results:
        if r.group not in groups:
            groups.append(r.group)
    for group in groups:
        rows = "".join(_row(r) for r in results if r.group == group)
        sections.append(
            f'<div class="card"><h2>{html.escape(group)}</h2>'
            f'<table><tr><th style="width:88px">状态</th><th style="width:110px">编号</th>'
            f"<th>检查项</th><th style=\"width:30%\">现状</th><th style=\"width:30%\">修复建议</th></tr>"
            f"{rows}</table></div>"
        )
    meta_line = " · ".join(f"{k} {v}" for k, v in meta.items())
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Linux 安全基线巡检报告</title>
<style>{_CSS}</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="head">
      <div>
        <h1>Linux 安全基线巡检报告</h1>
        <div class="meta">{html.escape(meta_line)}</div>
        <div class="chips">{chips}</div>
      </div>
      {score_ring_svg(score, grade)}
    </div>
  </div>
  {''.join(sections)}
  <footer>secbaseline · 参考 CIS Benchmark 与等保 2.0 主机安全要求 · 报告生成于 {html.escape(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}</footer>
</div>
</body>
</html>"""


def render_json(results, meta, score, grade):
    """渲染 JSON 结果（便于接入自动化平台 / CI 门禁）。"""
    return json.dumps(
        {
            "meta": meta,
            "score": score,
            "grade": grade,
            "summary": {STATUS_LABEL[s]: status_counts(results).get(s, 0)
                        for s in (PASS, FAIL, WARN, UNKNOWN)},
            "checks": [r.__dict__ for r in results],
        },
        ensure_ascii=False, indent=2,
    )
