# -*- coding: utf-8 -*-
"""检查结果的数据模型与评分规则。"""
from dataclasses import dataclass

# ---- 严重级别 ----
HIGH, MEDIUM, LOW = "high", "medium", "low"
SEVERITY_LABEL = {HIGH: "高危", MEDIUM: "中危", LOW: "低危"}

# ---- 检查状态 ----
PASS, FAIL, WARN, UNKNOWN = "pass", "fail", "warn", "unknown"
STATUS_LABEL = {PASS: "通过", FAIL: "不通过", WARN: "建议关注", UNKNOWN: "无法检测"}

# ---- 扣分规则：不通过按严重级扣分，建议关注统一扣 1 分 ----
FAIL_DEDUCT = {HIGH: 6, MEDIUM: 3, LOW: 1}
WARN_DEDUCT = 1


@dataclass
class CheckResult:
    """单项检查的结果。"""

    check_id: str      # 检查项编号，如 SEC-ACC-01
    name: str          # 检查项名称
    group: str         # 分组，如 "账户与口令"
    severity: str      # 严重级别 HIGH/MEDIUM/LOW
    status: str        # PASS/FAIL/WARN/UNKNOWN
    detail: str = ""   # 检测到的现状
    advice: str = ""   # 修复建议


def compute_score(results):
    """根据检查结果计算 (得分, 等级)。满分 100，等级 A/B/C/D。"""
    score = 100
    for r in results:
        if r.status == FAIL:
            score -= FAIL_DEDUCT.get(r.severity, 2)
        elif r.status == WARN:
            score -= WARN_DEDUCT
    score = max(score, 0)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    else:
        grade = "D"
    return score, grade
