# -*- coding: utf-8 -*-
"""命令行入口。

用法示例：
    python -m secbaseline                    # 真实主机巡检（Linux + root 下结果最完整）
    python -m secbaseline --demo             # 用内置样本快照演示（任何机器可跑）
    python -m secbaseline --html report.html --json report.json
    python -m secbaseline --fix              # 对白名单项执行加固（自动备份）
    python -m secbaseline --list             # 列出全部检查项
"""
import argparse
import socket
import sys
from datetime import datetime
from pathlib import Path

from .checks import CHECKS, run_all
from .fixer import apply_fixes
from .host import HostView
from .models import compute_score, FAIL, WARN, STATUS_LABEL
from .report import render_html, render_json, status_counts


def _setup_stdout():
    """Windows 控制台默认 GBK，打印中文评分符号时统一转 UTF-8。"""
    try:
        if sys.stdout.encoding and sys.stdout.encoding.lower() not in ("utf-8", "utf8"):
            sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass


def build_meta(args):
    mode = "演示样本" if args.demo else "真实主机"
    if args.demo:
        rc, out = HostView(demo=True).run_command("hostname")
        hostname = out.strip() or "demo-host"
    else:
        hostname = socket.gethostname()
    return {
        "主机": hostname,
        "模式": mode,
        "时间": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def print_summary(results, score, grade):
    counts = status_counts(results)
    print("=" * 56)
    print(f"  secbaseline 安全基线巡检  得分 {score}/100  等级 {grade}")
    print(f"  通过 {counts.get('pass', 0)} | 不通过 {counts.get('fail', 0)}"
          f" | 建议关注 {counts.get('warn', 0)} | 无法检测 {counts.get('unknown', 0)}")
    print("=" * 56)
    for r in results:
        if r.status in (FAIL, WARN):
            mark = "[x]" if r.status == FAIL else "[!]"
            print(f"{mark} {r.check_id} {r.name}：{r.detail}")


def main(argv=None):
    _setup_stdout()
    parser = argparse.ArgumentParser(
        prog="secbaseline",
        description="Linux 安全基线巡检工具：46 项检查，输出评分与加固建议",
    )
    parser.add_argument("--demo", action="store_true", help="使用内置样本快照演示（无需 Linux 环境）")
    parser.add_argument("--html", metavar="PATH", help="输出 HTML 报告到指定路径")
    parser.add_argument("--json", metavar="PATH", help="输出 JSON 结果到指定路径")
    parser.add_argument("--fix", action="store_true", help="对白名单安全项执行加固（自动备份，仅真实模式）")
    parser.add_argument("--list", action="store_true", help="仅列出全部检查项")
    args = parser.parse_args(argv)

    if args.list:
        for fn in CHECKS:
            probe = fn.__doc__ or fn.__name__
            print(f"{probe}")
        return 0

    host = HostView(demo=args.demo)
    results = run_all(host)
    score, grade = compute_score(results)
    print_summary(results, score, grade)

    if args.fix:
        apply_fixes(results, log=print)

    meta = build_meta(args)
    if args.html:
        target = Path(args.html)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(render_html(results, meta, score, grade), encoding="utf-8")
        print(f"\nHTML 报告已写入 {args.html}")
    if args.json:
        target = Path(args.json)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(render_json(results, meta, score, grade), encoding="utf-8")
        print(f"JSON 结果已写入 {args.json}")
    if not args.html and not args.json:
        print("\n提示：加 --html report.html 可生成可视化报告；--demo 可在任意机器演示。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
