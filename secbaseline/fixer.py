# -*- coding: utf-8 -*-
"""可选的安全加固模块（--fix）。

原则：
1. 只修复"确认无副作用"的白名单项，SSH 配置等高危操作一律给出建议、不自动改；
2. 修改前先把原文件备份到备份目录；
3. 仅在真实模式下且以 root 运行时才生效。
"""
import os
import shutil
from datetime import datetime

BACKUP_ROOT = "/var/backups/secbaseline"

# 各检查项对应的加固动作
FIX_FILES = {
    # 两个口令哈希文件权限收敛为 600
    "SEC-FILE-02": [("/etc/shadow", 0o600)],
    "SEC-FILE-03": [("/etc/gshadow", 0o600)],
}

APPENDS = {
    "SEC-FILE-07": ("/etc/profile", "\n# secbaseline: 默认 umask 收紧\numask 027\n"),
    "SEC-HRD-02": ("/etc/security/limits.conf", "\n# secbaseline: 禁用核心转储\n* hard core 0\n"),
}

# /etc/sysctl.d 加固参数（与检查项一一对应）
SYSCTL_PARAMS = {
    "SEC-NET-02": "net.ipv4.conf.all.accept_redirects = 0",
    "SEC-NET-03": "net.ipv4.conf.all.send_redirects = 0",
    "SEC-NET-04": "net.ipv4.conf.all.accept_source_route = 0",
    "SEC-NET-05": "net.ipv4.icmp_echo_ignore_broadcasts = 1",
    "SEC-NET-06": "net.ipv4.tcp_syncookies = 1",
    "SEC-NET-07": "net.ipv4.conf.all.log_martians = 1",
}


def _backup(path, backup_dir):
    """把将要修改的文件备份到 backup_dir，返回备份文件路径。"""
    os.makedirs(backup_dir, exist_ok=True)
    target = os.path.join(backup_dir, path.strip("/").replace("/", "__"))
    if os.path.exists(path) and not os.path.exists(target):
        shutil.copy2(path, target)
    return target


def apply_fixes(results, log):
    """对可修复项执行加固；log 是用于输出动作的函数。返回修复数量。"""
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        log("[跳过] --fix 仅支持在 Linux 主机上以 root 运行")
        return 0
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_dir = os.path.join(BACKUP_ROOT, timestamp)
    fixed = 0
    failed_ids = {r.check_id for r in results if r.status == "fail"}

    # 1) 文件权限类
    for cid, jobs in FIX_FILES.items():
        if cid not in failed_ids:
            continue
        for path, mode in jobs:
            _backup(path, backup_dir)
            os.chmod(path, mode)
            log(f"[修复] {cid}: chmod {format(mode, 'o')} {path}（已备份）")
            fixed += 1

    # 2) 追加配置类
    for cid, (path, snippet) in APPENDS.items():
        if cid not in failed_ids:
            continue
        _backup(path, backup_dir)
        with open(path, "a", encoding="utf-8") as f:
            f.write(snippet)
        log(f"[修复] {cid}: 已向 {path} 追加加固配置（已备份）")
        fixed += 1

    # 3) 内核参数类：统一写入 sysctl.d 后加载
    sysctl_lines = [SYSCTL_PARAMS[cid] for cid in SYSCTL_PARAMS if cid in failed_ids]
    if sysctl_lines:
        conf = "/etc/sysctl.d/99-secbaseline.conf"
        _backup(conf, backup_dir)
        with open(conf, "a", encoding="utf-8") as f:
            f.write("\n# secbaseline 安全基线加固\n" + "\n".join(sysctl_lines) + "\n")
        from . import commands
        rc, out = commands.run("sysctl_apply")
        log(f"[修复] 已写入 {conf} 并加载内核参数（sysctl --system rc={rc}）")
        fixed += 1

    if not fixed:
        log("没有可自动修复的不通过项（其余项请按报告建议手工处理）")
    else:
        log(f"共修复 {fixed} 项，原文件备份于 {backup_dir}")
    return fixed
