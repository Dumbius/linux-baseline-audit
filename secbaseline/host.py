# -*- coding: utf-8 -*-
"""数据访问层：所有检查项统一通过 HostView 读文件 / 取文件属性 / 按名调用命令。

真实模式直接访问本机；演示模式（--demo）读取 samples/ 目录下的静态
快照，因此在没有 Linux 环境、没有 root 权限、甚至在 Windows 上也能
完整跑出报告，方便生成 README 截图与回归测试。

安全约定：
- 本模块不提供"执行任意命令"的能力，shell 命令一律通过
  secbaseline/commands.py 的注册表按名称调用（字面量参数列表）；
- 文件属性用 Python 原生 os.stat 获取，不再依赖 stat 命令。
"""
import json
import os
import stat as stat_mod
from pathlib import Path

from . import commands

ROOT = Path(__file__).resolve().parent.parent


class HostView:
    """检查项唯一的系统访问入口。"""

    def __init__(self, demo=False, sample_dir=None):
        self.demo = demo
        self.sample_dir = Path(sample_dir) if sample_dir else ROOT / "samples"
        self._cmd_map = None
        self._file_map = None

    # ---------- 文件内容 ----------
    def read_file(self, path):
        """读取文本文件，不存在或无权限时返回 None。"""
        path = str(path)
        if self.demo:
            target = self.sample_dir / path.lstrip("/")
            if target.is_file():
                return target.read_text(encoding="utf-8", errors="replace")
            return None
        try:
            return Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def exists(self, path):
        path = str(path)
        if self.demo:
            return (self.sample_dir / path.lstrip("/")).exists()
        return Path(path).exists()

    # ---------- 文件属性 ----------
    def _demo_file_map(self):
        if self._file_map is None:
            f = self.sample_dir / "_files.json"
            self._file_map = json.loads(f.read_text(encoding="utf-8")) if f.is_file() else {}
        return self._file_map

    def stat_info(self, path):
        """获取文件属主/权限，返回 {'mode','owner','group'} 或 None。

        mode 为八进制字符串（如 '644'）。真实模式用原生 os.stat；
        demo 模式从 samples/_files.json 回放。
        """
        path = str(path)
        if self.demo:
            return self._demo_file_map().get(path)
        try:
            st = os.stat(path)
        except OSError:
            return None
        mode = format(stat_mod.S_IMODE(st.st_mode), "03o")
        try:
            import pwd  # 仅 Linux/Unix 提供
            import grp
            owner = pwd.getpwuid(st.st_uid).pw_name
            group = grp.getgrgid(st.st_gid).gr_name
        except ImportError:
            owner, group = str(st.st_uid), str(st.st_gid)
        return {"mode": mode, "owner": owner, "group": group}

    # ---------- 内核参数 ----------
    def sysctl(self, key):
        """读取 /proc/sys 下的内核参数（键如 net.ipv4.ip_forward），返回字符串或 None。"""
        return self.read_file("/proc/sys/" + key.replace(".", "/"))

    # ---------- 命令 ----------
    def run_command(self, name):
        """按名称执行 commands.py 注册表中预定义的命令，返回 (rc, stdout)。

        demo 模式从 samples/_commands.json 按命令名回放 (rc, stdout)，
        未收录的名称返回 (127, "") 表示不可用。
        """
        if self.demo:
            if self._cmd_map is None:
                f = self.sample_dir / "_commands.json"
                self._cmd_map = json.loads(f.read_text(encoding="utf-8")) if f.is_file() else {}
            hit = self._cmd_map.get(name, (127, ""))
            if isinstance(hit, str):      # 兼容只写了 stdout 的条目
                hit = (0, hit)
            return tuple(hit)
        return commands.run(name)

    def service_is(self, cmd_name, state="active"):
        """判断某个 *_active 命令对应的服务是否处于指定状态。"""
        rc, out = self.run_command(cmd_name)
        return rc == 0 and out.strip() == state
