# -*- coding: utf-8 -*-
"""secbaseline —— Linux 安全基线巡检工具。

纯 Python 标准库实现，零第三方依赖。
检查逻辑只依赖 HostView 抽象，真实主机与演示样本共用同一套代码。
"""

__version__ = "1.0.0"
__all__ = ["main", "run_all"]
