# -*- coding: utf-8 -*-
"""支持 `python -m secbaseline` 方式运行。"""
import sys

from .main import main

if __name__ == "__main__":
    sys.exit(main())
