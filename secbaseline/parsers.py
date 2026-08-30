# -*- coding: utf-8 -*-
"""配置文件解析工具（全部纯函数，便于单元测试）。"""
import re


def parse_keyval(text, lower_key=True):
    """解析 `KEY VALUE` 形式的配置（login.defs、/proc/sys 文件内容等）。

    - 跳过空行与 # 注释
    - 同名键后值覆盖前值
    """
    result = {}
    if not text:
        return result
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = re.split(r"\s+", line, maxsplit=1)
        if len(parts) != 2:
            continue
        key, value = parts[0].strip(), parts[1].strip()
        if lower_key:
            key = key.lower()
        result[key] = value
    return result


def parse_sshd(text):
    """解析 sshd_config。

    键转小写、去掉行内注释、同名键取最后一次出现（与 `sshd -T` 行为一致）；
    Match 块内的缩进行属于条件子配置，这里跳过。
    """
    result = {}
    if not text:
        return result
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if raw[0].isspace():          # Match 块内的缩进行
            continue
        line = raw.split("#", 1)[0].strip()   # 顺手去掉行内注释
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        result[parts[0].lower()] = parts[1].strip()
    return result


def parse_shadow(text):
    """解析 /etc/shadow，返回 [{'name': ..., 'passwd': ...}, ...]。"""
    rows = []
    if not text:
        return rows
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) < 2:
            continue
        rows.append({"name": fields[0], "passwd": fields[1]})
    return rows


def parse_passwd(text):
    """解析 /etc/passwd，返回 [{'name','uid','gid','shell'}, ...]。"""
    rows = []
    if not text:
        return rows
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) < 7:
            continue
        rows.append(
            {"name": fields[0], "uid": fields[2], "gid": fields[3], "shell": fields[6]}
        )
    return rows


def umask_value(text):
    """从 profile 类文件里取最后一次 umask 设置（如 '022'），找不到返回 None。"""
    found = None
    if not text:
        return None
    for line in text.splitlines():
        s = line.split("#", 1)[0].strip()
        if s.lower().startswith("umask"):
            parts = s.split()
            if len(parts) >= 2:
                found = parts[1]
    return found
