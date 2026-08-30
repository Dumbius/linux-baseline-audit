# -*- coding: utf-8 -*-
"""全部安全基线检查项（参考 CIS Benchmark 与等保 2.0 主机安全要求整理）。

新增检查项的方法：写一个返回 CheckResult 的函数，然后加到文件末尾的
CHECKS 列表即可。检查逻辑只依赖 HostView，真实主机与演示样本共用一套代码。
"""
import re

from . import parsers
from .models import (
    CheckResult, HIGH, MEDIUM, LOW,
    PASS, FAIL, WARN, UNKNOWN,
)

# 可登录的 shell 白名单（不在此列的通常为系统账号）
LOGIN_SHELLS = {
    "/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/bash",
    "/usr/bin/sh", "/bin/csh", "/bin/tcsh", "/usr/bin/zsh",
}

# 检查涉及的 PAM 配置文件
PAM_FILES = (
    "/etc/pam.d/system-auth",
    "/etc/pam.d/password-auth",
    "/etc/pam.d/common-auth",
    "/etc/pam.d/common-password",
)


# ---------------- 小工具 ----------------

def _res(cid, name, group, severity, ok, detail="", advice="", warn=False):
    """ok=True 通过；否则根据 warn 决定是 FAIL 还是 WARN。"""
    status = PASS if ok else (WARN if warn else FAIL)
    return CheckResult(cid, name, group, severity, status, detail, advice)


def _unknown(cid, name, group, severity, why):
    return CheckResult(
        cid, name, group, severity, UNKNOWN,
        detail=why, advice="在真实 Linux 主机以 root 运行可获得完整结果",
    )


def _perm_leq(mode_str, max_octal):
    """权限串(如 '644')是否 <= 指定八进制上限。"""
    try:
        return int(mode_str, 8) <= max_octal
    except (ValueError, TypeError):
        return False


def _time_seconds(text):
    """sshd 的时间参数（'60'、'2m'、'1h'）转秒。"""
    m = re.fullmatch(r"(\d+)([smh]?)", str(text).strip(), re.IGNORECASE)
    if not m:
        return None
    n, unit = int(m.group(1)), m.group(2).lower()
    return n * {"": 1, "s": 1, "m": 60, "h": 3600}[unit]


def _pam_has(host, keywords):
    """任一 PAM 文件中出现任一关键字（非注释行）。"""
    for path in PAM_FILES:
        text = host.read_file(path)
        if not text:
            continue
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("#"):
                continue
            if any(k in line for k in keywords):
                return True
    return False


def _pam_number(host, keyword):
    """从 PAM 配置中提取形如 minlen=12 的参数值。"""
    for path in PAM_FILES:
        text = host.read_file(path)
        if not text:
            continue
        for line in text.splitlines():
            if keyword in line and not line.strip().startswith("#"):
                m = re.search(keyword + r"\s+.*\bminlen=(\d+)", line)
                if m:
                    return int(m.group(1))
    return None


# ---------------- 账户与口令 ----------------

def check_empty_password(host):
    """SEC-ACC-01 空口令账户：任何人都无需密码即可登录，必须消灭。"""
    text = host.read_file("/etc/shadow")
    if text is None:
        return _unknown("SEC-ACC-01", "空口令账户", "账户与口令", HIGH, "无法读取 /etc/shadow（需 root）")
    bad = [r["name"] for r in parsers.parse_shadow(text) if r["passwd"] == ""]
    if bad:
        return _res("SEC-ACC-01", "空口令账户", "账户与口令", HIGH, False,
                    "发现空口令账户: " + ", ".join(bad),
                    "立即执行 passwd <用户> 设置强口令，闲置账户用 usermod -L 锁定")
    return _res("SEC-ACC-01", "空口令账户", "账户与口令", HIGH, True, "未发现空口令账户")


def check_uid0_accounts(host):
    """SEC-ACC-02 除 root 外存在 UID=0 的账户（常见后门手法）。"""
    text = host.read_file("/etc/passwd")
    if text is None:
        return _unknown("SEC-ACC-02", "UID=0 账户", "账户与口令", HIGH, "无法读取 /etc/passwd")
    bad = []
    for row in parsers.parse_passwd(text):
        try:
            if int(row["uid"]) == 0 and row["name"] != "root":
                bad.append(row["name"])
        except ValueError:
            continue
    if bad:
        return _res("SEC-ACC-02", "UID=0 账户", "账户与口令", HIGH, False,
                    "root 之外存在 UID=0 账户: " + ", ".join(bad),
                    "确认是否为入侵残留，用 userdel 删除或 usermod -u 改回普通 UID")
    return _res("SEC-ACC-02", "UID=0 账户", "账户与口令", HIGH, True, "仅 root 使用 UID=0")


def check_password_max_days(host):
    """SEC-ACC-03 口令最长有效期 <= 90 天。"""
    text = host.read_file("/etc/login.defs")
    if text is None:
        return _unknown("SEC-ACC-03", "口令有效期", "账户与口令", MEDIUM, "无法读取 /etc/login.defs")
    value = parsers.parse_keyval(text).get("pass_max_days")
    if value is None:
        return _res("SEC-ACC-03", "口令有效期", "账户与口令", MEDIUM, False,
                    "未显式配置 PASS_MAX_DAYS",
                    "在 /etc/login.defs 中设置 PASS_MAX_DAYS 90", warn=True)
    try:
        days = int(value)
    except ValueError:
        return _res("SEC-ACC-03", "口令有效期", "账户与口令", MEDIUM, False, f"PASS_MAX_DAYS={value} 无法解析")
    if days <= 90:
        return _res("SEC-ACC-03", "口令有效期", "账户与口令", MEDIUM, True, f"PASS_MAX_DAYS={days}")
    return _res("SEC-ACC-03", "口令有效期", "账户与口令", MEDIUM, False,
                f"PASS_MAX_DAYS={days}（要求 <=90）",
                "在 /etc/login.defs 中设置 PASS_MAX_DAYS 90，并对存量账户执行 chage -M 90 <用户>")


def check_password_min_length(host):
    """SEC-ACC-04 口令最小长度 >= 8（login.defs 或 pam pwquality minlen）。"""
    login_defs = parsers.parse_keyval(host.read_file("/etc/login.defs") or "")
    pwq_minlen = _pam_number(host, "pam_pwquality.so") or _pam_number(host, "pam_cracklib.so")
    candidates = []
    try:
        if login_defs.get("pass_min_len"):
            candidates.append(int(login_defs["pass_min_len"]))
    except ValueError:
        pass
    if pwq_minlen:
        candidates.append(pwq_minlen)
    if not candidates:
        return _res("SEC-ACC-04", "口令最小长度", "账户与口令", MEDIUM, False,
                    "未配置口令最小长度",
                    "在 /etc/login.defs 设置 PASS_MIN_LEN 8，并启用 pam_pwquality minlen=8")
    length = max(candidates)
    if length >= 8:
        return _res("SEC-ACC-04", "口令最小长度", "账户与口令", MEDIUM, True, f"最小长度 {length}")
    return _res("SEC-ACC-04", "口令最小长度", "账户与口令", MEDIUM, False,
                f"最小长度 {length}（要求 >=8）",
                "在 /etc/login.defs 设置 PASS_MIN_LEN 8，并启用 pam_pwquality minlen=8")


def check_password_complexity(host):
    """SEC-ACC-05 启用口令复杂度模块（pam_pwquality / pam_cracklib）。"""
    if _pam_has(host, ["pam_pwquality.so", "pam_cracklib.so"]):
        return _res("SEC-ACC-05", "口令复杂度模块", "账户与口令", MEDIUM, True, "已启用 pam_pwquality/pam_cracklib")
    return _res("SEC-ACC-05", "口令复杂度模块", "账户与口令", MEDIUM, False,
                "未启用口令复杂度模块",
                "在 /etc/pam.d/system-auth（或 common-password）中加入 pam_pwquality.so，"
                "并在 /etc/security/pwquality.conf 设置 minlen/dcredit/ucredit 等")


def check_login_failure_lock(host):
    """SEC-ACC-06 登录失败锁定（pam_faillock / pam_tally2）。"""
    if _pam_has(host, ["pam_faillock", "pam_tally2"]):
        return _res("SEC-ACC-06", "登录失败锁定", "账户与口令", MEDIUM, True, "已启用失败锁定模块")
    return _res("SEC-ACC-06", "登录失败锁定", "账户与口令", MEDIUM, False,
                "未启用登录失败锁定",
                "在 /etc/pam.d/system-auth 中加入 pam_faillock.so（deny=5 unlock_time=600）")


def check_system_account_shells(host):
    """SEC-ACC-07 系统账户（1<=UID<1000）不应持有可登录 shell。"""
    text = host.read_file("/etc/passwd")
    if text is None:
        return _unknown("SEC-ACC-07", "系统账户 shell", "账户与口令", LOW, "无法读取 /etc/passwd")
    bad = []
    for row in parsers.parse_passwd(text):
        try:
            uid = int(row["uid"])
        except ValueError:
            continue
        if 0 < uid < 1000 and row["shell"] in LOGIN_SHELLS:
            bad.append(f"{row['name']}({row['shell']})")
    if bad:
        return _res("SEC-ACC-07", "系统账户 shell", "账户与口令", LOW, False,
                    "系统账户持有可登录 shell: " + ", ".join(bad),
                    "执行 usermod -s /sbin/nologin <账户> 收回登录能力", warn=True)
    return _res("SEC-ACC-07", "系统账户 shell", "账户与口令", LOW, True, "系统账户均为 nologin/false")


def check_path_dot(host):
    """SEC-ACC-08 PATH 不包含当前目录 '.' 或空项（可被目录投毒利用）。"""
    offenders = []
    for path in ("/etc/profile", "/etc/environment"):
        text = host.read_file(path)
        if not text:
            continue
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if "=" not in line or "PATH" not in line.split("=", 1)[0]:
                continue
            value = line.split("=", 1)[1].strip().strip('"').strip("'")
            parts = value.split(":")
            if "." in parts or "" in parts:
                offenders.append(f"{path}: {line}")
    if offenders:
        return _res("SEC-ACC-08", "PATH 不含当前目录", "账户与口令", MEDIUM, False,
                    "; ".join(offenders),
                    "从 PATH 中删除 '.'、'./' 与空项，避免执行到被替换的同名恶意程序")
    return _res("SEC-ACC-08", "PATH 不含当前目录", "账户与口令", MEDIUM, True, "PATH 配置安全")


def check_su_restricted(host):
    """SEC-ACC-09 su 命令建议限制为 wheel 组（pam_wheel）。"""
    text = host.read_file("/etc/pam.d/su")
    if text is None:
        return _unknown("SEC-ACC-09", "su 命令限制", "账户与口令", LOW, "无法读取 /etc/pam.d/su")
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("auth") and "pam_wheel.so" in s and not s.startswith("#"):
            return _res("SEC-ACC-09", "su 命令限制", "账户与口令", LOW, True, "已启用 pam_wheel 限制")
    return _res("SEC-ACC-09", "su 命令限制", "账户与口令", LOW, False,
                "未启用 pam_wheel 限制",
                "在 /etc/pam.d/su 中启用 auth required pam_wheel.so use_uid，"
                "并把允许 su 的用户加入 wheel 组", warn=True)


# ---------------- SSH 服务 ----------------

def _sshd_config(host):
    text = host.read_file("/etc/ssh/sshd_config")
    if text is None:
        return None
    return parsers.parse_sshd(text)


def check_ssh_root_login(host):
    """SEC-SSH-01 禁止 root 直接 SSH 登录。"""
    cfg = _sshd_config(host)
    if cfg is None:
        return _unknown("SEC-SSH-01", "SSH 禁止 root 登录", "SSH 服务", HIGH, "无法读取 sshd_config")
    value = cfg.get("permitrootlogin", "prohibit-password").lower()
    if value == "no":
        return _res("SEC-SSH-01", "SSH 禁止 root 登录", "SSH 服务", HIGH, True, "PermitRootLogin no")
    if value == "prohibit-password":
        return _res("SEC-SSH-01", "SSH 禁止 root 登录", "SSH 服务", HIGH, False,
                    "PermitRootLogin prohibit-password（密钥仍可登录 root）",
                    "在 sshd_config 设置 PermitRootLogin no 并 systemctl reload sshd", warn=True)
    return _res("SEC-SSH-01", "SSH 禁止 root 登录", "SSH 服务", HIGH, False,
                f"PermitRootLogin {value}",
                "在 sshd_config 设置 PermitRootLogin no 并 systemctl reload sshd")


def check_ssh_password_auth(host):
    """SEC-SSH-02 建议仅使用密钥认证。"""
    cfg = _sshd_config(host)
    if cfg is None:
        return _unknown("SEC-SSH-02", "SSH 密钥认证", "SSH 服务", MEDIUM, "无法读取 sshd_config")
    value = cfg.get("passwordauthentication", "yes").lower()
    if value == "no":
        return _res("SEC-SSH-02", "SSH 密钥认证", "SSH 服务", MEDIUM, True, "PasswordAuthentication no")
    return _res("SEC-SSH-02", "SSH 密钥认证", "SSH 服务", MEDIUM, False,
                f"PasswordAuthentication {value}",
                "先确认密钥可用，再设置 PasswordAuthentication no 并 reload sshd", warn=True)


def check_ssh_max_auth_tries(host):
    """SEC-SSH-03 MaxAuthTries <= 4。"""
    cfg = _sshd_config(host)
    if cfg is None:
        return _unknown("SEC-SSH-03", "SSH MaxAuthTries", "SSH 服务", LOW, "无法读取 sshd_config")
    value = cfg.get("maxauthtries")
    if value is None:
        return _res("SEC-SSH-03", "SSH MaxAuthTries", "SSH 服务", LOW, False,
                    "未配置（OpenSSH 默认 6）", "在 sshd_config 设置 MaxAuthTries 4", warn=True)
    tries = int(value) if value.isdigit() else 99
    if tries <= 4:
        return _res("SEC-SSH-03", "SSH MaxAuthTries", "SSH 服务", LOW, True, f"MaxAuthTries {tries}")
    return _res("SEC-SSH-03", "SSH MaxAuthTries", "SSH 服务", LOW, False,
                f"MaxAuthTries {tries}（要求 <=4）", "在 sshd_config 设置 MaxAuthTries 4")


def check_ssh_login_grace(host):
    """SEC-SSH-04 LoginGraceTime <= 60 秒。"""
    cfg = _sshd_config(host)
    if cfg is None:
        return _unknown("SEC-SSH-04", "SSH LoginGraceTime", "SSH 服务", LOW, "无法读取 sshd_config")
    value = cfg.get("logingracetime")
    seconds = _time_seconds(value) if value else None
    if seconds is None:
        return _res("SEC-SSH-04", "SSH LoginGraceTime", "SSH 服务", LOW, False,
                    "未配置（默认 120 秒）", "在 sshd_config 设置 LoginGraceTime 60", warn=True)
    if seconds <= 60:
        return _res("SEC-SSH-04", "SSH LoginGraceTime", "SSH 服务", LOW, True, f"LoginGraceTime {seconds}s")
    return _res("SEC-SSH-04", "SSH LoginGraceTime", "SSH 服务", LOW, False,
                f"LoginGraceTime {seconds}s（要求 <=60）", "在 sshd_config 设置 LoginGraceTime 60")


def check_ssh_alive(host):
    """SEC-SSH-05 配置 SSH 会话超时（ClientAliveInterval/CountMax）。"""
    cfg = _sshd_config(host)
    if cfg is None:
        return _unknown("SEC-SSH-05", "SSH 会话超时", "SSH 服务", LOW, "无法读取 sshd_config")
    interval = cfg.get("clientaliveinterval")
    count = cfg.get("clientalivecountmax", "3")
    if interval is None:
        return _res("SEC-SSH-05", "SSH 会话超时", "SSH 服务", LOW, False,
                    "未配置 ClientAliveInterval（空闲会话不超时）",
                    "设置 ClientAliveInterval 300、ClientAliveCountMax 2", warn=True)
    try:
        iv, cm = int(interval), int(count)
    except ValueError:
        return _res("SEC-SSH-05", "SSH 会话超时", "SSH 服务", LOW, False, "配置无法解析")
    if iv <= 600 and cm <= 3:
        return _res("SEC-SSH-05", "SSH 会话超时", "SSH 服务", LOW, True, f"Interval={iv}s CountMax={cm}")
    return _res("SEC-SSH-05", "SSH 会话超时", "SSH 服务", LOW, False,
                f"Interval={iv}s CountMax={cm}（建议 <=600s 且 <=3）",
                "设置 ClientAliveInterval 300、ClientAliveCountMax 2")


def check_ssh_x11(host):
    """SEC-SSH-06 关闭 X11 转发。"""
    cfg = _sshd_config(host)
    if cfg is None:
        return _unknown("SEC-SSH-06", "SSH X11 转发", "SSH 服务", LOW, "无法读取 sshd_config")
    if cfg.get("x11forwarding", "no").lower() == "yes":
        return _res("SEC-SSH-06", "SSH X11 转发", "SSH 服务", LOW, False,
                    "X11Forwarding yes", "服务器无需图形转发，设置 X11Forwarding no")
    return _res("SEC-SSH-06", "SSH X11 转发", "SSH 服务", LOW, True, "X11Forwarding no（或未开启）")


def check_ssh_allow_users(host):
    """SEC-SSH-07 建议配置 AllowUsers/AllowGroups 登录白名单。"""
    cfg = _sshd_config(host)
    if cfg is None:
        return _unknown("SEC-SSH-07", "SSH 登录白名单", "SSH 服务", MEDIUM, "无法读取 sshd_config")
    for key in ("allowusers", "allowgroups", "denyusers", "denygroups"):
        if key in cfg:
            return _res("SEC-SSH-07", "SSH 登录白名单", "SSH 服务", MEDIUM, True,
                        f"{key}: {cfg[key]}")
    return _res("SEC-SSH-07", "SSH 登录白名单", "SSH 服务", MEDIUM, False,
                "未配置 AllowUsers/AllowGroups",
                "在 sshd_config 设置 AllowUsers <运维账号>，收窄可登录用户面", warn=True)


def check_ssh_port(host):
    """SEC-SSH-08 建议修改默认 22 端口（降低扫描噪音，不是真正防护）。"""
    cfg = _sshd_config(host)
    if cfg is None:
        return _unknown("SEC-SSH-08", "SSH 端口", "SSH 服务", LOW, "无法读取 sshd_config")
    port = cfg.get("port", "22")
    if port == "22":
        return _res("SEC-SSH-08", "SSH 端口", "SSH 服务", LOW, False,
                    "使用默认端口 22",
                    "可改为高位端口减少扫描噪音；注意同步放行防火墙", warn=True)
    return _res("SEC-SSH-08", "SSH 端口", "SSH 服务", LOW, True, f"自定义端口 {port}")


# ---------------- 文件与权限 ----------------

def _perm_check(host, cid, name, path, max_octal, severity, advice):
    info = host.stat_info(path)
    if info is None:
        return _unknown(cid, name, "文件与权限", severity, f"无法 stat {path}")
    if _perm_leq(info["mode"], max_octal):
        return _res(cid, name, "文件与权限", severity, True, f"{path} 权限 {info['mode']}")
    return _res(cid, name, "文件与权限", severity, False,
                f"{path} 权限 {info['mode']}（要求 <= {format(max_octal, 'o')}）", advice)


def check_passwd_perm(host):
    return _perm_check(host, "SEC-FILE-01", "/etc/passwd 权限", "/etc/passwd",
                       0o644, MEDIUM, "chmod 644 /etc/passwd")


def check_shadow_perm(host):
    return _perm_check(host, "SEC-FILE-02", "/etc/shadow 权限", "/etc/shadow",
                       0o600, HIGH, "chmod 600 /etc/shadow（口令哈希泄露即等于口令泄露）")


def check_gshadow_perm(host):
    return _perm_check(host, "SEC-FILE-03", "/etc/gshadow 权限", "/etc/gshadow",
                       0o600, HIGH, "chmod 600 /etc/gshadow")


def check_group_perm(host):
    return _perm_check(host, "SEC-FILE-04", "/etc/group 权限", "/etc/group",
                       0o644, MEDIUM, "chmod 644 /etc/group")


def check_cron_perm(host):
    """SEC-FILE-05 crontab 与 cron 目录权限。"""
    targets = [
        ("/etc/crontab", 0o600), ("/etc/cron.hourly", 0o700),
        ("/etc/cron.daily", 0o700), ("/etc/cron.weekly", 0o700),
        ("/etc/cron.monthly", 0o700),
    ]
    violations, missing = [], []
    for path, max_octal in targets:
        info = host.stat_info(path)
        if info is None:
            missing.append(path)
        elif not _perm_leq(info["mode"], max_octal):
            violations.append(f"{path}={info['mode']}")
    if len(missing) == len(targets):
        return _unknown("SEC-FILE-05", "cron 权限", "文件与权限", MEDIUM, "未找到 cron 相关文件")
    if violations:
        return _res("SEC-FILE-05", "cron 权限", "文件与权限", MEDIUM, False,
                    "权限过宽: " + ", ".join(violations),
                    "chmod 600 /etc/crontab && chmod 700 /etc/cron.{hourly,daily,weekly,monthly}")
    detail = "权限符合要求" + (f"（未找到: {', '.join(missing)}）" if missing else "")
    return _res("SEC-FILE-05", "cron 权限", "文件与权限", MEDIUM, True, detail)


def check_root_ssh_dir(host):
    """SEC-FILE-06 /root/.ssh 与 authorized_keys 权限。"""
    ssh_dir = host.stat_info("/root/.ssh")
    if ssh_dir is None:
        return _res("SEC-FILE-06", "root 密钥目录权限", "文件与权限", MEDIUM, False,
                    "未检测到 /root/.ssh（该机可能未配置密钥登录）",
                    "若使用密钥登录：mkdir -p /root/.ssh && chmod 700 /root/.ssh", warn=True)
    problems = []
    try:
        if int(ssh_dir["mode"], 8) != 0o700:
            problems.append(f"/root/.ssh={ssh_dir['mode']}")
    except ValueError:
        problems.append(f"/root/.ssh={ssh_dir['mode']}")
    ak = host.stat_info("/root/.ssh/authorized_keys")
    if ak is not None and not _perm_leq(ak["mode"], 0o600):
        problems.append(f"authorized_keys={ak['mode']}")
    if problems:
        return _res("SEC-FILE-06", "root 密钥目录权限", "文件与权限", MEDIUM, False,
                    "权限过宽: " + ", ".join(problems),
                    "chmod 700 /root/.ssh && chmod 600 /root/.ssh/authorized_keys")
    return _res("SEC-FILE-06", "root 密钥目录权限", "文件与权限", MEDIUM, True, "权限符合要求")


def check_umask(host):
    """SEC-FILE-07 默认 umask 至少 022。"""
    candidates = []
    for path in ("/etc/profile", "/etc/bash.bashrc", "/etc/bashrc"):
        candidates.append(parsers.umask_value(host.read_file(path)))
    value = next((v for v in candidates if v), None)
    if value is None:
        return _res("SEC-FILE-07", "默认 umask", "文件与权限", MEDIUM, False,
                    "未找到 umask 配置",
                    "在 /etc/profile 追加 umask 027", warn=True)
    try:
        ok = int(value, 8) >= 0o022
    except ValueError:
        ok = False
    if ok:
        return _res("SEC-FILE-07", "默认 umask", "文件与权限", MEDIUM, True, f"umask {value}")
    return _res("SEC-FILE-07", "默认 umask", "文件与权限", MEDIUM, False,
                f"umask {value}（建议 >=022）", "在 /etc/profile 追加 umask 027")


def check_key_file_owner(host):
    """SEC-FILE-08 关键账户文件属主应为 root:root。"""
    offenders, unreadable = [], []
    for path in ("/etc/passwd", "/etc/shadow", "/etc/group"):
        info = host.stat_info(path)
        if info is None:
            unreadable.append(path)
        elif info["owner"] != "root" or info["group"] != "root":
            offenders.append(f"{path}={info['owner']}:{info['group']}")
    if len(unreadable) == 3:
        return _unknown("SEC-FILE-08", "关键文件属主", "文件与权限", LOW, "无法 stat 关键文件")
    if offenders:
        return _res("SEC-FILE-08", "关键文件属主", "文件与权限", LOW, False,
                    ", ".join(offenders), "chown root:root /etc/passwd /etc/shadow /etc/group")
    return _res("SEC-FILE-08", "关键文件属主", "文件与权限", LOW, True, "属主均为 root:root")


# ---------------- 网络与内核 ----------------

def _sysctl_check(host, cid, name, key, expected, severity, advice, warn_mismatch=False):
    value = host.sysctl(key)
    if value is None:
        return _unknown(cid, name, "网络与内核", severity, f"无法读取 {key}")
    value = value.strip()
    if value == expected:
        return _res(cid, name, "网络与内核", severity, True, f"{key} = {value}")
    return _res(cid, name, "网络与内核", severity, False,
                f"{key} = {value}（要求 {expected}）", advice, warn=warn_mismatch)


def check_ip_forward(host):
    """SEC-NET-01 ip_forward 默认关闭（容器宿主/网关场景除外）。"""
    return _sysctl_check(
        host, "SEC-NET-01", "IPv4 转发", "net.ipv4.ip_forward", "0", MEDIUM,
        "非路由/容器宿主机建议 sysctl -w net.ipv4.ip_forward=0 并写入 /etc/sysctl.d/99-baseline.conf",
        warn_mismatch=True)


def check_accept_redirects(host):
    return _sysctl_check(
        host, "SEC-NET-02", "拒绝 ICMP 重定向", "net.ipv4.conf.all.accept_redirects", "0", MEDIUM,
        "写入 /etc/sysctl.d/99-baseline.conf: net.ipv4.conf.all.accept_redirects = 0")


def check_send_redirects(host):
    return _sysctl_check(
        host, "SEC-NET-03", "不发送 ICMP 重定向", "net.ipv4.conf.all.send_redirects", "0", MEDIUM,
        "写入 /etc/sysctl.d/99-baseline.conf: net.ipv4.conf.all.send_redirects = 0")


def check_source_route(host):
    return _sysctl_check(
        host, "SEC-NET-04", "拒绝源路由包", "net.ipv4.conf.all.accept_source_route", "0", MEDIUM,
        "写入 /etc/sysctl.d/99-baseline.conf: net.ipv4.conf.all.accept_source_route = 0")


def check_icmp_broadcast(host):
    return _sysctl_check(
        host, "SEC-NET-05", "忽略广播 ICMP", "net.ipv4.icmp_echo_ignore_broadcasts", "1", LOW,
        "写入 /etc/sysctl.d/99-baseline.conf: net.ipv4.icmp_echo_ignore_broadcasts = 1")


def check_syncookies(host):
    return _sysctl_check(
        host, "SEC-NET-06", "SYN Cookie 防护", "net.ipv4.tcp_syncookies", "1", HIGH,
        "写入 /etc/sysctl.d/99-baseline.conf: net.ipv4.tcp_syncookies = 1（缓解 SYN Flood）")


def check_log_martians(host):
    return _sysctl_check(
        host, "SEC-NET-07", "记录伪造包", "net.ipv4.conf.all.log_martians", "1", LOW,
        "写入 /etc/sysctl.d/99-baseline.conf: net.ipv4.conf.all.log_martians = 1")


def check_firewall(host):
    """SEC-NET-08 至少启用一种主机防火墙。"""
    rc1, out1 = host.run_command("firewalld_active")
    rc2, out2 = host.run_command("ufw_status")
    rc3, out3 = host.run_command("iptables_rules")
    active = (rc1 == 0 and out1.strip() == "active") or ("Status: active" in out2)
    has_rules = any(line.startswith("-A ") for line in out3.splitlines())
    known = any(rc != 127 for rc in (rc1, rc2, rc3))
    if active or has_rules:
        return _res("SEC-NET-08", "主机防火墙", "网络与内核", HIGH, True, "检测到已启用的防火墙/规则")
    if known:
        return _res("SEC-NET-08", "主机防火墙", "网络与内核", HIGH, False,
                    "firewalld/ufw 未启用且 iptables 无规则",
                    "启用 firewalld 或 ufw，至少放行 SSH 与业务端口")
    return _unknown("SEC-NET-08", "主机防火墙", "网络与内核", HIGH, "防火墙检测命令均不可用")


# ---------------- 服务与进程 ----------------

def check_plain_text_services(host):
    """SEC-SVC-01 不应安装 telnet/rsh 等明文远程服务。"""
    suspect_paths = [
        "/usr/sbin/in.telnetd", "/usr/sbin/in.rshd",
        "/usr/sbin/in.talkd", "/usr/sbin/rpc.ypservd",
    ]
    found = [p for p in suspect_paths if host.exists(p)]
    rc, out = host.run_command("rpm_plain_services")
    if rc == 0:
        found.append(out.strip().splitlines()[0] if out.strip() else "telnet/rsh 服务包")
    if found:
        return _res("SEC-SVC-01", "明文远程服务", "服务与进程", HIGH, False,
                    "检测到明文服务: " + ", ".join(found),
                    "yum remove / apt purge 移除 telnet-server、rsh-server 等并统一改用 SSH")
    return _res("SEC-SVC-01", "明文远程服务", "服务与进程", HIGH, True, "未安装 telnet/rsh 类服务")


def check_time_sync(host):
    """SEC-SVC-02 时间同步服务应运行（日志取证与证书校验都依赖准确时间）。"""
    for name in ("chronyd_active", "ntpd_active", "timesyncd_active"):
        if host.service_is(name):
            return _res("SEC-SVC-02", "时间同步", "服务与进程", LOW, True, "时间同步服务运行中")
    return _res("SEC-SVC-02", "时间同步", "服务与进程", LOW, False,
                "chrony/ntpd/timesyncd 均未运行",
                "安装并启用 chrony：yum install chrony && systemctl enable --now chronyd", warn=True)


def check_listen_ports(host):
    """SEC-SVC-03 审计对外监听端口（0.0.0.0 / [::] 且非 22）。"""
    rc, out = host.run_command("ss_listen")
    if rc != 0:
        return _unknown("SEC-SVC-03", "监听端口审计", "服务与进程", LOW, "ss 命令不可用")
    exposed = []
    for line in out.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 5:
            continue
        local = fields[4]
        if local.startswith(("127.", "[::1]", "::1")):
            continue
        if local.startswith(("0.0.0.0", "*", "[::]")) and not local.endswith(":22"):
            exposed.append(local)
    if exposed:
        return _res("SEC-SVC-03", "监听端口审计", "服务与进程", LOW, False,
                    "服务绑定在所有网卡: " + ", ".join(exposed),
                    "确认业务是否需要对全网开放；仅内网访问的服务绑定 127.0.0.1/内网 IP，并用防火墙收口",
                    warn=True)
    return _res("SEC-SVC-03", "监听端口审计", "服务与进程", LOW, True, "对外监听端口符合预期")


# ---------------- 日志与审计 ----------------

def check_syslog(host):
    """SEC-LOG-01 syslog 服务运行。"""
    if host.service_is("rsyslog_active"):
        return _res("SEC-LOG-01", "syslog 服务", "日志与审计", MEDIUM, True, "rsyslog 运行中")
    return _res("SEC-LOG-01", "syslog 服务", "日志与审计", MEDIUM, False,
                "rsyslog 未运行（journald 易随重启丢历史）",
                "systemctl enable --now rsyslog", warn=True)


def check_auditd(host):
    """SEC-LOG-02 auditd 内核审计（等保明确要求）。"""
    if host.service_is("auditd_active"):
        return _res("SEC-LOG-02", "auditd 审计", "日志与审计", MEDIUM, True, "auditd 运行中")
    return _res("SEC-LOG-02", "auditd 审计", "日志与审计", MEDIUM, False,
                "auditd 未运行",
                "yum install audit && systemctl enable --now auditd，配置关键文件监控规则", warn=True)


def check_history_audit(host):
    """SEC-LOG-03 shell history 审计设置。"""
    for path in ("/etc/profile", "/etc/bash.bashrc", "/etc/bashrc"):
        text = host.read_file(path) or ""
        if "HISTTIMEFORMAT" in text or "HISTSIZE" in text:
            return _res("SEC-LOG-03", "history 审计", "日志与审计", LOW, True, f"{path} 中配置了 history 审计")
    return _res("SEC-LOG-03", "history 审计", "日志与审计", LOW, False,
                "未配置 HISTTIMEFORMAT/HISTSIZE",
                "在 /etc/profile.d/security.sh 写入 HISTTIMEFORMAT='%F %T ' 与 HISTSIZE=10000", warn=True)


def check_login_log_perm(host):
    """SEC-LOG-04 登录日志文件权限 <= 600。"""
    for path in ("/var/log/secure", "/var/log/auth.log"):
        info = host.stat_info(path)
        if info is not None:
            if _perm_leq(info["mode"], 0o600):
                return _res("SEC-LOG-04", "登录日志权限", "日志与审计", MEDIUM, True,
                            f"{path} 权限 {info['mode']}")
            return _res("SEC-LOG-04", "登录日志权限", "日志与审计", MEDIUM, False,
                        f"{path} 权限 {info['mode']}（要求 <=600）", f"chmod 600 {path}")
    return _res("SEC-LOG-04", "登录日志权限", "日志与审计", MEDIUM, False,
                "未找到 secure/auth.log（日志可能未持久化）",
                "确认 rsyslog 配置并重启后重测", warn=True)


def check_remote_logging(host):
    """SEC-LOG-05 建议日志集中转发。"""
    text = host.read_file("/etc/rsyslog.conf") or ""
    if "@@" in text or re.search(r"action\s*\(.*target", text):
        return _res("SEC-LOG-05", "日志集中收集", "日志与审计", LOW, True, "已配置远程日志转发")
    return _res("SEC-LOG-05", "日志集中收集", "日志与审计", LOW, False,
                "未配置远程日志转发（本机被清日志即可抹掉痕迹）",
                "在 rsyslog.conf 配置 *.* @@<日志服务器>:514", warn=True)


def check_cron_access(host):
    """SEC-LOG-06 cron 访问控制：建议白名单 cron.allow。"""
    if host.exists("/etc/cron.allow"):
        return _res("SEC-LOG-06", "cron 访问控制", "日志与审计", LOW, True, "已配置 /etc/cron.allow 白名单")
    if host.exists("/etc/cron.deny"):
        return _res("SEC-LOG-06", "cron 访问控制", "日志与审计", LOW, False,
                    "仅配置了 /etc/cron.deny 黑名单",
                    "改为白名单模式：touch /etc/cron.allow && chmod 600 /etc/cron.allow", warn=True)
    return _res("SEC-LOG-06", "cron 访问控制", "日志与审计", LOW, False,
                "未配置 cron.allow/cron.deny",
                "创建 /etc/cron.allow（chmod 600）仅允许运维账户使用 cron", warn=True)


# ---------------- 加固基线 ----------------

def check_mandatory_access(host):
    """SEC-HRD-01 SELinux enforcing 或 AppArmor 启用。"""
    value = host.read_file("/sys/fs/selinux/enforce")
    if value is not None and value.strip() == "1":
        return _res("SEC-HRD-01", "强制访问控制", "加固基线", MEDIUM, True, "SELinux enforcing")
    if host.service_is("apparmor_active") or host.exists("/sys/kernel/security/apparmor"):
        return _res("SEC-HRD-01", "强制访问控制", "加固基线", MEDIUM, True, "AppArmor 已启用")
    return _res("SEC-HRD-01", "强制访问控制", "加固基线", MEDIUM, False,
                "SELinux/AppArmor 均未启用",
                "启用 SELinux（setenforce 1 并修改 /etc/selinux/config）或 AppArmor", warn=True)


def check_core_dump(host):
    """SEC-HRD-02 禁用核心转储（防止内存中的口令等敏感信息落盘）。"""
    text = host.read_file("/etc/security/limits.conf") or ""
    has_limit = re.search(r"^\s*\*\s+hard\s+core\s+0\b", text, re.MULTILINE)
    dumpable = (host.sysctl("fs.suid_dumpable") or "").strip()
    if has_limit or dumpable == "0":
        return _res("SEC-HRD-02", "核心转储禁用", "加固基线", MEDIUM, True, "已限制核心转储")
    return _res("SEC-HRD-02", "核心转储禁用", "加固基线", MEDIUM, False,
                f"limits.conf 无 core 限制，fs.suid_dumpable={dumpable or '未知'}",
                "在 /etc/security/limits.conf 追加 '* hard core 0'，并设置 fs.suid_dumpable=0")


def check_auto_update(host):
    """SEC-HRD-03 建议配置自动安全更新。"""
    if (host.exists("/etc/apt/apt.conf.d/20auto-upgrades")
            or host.exists("/usr/lib/systemd/system/dnf-automatic.timer")
            or host.service_is("yum_cron_active")
            or host.service_is("dnf_automatic_active")):
        return _res("SEC-HRD-03", "自动安全更新", "加固基线", LOW, True, "已配置自动更新机制")
    return _res("SEC-HRD-03", "自动安全更新", "加固基线", LOW, False,
                "未检测到自动安全更新配置",
                "CentOS 启用 yum-cron，Ubuntu 配置 unattended-upgrades", warn=True)


def check_tmp_hardening(host):
    """SEC-HRD-04 /tmp 挂载建议加 noexec/nodev/nosuid。"""
    fstab = host.read_file("/etc/fstab") or ""
    for line in fstab.splitlines():
        line = line.strip()
        if line.startswith("#") or "/tmp" not in line.split():
            continue
        options = line.split()[3] if len(line.split()) >= 4 else ""
        if any(opt in options for opt in ("noexec", "nodev", "nosuid")):
            return _res("SEC-HRD-04", "/tmp 挂载加固", "加固基线", LOW, True, f"fstab: {options}")
        return _res("SEC-HRD-04", "/tmp 挂载加固", "加固基线", LOW, False,
                    f"/tmp 挂载缺少 noexec/nodev/nosuid（当前: {options}）",
                    "fstab 中为 /tmp 增加 noexec,nodev,nosuid 后 remount")
    return _res("SEC-HRD-04", "/tmp 挂载加固", "加固基线", LOW, False,
                "/tmp 未独立挂载（与根分区共用）",
                "可为 /tmp 配置独立 tmpfs 挂载并加 noexec,nodev,nosuid", warn=True)


# ---------------- 注册表 ----------------

CHECKS = [
    # 账户与口令
    check_empty_password, check_uid0_accounts, check_password_max_days,
    check_password_min_length, check_password_complexity, check_login_failure_lock,
    check_system_account_shells, check_path_dot, check_su_restricted,
    # SSH 服务
    check_ssh_root_login, check_ssh_password_auth, check_ssh_max_auth_tries,
    check_ssh_login_grace, check_ssh_alive, check_ssh_x11,
    check_ssh_allow_users, check_ssh_port,
    # 文件与权限
    check_passwd_perm, check_shadow_perm, check_gshadow_perm, check_group_perm,
    check_cron_perm, check_root_ssh_dir, check_umask, check_key_file_owner,
    # 网络与内核
    check_ip_forward, check_accept_redirects, check_send_redirects,
    check_source_route, check_icmp_broadcast, check_syncookies,
    check_log_martians, check_firewall,
    # 服务与进程
    check_plain_text_services, check_time_sync, check_listen_ports,
    # 日志与审计
    check_syslog, check_auditd, check_history_audit, check_login_log_perm,
    check_remote_logging, check_cron_access,
    # 加固基线
    check_mandatory_access, check_core_dump, check_auto_update, check_tmp_hardening,
]


def run_all(host):
    """执行全部检查，返回 CheckResult 列表。"""
    return [fn(host) for fn in CHECKS]
