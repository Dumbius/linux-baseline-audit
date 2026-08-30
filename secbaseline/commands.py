# -*- coding: utf-8 -*-
"""命令注册表：本工具会执行的系统命令全部集中在此，以字面量参数列表定义。

设计目的：
1. 任何外部输入都不可能进入命令行参数（只能按名称调用已注册的命令），
   从机制上杜绝命令注入；
2. 命令可审计：PR 审阅时只需看这个文件的每一行；
3. demo 模式（HostView）按命令名称回放 samples/_commands.json 的样本输出。
"""
import subprocess

# 命令名 -> 参数列表（全部为代码字面量，禁止运行时拼接）
ARGV = {
    "hostname":            ["hostname"],
    # ---- 防火墙 ----
    "firewalld_active":    ["systemctl", "is-active", "firewalld"],
    "ufw_status":          ["ufw", "status"],
    "iptables_rules":      ["iptables", "-S"],
    # ---- 服务状态 ----
    "chronyd_active":      ["systemctl", "is-active", "chronyd"],
    "ntpd_active":         ["systemctl", "is-active", "ntpd"],
    "timesyncd_active":    ["systemctl", "is-active", "systemd-timesyncd"],
    "rsyslog_active":      ["systemctl", "is-active", "rsyslog"],
    "auditd_active":       ["systemctl", "is-active", "auditd"],
    "apparmor_active":     ["systemctl", "is-active", "apparmor"],
    "yum_cron_active":     ["systemctl", "is-active", "yum-cron"],
    "dnf_automatic_active": ["systemctl", "is-active", "dnf-automatic.timer"],
    # ---- 监听端口 ----
    "ss_listen":           ["ss", "-tuln"],
    # ---- 明文服务软件包 ----
    "rpm_plain_services":  ["rpm", "-q", "telnet-server", "rsh-server", "ypserv"],
    # ---- 加固模式加载内核参数 ----
    "sysctl_apply":        ["sysctl", "--system"],
}


def run(name, timeout=15):
    """按名称执行预定义命令（shell=False），返回 (returncode, stdout)。

    名称不存在时抛 KeyError —— 这是编程错误，应当尽早暴露。
    """
    argv = ARGV[name]
    proc = subprocess.run(
        argv, shell=False, capture_output=True, text=True, timeout=timeout
    )
    return proc.returncode, proc.stdout
