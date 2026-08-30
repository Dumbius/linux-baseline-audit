# linux-baseline-audit

对 Linux 服务器做安全基线巡检的命令行工具。检查 SSH、账户口令、文件权限、内核参数、日志审计等 46 个项目，输出评分和逐项加固建议。检查项参考 CIS Benchmark 和等保 2.0 主机安全要求整理。

演示报告：[docs/demo-report.html](docs/demo-report.html)（内置样本跑出来的结果，无需克隆即可打开）

## 背景

接手一台新机器，或者交付环境给客户之前，总要回答一个问题：这台机器的基础安全配置合不合格。人工逐项翻 sshd_config、login.defs、sysctl 太慢，也容易漏。这个工具把检查项和评分固化下来，一条命令出结果，报告可以直接当整改清单用。

## 使用

```bash
git clone https://github.com/Dumbius/linux-baseline-audit.git
cd linux-baseline-audit

sudo python3 -m secbaseline --html report.html   # 巡检本机，root 下结果最完整
python -m secbaseline --demo --html demo.html    # 没有 Linux 环境时，用内置样本跑通完整流程
sudo python3 -m secbaseline --fix                # 修复白名单内的配置项，改前自动备份
python -m secbaseline --list                     # 列出全部检查项
```

输出大致如下：

```text
========================================================
  secbaseline 安全基线巡检  得分 60/100  等级 C
  通过 21 | 不通过 8 | 建议关注 16 | 无法检测 1
========================================================
[x] SEC-SSH-01 SSH 禁止 root 登录：PermitRootLogin yes
[x] SEC-ACC-02 UID=0 账户：root 之外存在 UID=0 账户: toor
[!] SEC-SVC-03 监听端口审计：服务绑定在所有网卡: 0.0.0.0:8080
```

## 检查项

| 分组 | 内容 | 数量 |
|---|---|---|
| 账户与口令 | 空口令账户、UID=0 账户、口令有效期/最小长度、pam_pwquality、pam_faillock、系统账户 shell、PATH 含当前目录、pam_wheel | 9 |
| SSH 服务 | 禁止 root 登录、口令认证、MaxAuthTries、LoginGraceTime、会话超时、X11 转发、AllowUsers 白名单、端口 | 8 |
| 文件与权限 | passwd/shadow/gshadow/group 权限与属主、cron 权限、/root/.ssh、umask | 8 |
| 网络与内核 | ip_forward、ICMP 重定向、源路由、广播 ICMP、syncookies、log_martians、防火墙状态 | 8 |
| 服务与进程 | telnet/rsh 明文服务、时间同步、对外监听端口审计 | 3 |
| 日志与审计 | rsyslog、auditd、history 设置、登录日志权限、远程日志、cron.allow | 6 |
| 加固基线 | SELinux/AppArmor、核心转储、自动安全更新、/tmp 挂载选项 | 4 |

每个检查项都有编号（SEC-ACC-01 这种），报告里会给出现状值和对应的修复命令。

## 评分

不通过的项按严重级扣分：高危 6 分、中危 3 分、低危 1 分，"建议关注"每项扣 1 分，满分 100。90 / 75 / 60 分以上分别是 A / B / C。D 说明机器需要马上加固。

## 实现

- 检查项都在 `secbaseline/checks.py`，一个函数一项，写完注册进 `CHECKS` 列表就生效
- 所有检查只通过 `HostView` 读文件、取文件属性、执行命令。真实主机和 `samples/` 下的样本快照共用同一套检查逻辑，所以单元测试不需要真实的 Linux 机器
- 需要执行的 shell 命令全部硬编码在 `secbaseline/commands.py`，参数列表加 `shell=False`，检查项只能按名字调用，外部输入进不了命令行
- `--fix` 只处理确认没有副作用的白名单项（shadow/gshadow 权限、umask、sysctl、core dump），修改前备份到 `/var/backups/secbaseline/<时间戳>/`。SSH 和 PAM 这类改错会把自己锁在机器外面的配置，一律只给建议不自动改

## 目录结构

```text
linux-baseline-audit/
├── secbaseline/          # 主包：检查项 / 配置解析 / 数据访问 / 报告 / 加固
├── samples/              # 演示用的主机快照（--demo 的数据源）
├── tests/                # 26 个单元测试
└── docs/demo-report.html # 演示报告
```

## TODO

- [ ] 多主机批量巡检，SSH 并发拉取 JSON 结果汇总对比
- [ ] 检查项标注对应的 CIS Level
- [ ] 输出 Markdown 格式报告

## 声明

只用于自己管理的或已获授权的机器。`--fix` 会修改系统配置，生产环境先在测试机上验证。
