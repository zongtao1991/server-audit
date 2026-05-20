"""安全审计规则 (AUD-001 ~ AUD-010)"""

from typing import Any
from .base import BaseRule


class AUD001(BaseRule):
    rule_id = "AUD-001"
    category = "安全审计"
    name = "auditd 服务状态"
    description = "auditd 审计服务应处于运行状态"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        status = data.get("security", {}).get("auditd_status", "").strip()
        passed = status == "active"
        return self._result(passed, current=f"auditd: {status or '未安装'}", expected="active",
                            remediation=("yum install -y audit 2>/dev/null || apt install -y auditd 2>/dev/null\n"
                                         "systemctl enable --now auditd"))


class AUD002(BaseRule):
    rule_id = "AUD-002"
    category = "安全审计"
    name = "审计日志大小配置"
    description = "审计日志最大大小应合理配置"
    risk_level = "低危"

    def check(self, data: dict[str, Any]):
        conf = data.get("security", {}).get("auditd_conf", "")
        max_log = ""
        for line in conf.splitlines():
            if "max_log_file " in line and not line.strip().startswith("#"):
                max_log = line.split("=")[-1].strip() if "=" in line else ""
        passed = bool(max_log) and max_log.isdigit() and int(max_log) >= 8
        return self._result(passed, current=f"max_log_file = {max_log or '未配置'}", expected="≥ 8 MB",
                            remediation="sed -i 's/^max_log_file.*/max_log_file = 50/' /etc/audit/auditd.conf\nsystemctl restart auditd")


class AUD003(BaseRule):
    rule_id = "AUD-003"
    category = "安全审计"
    name = "用户登录审计规则"
    description = "审计规则应覆盖用户登录/登出事件"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        rules = data.get("security", {}).get("auditd_rules", "")
        rules += data.get("security", {}).get("audit_rules_file", "")
        login_keys = ["logins", "faillog", "lastlog", "/var/log/wtmp", "/var/log/btmp",
                      "/var/run/utmp", "session"]
        found = [k for k in login_keys if k in rules]
        passed = len(found) >= 2
        current = f"匹配的登录审计关键字: {', '.join(found)}" if found else "未配置登录审计规则"
        return self._result(passed, current=current, expected="覆盖登录/登出事件审计",
                            remediation=("cat >> /etc/audit/rules.d/login.rules << 'EOF'\n"
                                         "-w /var/log/wtmp -p wa -k logins\n"
                                         "-w /var/log/btmp -p wa -k logins\n"
                                         "-w /var/run/utmp -p wa -k session\n"
                                         "-w /var/log/lastlog -p wa -k logins\n"
                                         "-w /var/log/faillog -p wa -k logins\n"
                                         "EOF\n"
                                         "augenrules --load"))


class AUD004(BaseRule):
    rule_id = "AUD-004"
    category = "安全审计"
    name = "提权操作审计规则"
    description = "审计规则应覆盖 sudo/su 等提权操作"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        rules = data.get("security", {}).get("auditd_rules", "")
        rules += data.get("security", {}).get("audit_rules_file", "")
        priv_keys = ["sudo", "su", "privilege", "/etc/sudoers", "/usr/bin/sudo",
                     "actions", "execve"]
        found = [k for k in priv_keys if k in rules]
        passed = len(found) >= 2
        current = f"匹配的提权审计关键字: {', '.join(found)}" if found else "未配置提权审计规则"
        return self._result(passed, current=current, expected="覆盖提权操作审计",
                            remediation=("cat >> /etc/audit/rules.d/privilege.rules << 'EOF'\n"
                                         "-w /etc/sudoers -p wa -k privilege\n"
                                         "-w /etc/sudoers.d/ -p wa -k privilege\n"
                                         "-w /usr/bin/sudo -p x -k privilege\n"
                                         "-w /usr/bin/su -p x -k privilege\n"
                                         "EOF\n"
                                         "augenrules --load"))


class AUD005(BaseRule):
    rule_id = "AUD-005"
    category = "安全审计"
    name = "关键文件变更审计"
    description = "审计规则应覆盖关键系统文件变更"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        rules = data.get("security", {}).get("auditd_rules", "")
        rules += data.get("security", {}).get("audit_rules_file", "")
        file_keys = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
                     "/etc/ssh/sshd_config", "identity", "system-locale"]
        found = [k for k in file_keys if k in rules]
        passed = len(found) >= 3
        current = f"匹配的文件审计关键字: {', '.join(found)}" if found else "未配置文件变更审计"
        return self._result(passed, current=current, expected="覆盖关键文件变更审计",
                            remediation=("cat >> /etc/audit/rules.d/sysfiles.rules << 'EOF'\n"
                                         "-w /etc/passwd -p wa -k identity\n"
                                         "-w /etc/shadow -p wa -k identity\n"
                                         "-w /etc/group -p wa -k identity\n"
                                         "-w /etc/gshadow -p wa -k identity\n"
                                         "-w /etc/ssh/sshd_config -p wa -k sshd\n"
                                         "EOF\n"
                                         "augenrules --load"))


class AUD006(BaseRule):
    rule_id = "AUD-006"
    category = "安全审计"
    name = "history 时间戳记录"
    description = "命令历史应记录执行时间"
    risk_level = "低危"

    def check(self, data: dict[str, Any]):
        ts = data.get("logging", {}).get("history_timestamp", "")
        passed = "HISTTIMEFORMAT" in ts
        current = "已配置 HISTTIMEFORMAT" if passed else "未配置命令历史时间戳"
        return self._result(passed, current=current, expected="配置 HISTTIMEFORMAT",
                            remediation=("echo 'export HISTTIMEFORMAT=\"%F %T \"' >> /etc/profile\n"
                                         "source /etc/profile"))


class AUD007(BaseRule):
    rule_id = "AUD-007"
    category = "安全审计"
    name = "rsyslog 服务状态"
    description = "系统日志服务应处于运行状态"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        status = data.get("logging", {}).get("rsyslog_status", "").strip()
        passed = status == "active"
        return self._result(passed, current=f"rsyslog: {status or '未运行'}", expected="active",
                            remediation="systemctl enable --now rsyslog")


class AUD008(BaseRule):
    rule_id = "AUD-008"
    category = "安全审计"
    name = "日志远程转发配置"
    description = "日志应配置远程转发到集中日志服务器"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        remote = data.get("logging", {}).get("rsyslog_remote", "")
        has_remote = False
        for line in remote.splitlines():
            line = line.strip()
            if line.startswith("#"):
                continue
            if "@@" in line or ("@" in line and not line.startswith("#")):
                has_remote = True
                break
        passed = has_remote
        current = "已配置远程日志转发" if passed else "未配置远程日志转发"
        return self._result(passed, current=current, expected="配置远程日志服务器",
                            remediation=("# 在 /etc/rsyslog.conf 末尾添加:\n"
                                         "echo '*.* @@<日志服务器IP>:514' >> /etc/rsyslog.conf\n"
                                         "systemctl restart rsyslog"))


class AUD009(BaseRule):
    rule_id = "AUD-009"
    category = "安全审计"
    name = "日志文件权限检查"
    description = "日志文件不应全局可读"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        log_perms = data.get("logging", {}).get("log_permissions", "")
        world_readable = []
        for line in log_perms.splitlines():
            if not line.strip() or line.startswith("total") or line.startswith("d"):
                continue
            parts = line.split()
            if len(parts) >= 9:
                perms = parts[0]
                fname = parts[-1]
                # 检查 other 读权限
                if len(perms) >= 8 and perms[7] == "r":
                    world_readable.append(fname)
        passed = len(world_readable) <= 3  # 允许少量如 dmesg
        current = f"全局可读日志: {len(world_readable)} 个"
        return self._result(passed, current=current, expected="日志文件不应全局可读",
                            remediation="chmod 640 /var/log/messages /var/log/secure /var/log/auth.log /var/log/syslog 2>/dev/null",
                            details=", ".join(world_readable[:10]))


class AUD010(BaseRule):
    rule_id = "AUD-010"
    category = "安全审计"
    name = "审计日志保留策略"
    description = "审计日志保留时间应 ≥180 天"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        conf = data.get("security", {}).get("auditd_conf", "")
        num_logs = ""
        for line in conf.splitlines():
            if "num_logs" in line and not line.strip().startswith("#"):
                num_logs = line.split("=")[-1].strip() if "=" in line else ""
        logrotate = data.get("logging", {}).get("logrotate_conf", "")
        has_rotate = "rotate" in logrotate
        if num_logs and num_logs.isdigit():
            passed = int(num_logs) >= 6  # 6个日志文件 × 30天轮转 ≈ 180天
            current = f"num_logs = {num_logs}"
        else:
            passed = has_rotate
            current = "num_logs 未配置" + ("，logrotate 已配置" if has_rotate else "")
        return self._result(passed, current=current, expected="审计日志保留 ≥ 180 天",
                            remediation=("sed -i 's/^num_logs.*/num_logs = 12/' /etc/audit/auditd.conf\n"
                                         "systemctl restart auditd"))


AUDIT_RULES: list[BaseRule] = [
    AUD001(), AUD002(), AUD003(), AUD004(), AUD005(),
    AUD006(), AUD007(), AUD008(), AUD009(), AUD010(),
]
