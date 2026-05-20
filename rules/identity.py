"""身份鉴别规则 (SEC-001 ~ SEC-012)"""

from typing import Any
from .base import BaseRule


class SEC001(BaseRule):
    rule_id = "SEC-001"
    category = "身份鉴别"
    name = "禁止 root 远程 SSH 登录"
    description = "应限制 root 用户远程登录，防止暴力破解"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        val = self._get_sshd_value(data.get("ssh", {}), "PermitRootLogin", "yes")
        passed = val.lower() in ("no", "prohibit-password", "without-password")
        return self._result(passed, current=f"PermitRootLogin {val}", expected="PermitRootLogin no",
                            remediation="sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl restart sshd")


class SEC002(BaseRule):
    rule_id = "SEC-002"
    category = "身份鉴别"
    name = "SSH 密码认证检查"
    description = "建议禁用密码认证，使用密钥认证"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        val = self._get_sshd_value(data.get("ssh", {}), "PasswordAuthentication", "yes")
        passed = val.lower() == "no"
        return self._result(passed, current=f"PasswordAuthentication {val}", expected="PasswordAuthentication no",
                            remediation="sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && systemctl restart sshd")


class SEC003(BaseRule):
    rule_id = "SEC-003"
    category = "身份鉴别"
    name = "SSH 协议版本"
    description = "SSH 协议版本必须为 2，禁用 SSHv1"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        val = self._get_sshd_value(data.get("ssh", {}), "Protocol", "2")
        passed = val.strip() == "2"
        return self._result(passed, current=f"Protocol {val}", expected="Protocol 2",
                            remediation="echo 'Protocol 2' >> /etc/ssh/sshd_config && systemctl restart sshd")


class SEC004(BaseRule):
    rule_id = "SEC-004"
    category = "身份鉴别"
    name = "密码最大使用期限"
    description = "密码最大使用期限应 ≤90 天"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        val = self._get_login_defs(data, "PASS_MAX_DAYS", "99999")
        try:
            passed = int(val) <= 90
        except ValueError:
            passed = False
        return self._result(passed, current=f"PASS_MAX_DAYS={val}", expected="PASS_MAX_DAYS ≤ 90",
                            remediation="sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/' /etc/login.defs")


class SEC005(BaseRule):
    rule_id = "SEC-005"
    category = "身份鉴别"
    name = "密码最小长度"
    description = "密码最小长度应 ≥8 位"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        val = self._get_login_defs(data, "PASS_MIN_LEN", "5")
        try:
            passed = int(val) >= 8
        except ValueError:
            passed = False
        return self._result(passed, current=f"PASS_MIN_LEN={val}", expected="PASS_MIN_LEN ≥ 8",
                            remediation="sed -i 's/^PASS_MIN_LEN.*/PASS_MIN_LEN    8/' /etc/login.defs")


class SEC006(BaseRule):
    rule_id = "SEC-006"
    category = "身份鉴别"
    name = "密码复杂度策略"
    description = "密码应包含大小写字母、数字和特殊字符"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        pp = data.get("password_policy", {})
        pwquality = pp.get("pam_pwquality", "")
        pam_auth = pp.get("pam_system_auth", "") + pp.get("pam_common_password", "")
        has_pwquality = "minlen" in pwquality or "pam_pwquality" in pam_auth
        passed = has_pwquality
        current = "已配置 pwquality" if has_pwquality else "未配置密码复杂度"
        return self._result(passed, current=current, expected="配置 pam_pwquality（minlen=8, ucredit=-1, lcredit=-1, dcredit=-1, ocredit=-1）",
                            remediation=("yum install -y libpwquality 2>/dev/null || apt install -y libpam-pwquality 2>/dev/null\n"
                                         "cat > /etc/security/pwquality.conf << 'EOF'\n"
                                         "minlen = 8\nminclass = 3\nucredit = -1\nlcredit = -1\ndcredit = -1\nocredit = -1\n"
                                         "maxrepeat = 3\nEOF"))


class SEC007(BaseRule):
    rule_id = "SEC-007"
    category = "身份鉴别"
    name = "登录失败锁定策略"
    description = "连续登录失败 5 次应锁定账户 ≥10 分钟"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        pp = data.get("password_policy", {})
        faillock = pp.get("pam_faillock", "") + pp.get("faillock_conf", "")
        tally = pp.get("pam_tally2", "")
        has_lock = "faillock" in faillock or "pam_tally2" in tally
        passed = has_lock
        current = "已配置" if has_lock else "未配置登录失败锁定"
        return self._result(passed, current=current, expected="配置 faillock（deny=5, unlock_time=600）",
                            remediation=("# CentOS/Rocky 8+:\n"
                                         "cat > /etc/security/faillock.conf << 'EOF'\n"
                                         "deny = 5\nunlock_time = 600\neven_deny_root\nroot_unlock_time = 600\nEOF\n"
                                         "# 确保 /etc/pam.d/system-auth 和 password-auth 中包含:\n"
                                         "# auth required pam_faillock.so preauth\n"
                                         "# auth required pam_faillock.so authfail"))


class SEC008(BaseRule):
    rule_id = "SEC-008"
    category = "身份鉴别"
    name = "SSH 最大认证尝试次数"
    description = "SSH MaxAuthTries 应 ≤5"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        val = self._get_sshd_value(data.get("ssh", {}), "MaxAuthTries", "6")
        try:
            passed = int(val) <= 5
        except ValueError:
            passed = False
        return self._result(passed, current=f"MaxAuthTries {val}", expected="MaxAuthTries ≤ 5",
                            remediation="sed -i 's/^#*MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config && systemctl restart sshd")


class SEC009(BaseRule):
    rule_id = "SEC-009"
    category = "身份鉴别"
    name = "SSH 登录宽限时间"
    description = "LoginGraceTime 应 ≤60 秒"
    risk_level = "低危"

    def check(self, data: dict[str, Any]):
        val = self._get_sshd_value(data.get("ssh", {}), "LoginGraceTime", "120")
        try:
            num = int(val.rstrip("s"))
            passed = num <= 60
        except ValueError:
            passed = False
            num = val
        return self._result(passed, current=f"LoginGraceTime {val}", expected="LoginGraceTime ≤ 60",
                            remediation="sed -i 's/^#*LoginGraceTime.*/LoginGraceTime 30/' /etc/ssh/sshd_config && systemctl restart sshd")


class SEC010(BaseRule):
    rule_id = "SEC-010"
    category = "身份鉴别"
    name = "空密码用户检查"
    description = "不应存在空密码用户"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        empty = data.get("users", {}).get("empty_passwd", "").strip()
        passed = not bool(empty)
        current = f"空密码用户: {empty}" if empty else "无空密码用户"
        return self._result(passed, current=current, expected="无空密码用户",
                            remediation="# 为空密码用户设置密码:\n# passwd <username>\n# 或锁定账户:\n# usermod -L <username>")


class SEC011(BaseRule):
    rule_id = "SEC-011"
    category = "身份鉴别"
    name = "UID 0 用户检查"
    description = "除 root 外不应有 UID=0 的用户"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        uid0 = data.get("users", {}).get("uid0_users", "").strip()
        users = [u for u in uid0.splitlines() if u.strip() and u.strip() != "root"]
        passed = len(users) == 0
        current = f"UID=0 用户: {', '.join(users)}" if users else "仅 root 为 UID=0"
        return self._result(passed, current=current, expected="仅 root 拥有 UID=0",
                            remediation="# 删除或修改非 root 的 UID=0 用户:\n# usermod -u <new_uid> <username>")


class SEC012(BaseRule):
    rule_id = "SEC-012"
    category = "身份鉴别"
    name = "SSH 空闲超时设置"
    description = "SSH 应配置空闲超时自动断开"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        ssh = data.get("ssh", {})
        interval = self._get_sshd_value(ssh, "ClientAliveInterval", "0")
        count = self._get_sshd_value(ssh, "ClientAliveCountMax", "3")
        try:
            total = int(interval) * int(count)
            passed = int(interval) > 0 and total <= 900  # 15分钟内
        except ValueError:
            passed = False
            total = 0
        return self._result(passed,
                            current=f"ClientAliveInterval={interval}, CountMax={count}, 总超时={total}s",
                            expected="空闲超时 ≤ 900秒（15分钟）",
                            remediation=("sed -i 's/^#*ClientAliveInterval.*/ClientAliveInterval 300/' /etc/ssh/sshd_config\n"
                                         "sed -i 's/^#*ClientAliveCountMax.*/ClientAliveCountMax 2/' /etc/ssh/sshd_config\n"
                                         "systemctl restart sshd"))


IDENTITY_RULES: list[BaseRule] = [
    SEC001(), SEC002(), SEC003(), SEC004(), SEC005(), SEC006(),
    SEC007(), SEC008(), SEC009(), SEC010(), SEC011(), SEC012(),
]
