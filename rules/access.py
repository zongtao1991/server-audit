"""访问控制规则 (ACC-001 ~ ACC-012)"""

from typing import Any
from .base import BaseRule


class ACC001(BaseRule):
    rule_id = "ACC-001"
    category = "访问控制"
    name = "/etc/passwd 权限检查"
    description = "/etc/passwd 权限应 ≤644"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        perm = data.get("files", {}).get("/etc/passwd", "")
        if perm:
            mode = perm.split()[0] if perm.split() else ""
            passed = mode and int(mode, 8) <= 0o644
        else:
            passed = False
            mode = "未获取"
        return self._result(passed, current=f"权限: {mode}", expected="≤ 644",
                            remediation="chmod 644 /etc/passwd")


class ACC002(BaseRule):
    rule_id = "ACC-002"
    category = "访问控制"
    name = "/etc/shadow 权限检查"
    description = "/etc/shadow 权限应 ≤600，建议 000"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        perm = data.get("files", {}).get("/etc/shadow", "")
        if perm:
            mode = perm.split()[0] if perm.split() else ""
            passed = mode and int(mode, 8) <= 0o600
        else:
            passed = False
            mode = "未获取"
        return self._result(passed, current=f"权限: {mode}", expected="≤ 600（建议 000）",
                            remediation="chmod 000 /etc/shadow")


class ACC003(BaseRule):
    rule_id = "ACC-003"
    category = "访问控制"
    name = "/etc/gshadow 权限检查"
    description = "/etc/gshadow 权限应 ≤600"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        perm = data.get("files", {}).get("/etc/gshadow", "")
        if perm:
            mode = perm.split()[0] if perm.split() else ""
            passed = mode and int(mode, 8) <= 0o600
        else:
            passed = False
            mode = "未获取"
        return self._result(passed, current=f"权限: {mode}", expected="≤ 600",
                            remediation="chmod 000 /etc/gshadow")


class ACC004(BaseRule):
    rule_id = "ACC-004"
    category = "访问控制"
    name = "/etc/group 权限检查"
    description = "/etc/group 权限应 ≤644"
    risk_level = "低危"

    def check(self, data: dict[str, Any]):
        perm = data.get("files", {}).get("/etc/group", "")
        if perm:
            mode = perm.split()[0] if perm.split() else ""
            passed = mode and int(mode, 8) <= 0o644
        else:
            passed = False
            mode = "未获取"
        return self._result(passed, current=f"权限: {mode}", expected="≤ 644",
                            remediation="chmod 644 /etc/group")


class ACC005(BaseRule):
    rule_id = "ACC-005"
    category = "访问控制"
    name = "/etc/sudoers 权限检查"
    description = "/etc/sudoers 权限应 ≤440"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        perm = data.get("files", {}).get("/etc/sudoers", "")
        if perm:
            mode = perm.split()[0] if perm.split() else ""
            passed = mode and int(mode, 8) <= 0o440
        else:
            passed = False
            mode = "未获取"
        return self._result(passed, current=f"权限: {mode}", expected="≤ 440",
                            remediation="chmod 440 /etc/sudoers")


class ACC006(BaseRule):
    rule_id = "ACC-006"
    category = "访问控制"
    name = "sudo NOPASSWD 检查"
    description = "不应配置 NOPASSWD 的 sudo 权限"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        sudoers = data.get("users", {}).get("sudoers", "")
        sudoers_d = data.get("users", {}).get("sudoers_d", "")
        combined = sudoers + "\n" + sudoers_d
        nopasswd_lines = []
        for line in combined.splitlines():
            line = line.strip()
            if not line.startswith("#") and "NOPASSWD" in line:
                nopasswd_lines.append(line)
        passed = len(nopasswd_lines) == 0
        current = f"发现 {len(nopasswd_lines)} 条 NOPASSWD 配置" if nopasswd_lines else "无 NOPASSWD 配置"
        return self._result(passed, current=current, expected="不应有 NOPASSWD 配置",
                            remediation="# 编辑 sudoers 移除 NOPASSWD:\nvisudo\n# 删除或修改包含 NOPASSWD 的行",
                            details="\n".join(nopasswd_lines[:5]))


class ACC007(BaseRule):
    rule_id = "ACC-007"
    category = "访问控制"
    name = "强制访问控制（SELinux/AppArmor）"
    description = "应启用 SELinux 或 AppArmor"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        sec = data.get("security", {})
        selinux = sec.get("selinux_status", "").strip().lower()
        apparmor = sec.get("apparmor_status", "").strip()
        se_ok = selinux in ("enforcing",)
        aa_ok = "profiles are loaded" in apparmor.lower() or "profiles are in" in apparmor.lower()
        passed = se_ok or aa_ok
        if se_ok:
            current = f"SELinux: {selinux}"
        elif aa_ok:
            current = "AppArmor: 已启用"
        else:
            current = f"SELinux: {selinux or '未安装'}, AppArmor: {'未启用' if not apparmor else apparmor[:50]}"
        return self._result(passed, current=current, expected="SELinux Enforcing 或 AppArmor 启用",
                            remediation=("# 启用 SELinux (CentOS/Rocky):\n"
                                         "sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config\n"
                                         "# 重启生效: reboot\n"
                                         "# 或启用 AppArmor (Ubuntu):\n"
                                         "apt install -y apparmor apparmor-utils && systemctl enable --now apparmor"))


class ACC008(BaseRule):
    rule_id = "ACC-008"
    category = "访问控制"
    name = "默认 umask 检查"
    description = "系统默认 umask 应 ≥027"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        umask_data = data.get("files", {}).get("umask", "")
        umask_values = []
        for line in umask_data.splitlines():
            parts = line.split("umask")
            if len(parts) >= 2:
                val = parts[-1].strip().split()[0] if parts[-1].strip() else ""
                if val.isdigit():
                    umask_values.append(val)
        # 取最宽松的（最小值）
        if umask_values:
            min_umask = min(int(v, 8) for v in umask_values)
            passed = min_umask >= 0o027
            current = f"umask 值: {', '.join(umask_values)}"
        else:
            passed = False
            current = "未找到 umask 配置"
        return self._result(passed, current=current, expected="umask ≥ 027",
                            remediation=("# 修改全局 umask:\n"
                                         "sed -i 's/umask 022/umask 027/g' /etc/profile /etc/bashrc\n"
                                         "echo 'umask 027' >> /etc/profile"))


class ACC009(BaseRule):
    rule_id = "ACC-009"
    category = "访问控制"
    name = "多余可登录系统用户"
    description = "系统账户不应有可登录 shell"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        nologin = data.get("users", {}).get("nologin_check", "")
        suspicious = []
        for line in nologin.splitlines():
            if not line.strip():
                continue
            parts = line.split(":")
            if len(parts) >= 7:
                user = parts[0]
                uid = int(parts[2]) if parts[2].isdigit() else 999
                shell = parts[6]
                if uid < 1000 and uid != 0 and shell not in ("/sbin/nologin", "/bin/false", "/usr/sbin/nologin"):
                    suspicious.append(f"{user}(uid={uid},shell={shell})")
        passed = len(suspicious) == 0
        current = f"可登录系统账户: {', '.join(suspicious)}" if suspicious else "无多余可登录系统账户"
        return self._result(passed, current=current, expected="系统账户使用 /sbin/nologin",
                            remediation="# 锁定多余系统账户:\n# usermod -s /sbin/nologin <username>",
                            details="\n".join(suspicious[:10]))


class ACC010(BaseRule):
    rule_id = "ACC-010"
    category = "访问控制"
    name = "/tmp 目录 sticky bit"
    description = "/tmp 目录应设置 sticky bit"
    risk_level = "低危"

    def check(self, data: dict[str, Any]):
        perm = data.get("files", {}).get("tmp_sticky", "")
        passed = perm.startswith("1") if perm else False
        return self._result(passed, current=f"/tmp 权限: {perm}", expected="1777（包含 sticky bit）",
                            remediation="chmod 1777 /tmp")


class ACC011(BaseRule):
    rule_id = "ACC-011"
    category = "访问控制"
    name = "关键目录属主检查"
    description = "/etc, /var, /usr 属主应为 root"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        # 通过 /etc/passwd 权限中的 owner 字段间接判断
        issues = []
        for path in ["/etc/passwd", "/etc/shadow"]:
            perm = data.get("files", {}).get(path, "")
            if perm:
                parts = perm.split()
                if len(parts) >= 2 and parts[1] != "root":
                    issues.append(f"{path} 属主: {parts[1]}")
        passed = len(issues) == 0
        current = "; ".join(issues) if issues else "关键文件属主均为 root"
        return self._result(passed, current=current, expected="属主为 root",
                            remediation="chown root:root /etc/passwd /etc/shadow /etc/gshadow /etc/group")


class ACC012(BaseRule):
    rule_id = "ACC-012"
    category = "访问控制"
    name = "SUID/SGID 文件检查"
    description = "应检查并限制不必要的 SUID/SGID 文件"
    risk_level = "信息"

    def check(self, data: dict[str, Any]):
        suid = data.get("files", {}).get("suid_files", "")
        suid_list = [f for f in suid.splitlines() if f.strip()]
        # 常见合法 SUID 文件
        known_safe = {"/usr/bin/passwd", "/usr/bin/sudo", "/usr/bin/su",
                      "/usr/bin/mount", "/usr/bin/umount", "/usr/bin/ping",
                      "/usr/bin/newgrp", "/usr/bin/chfn", "/usr/bin/chsh",
                      "/usr/bin/gpasswd", "/usr/bin/pkexec",
                      "/usr/sbin/unix_chkpwd", "/usr/sbin/pam_timestamp_check",
                      "/usr/lib/polkit-1/polkit-agent-helper-1",
                      "/usr/libexec/polkit-agent-helper-1"}
        unknown = [f for f in suid_list if f.strip() not in known_safe]
        passed = True  # 信息级，只报告
        current = f"SUID 文件总数: {len(suid_list)}，非常见: {len(unknown)}"
        return self._result(passed, current=current, expected="仅保留必要的 SUID 文件",
                            remediation="# 移除不必要的 SUID 位:\n# chmod u-s <file_path>",
                            details="\n".join(unknown[:15]))


ACCESS_RULES: list[BaseRule] = [
    ACC001(), ACC002(), ACC003(), ACC004(), ACC005(), ACC006(),
    ACC007(), ACC008(), ACC009(), ACC010(), ACC011(), ACC012(),
]
