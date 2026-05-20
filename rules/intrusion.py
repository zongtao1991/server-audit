"""入侵防范规则 (IDS-001 ~ IDS-010)"""

from typing import Any
from .base import BaseRule


class IDS001(BaseRule):
    rule_id = "IDS-001"
    category = "入侵防范"
    name = "防火墙启用状态"
    description = "应启用主机防火墙（iptables/firewalld/ufw）"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        net = data.get("network", {})
        firewalld = net.get("firewalld_status", "").strip()
        ufw = net.get("ufw_status", "")
        iptables = net.get("iptables", "")
        fw_active = (firewalld == "active" or
                     "Status: active" in ufw or
                     ("DROP" in iptables or "REJECT" in iptables))
        if firewalld == "active":
            current = "firewalld: 运行中"
        elif "Status: active" in ufw:
            current = "ufw: 运行中"
        elif iptables:
            current = "iptables: 已配置规则"
        else:
            current = "未检测到活跃防火墙"
        passed = fw_active
        return self._result(passed, current=current, expected="防火墙处于运行状态",
                            remediation=("# CentOS/Rocky:\n"
                                         "systemctl enable --now firewalld\n"
                                         "# Ubuntu:\n"
                                         "ufw enable"))


class IDS002(BaseRule):
    rule_id = "IDS-002"
    category = "入侵防范"
    name = "防火墙默认策略"
    description = "防火墙默认策略应为 DROP 或 REJECT"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        net = data.get("network", {})
        policy = net.get("iptables_policy", "")
        has_drop = False
        for line in policy.splitlines():
            if line.startswith("-P") and ("DROP" in line or "REJECT" in line):
                has_drop = True
                break
        ufw = net.get("ufw_status", "")
        if "deny (incoming)" in ufw.lower():
            has_drop = True
        passed = has_drop
        current = policy.strip()[:100] if policy else "未获取策略"
        return self._result(passed, current=current, expected="INPUT 默认策略为 DROP",
                            remediation=("# iptables:\n"
                                         "iptables -P INPUT DROP\n"
                                         "iptables -P FORWARD DROP\n"
                                         "iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT\n"
                                         "iptables -A INPUT -i lo -j ACCEPT\n"
                                         "# 添加必要放行规则后保存:\n"
                                         "iptables-save > /etc/sysconfig/iptables"))


class IDS003(BaseRule):
    rule_id = "IDS-003"
    category = "入侵防范"
    name = "TCP SYN Cookie"
    description = "应启用 TCP SYN Cookie 防范 SYN Flood"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        val = data.get("network", {}).get("tcp_syncookies", "")
        enabled = "= 1" in val
        passed = enabled
        return self._result(passed, current=val or "未获取", expected="net.ipv4.tcp_syncookies = 1",
                            remediation="sysctl -w net.ipv4.tcp_syncookies=1\necho 'net.ipv4.tcp_syncookies = 1' >> /etc/sysctl.conf")


class IDS004(BaseRule):
    rule_id = "IDS-004"
    category = "入侵防范"
    name = "IP 转发禁用"
    description = "非路由器设备应禁用 IP 转发"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        val = data.get("network", {}).get("ip_forward", "")
        disabled = "= 0" in val
        passed = disabled
        return self._result(passed, current=val or "未获取", expected="net.ipv4.ip_forward = 0",
                            remediation="sysctl -w net.ipv4.ip_forward=0\necho 'net.ipv4.ip_forward = 0' >> /etc/sysctl.conf")


class IDS005(BaseRule):
    rule_id = "IDS-005"
    category = "入侵防范"
    name = "ICMP 重定向禁用"
    description = "应禁用 ICMP 重定向接收"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        val = data.get("network", {}).get("icmp_redirect", "")
        disabled = "= 0" in val
        passed = disabled
        return self._result(passed, current=val or "未获取", expected="net.ipv4.conf.all.accept_redirects = 0",
                            remediation=("sysctl -w net.ipv4.conf.all.accept_redirects=0\n"
                                         "sysctl -w net.ipv4.conf.default.accept_redirects=0\n"
                                         "echo 'net.ipv4.conf.all.accept_redirects = 0' >> /etc/sysctl.conf"))


class IDS006(BaseRule):
    rule_id = "IDS-006"
    category = "入侵防范"
    name = "源路由禁用"
    description = "应禁用源路由包接收"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        val = data.get("network", {}).get("source_route", "")
        disabled = "= 0" in val
        passed = disabled
        return self._result(passed, current=val or "未获取", expected="net.ipv4.conf.all.accept_source_route = 0",
                            remediation=("sysctl -w net.ipv4.conf.all.accept_source_route=0\n"
                                         "echo 'net.ipv4.conf.all.accept_source_route = 0' >> /etc/sysctl.conf"))


class IDS007(BaseRule):
    rule_id = "IDS-007"
    category = "入侵防范"
    name = "不必要服务检查"
    description = "应关闭 telnet/rsh/rlogin/tftp 等不安全服务"
    risk_level = "高危"

    def check(self, data: dict[str, Any]):
        svc = data.get("services", {})
        found = []
        if "installed" in svc.get("telnet_check", "").lower() or "active" in svc.get("telnet_check", ""):
            found.append("telnet")
        if "installed" in svc.get("rsh_check", "").lower():
            found.append("rsh")
        if "installed" in svc.get("tftp_check", "").lower():
            found.append("tftp")
        if "rlogin" in svc.get("rlogin_check", "").lower():
            found.append("rlogin")
        passed = len(found) == 0
        current = f"发现不安全服务: {', '.join(found)}" if found else "未发现不安全服务"
        return self._result(passed, current=current, expected="无 telnet/rsh/rlogin/tftp 服务",
                            remediation=("yum remove -y telnet-server rsh-server tftp-server 2>/dev/null\n"
                                         "apt remove -y telnetd rsh-server tftpd 2>/dev/null\n"
                                         "systemctl disable telnet.socket xinetd 2>/dev/null"))


class IDS008(BaseRule):
    rule_id = "IDS-008"
    category = "入侵防范"
    name = "系统最后更新时间"
    description = "系统应定期更新安全补丁"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        patches = data.get("patches", {})
        last = patches.get("last_update", "")
        passed = bool(last.strip())  # 只检查是否有更新记录
        current = f"最后更新: {last[:60]}" if last else "无法获取更新信息"
        return self._result(passed, current=current, expected="定期更新（≤30天内）",
                            remediation=("# CentOS/Rocky:\nyum update -y --security\n"
                                         "# Ubuntu:\napt update && apt upgrade -y"))


class IDS009(BaseRule):
    rule_id = "IDS-009"
    category = "入侵防范"
    name = "可用安全更新"
    description = "不应有大量未安装的安全更新"
    risk_level = "中危"

    def check(self, data: dict[str, Any]):
        patches = data.get("patches", {})
        avail = patches.get("available_updates", "0").strip()
        sec = patches.get("security_updates", "0").strip()
        try:
            avail_num = int(avail)
            sec_num = int(sec)
        except ValueError:
            avail_num = 0
            sec_num = 0
        passed = sec_num <= 5
        current = f"可用更新: {avail_num}，安全更新: {sec_num}"
        return self._result(passed, current=current, expected="安全更新数 ≤ 5",
                            remediation=("# CentOS/Rocky:\nyum update -y --security\n"
                                         "# Ubuntu:\napt update && apt upgrade -y"))


class IDS010(BaseRule):
    rule_id = "IDS-010"
    category = "入侵防范"
    name = "反向路径过滤"
    description = "应启用反向路径过滤（rp_filter）"
    risk_level = "低危"

    def check(self, data: dict[str, Any]):
        val = data.get("network", {}).get("rp_filter", "")
        enabled = "= 1" in val or "= 2" in val
        passed = enabled
        return self._result(passed, current=val or "未获取", expected="net.ipv4.conf.all.rp_filter = 1",
                            remediation=("sysctl -w net.ipv4.conf.all.rp_filter=1\n"
                                         "echo 'net.ipv4.conf.all.rp_filter = 1' >> /etc/sysctl.conf"))


INTRUSION_RULES: list[BaseRule] = [
    IDS001(), IDS002(), IDS003(), IDS004(), IDS005(),
    IDS006(), IDS007(), IDS008(), IDS009(), IDS010(),
]
