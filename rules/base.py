"""规则基类"""

from dataclasses import dataclass, field
from typing import Any


@dataclass
class RuleResult:
    """规则检查结果"""
    rule_id: str
    category: str
    name: str
    risk_level: str  # 高危/中危/低危/信息
    passed: bool
    current_value: str = ""  # 当前配置值
    expected_value: str = ""  # 期望值
    description: str = ""  # 等保要求
    remediation: str = ""  # 修复命令
    details: str = ""  # 补充说明


class BaseRule:
    """规则基类"""
    rule_id: str = ""
    category: str = ""
    name: str = ""
    description: str = ""
    risk_level: str = "中危"

    def check(self, data: dict[str, Any]) -> RuleResult:
        raise NotImplementedError

    def _result(self, passed: bool, current: str = "", expected: str = "",
                remediation: str = "", details: str = "") -> RuleResult:
        return RuleResult(
            rule_id=self.rule_id,
            category=self.category,
            name=self.name,
            risk_level=self.risk_level,
            passed=passed,
            current_value=current,
            expected_value=expected,
            description=self.description,
            remediation=remediation,
            details=details,
        )

    def _get_sshd_value(self, ssh_data: dict, key: str, default: str = "") -> str:
        """从 sshd_config 提取配置值"""
        config = ssh_data.get("sshd_config", "") + "\n" + ssh_data.get("sshd_config_d", "")
        for line in config.splitlines():
            line = line.strip()
            if line.startswith("#") or not line:
                continue
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0].lower() == key.lower():
                return parts[1]
        return default

    def _get_login_defs(self, data: dict, key: str, default: str = "") -> str:
        """从 login.defs 提取值"""
        content = data.get("users", {}).get("login_defs", "") or data.get("password_policy", {}).get("login_defs", "")
        for line in content.splitlines():
            line = line.strip()
            if line.startswith("#") or not line:
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[0] == key:
                return parts[1]
        return default

    def _get_sysctl(self, network: dict, key: str) -> str:
        """提取 sysctl 值"""
        field_name = key.replace(".", "_").replace("net_ipv4_", "").replace("conf_all_", "")
        # 直接匹配 network 字段
        for k, v in network.items():
            if key in str(v):
                parts = str(v).split("=")
                if len(parts) == 2:
                    return parts[1].strip()
        return ""
