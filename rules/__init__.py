"""等保三级安全检查规则"""

from .base import BaseRule, RuleResult
from .identity import IDENTITY_RULES
from .access import ACCESS_RULES
from .audit import AUDIT_RULES
from .intrusion import INTRUSION_RULES
from .malware import MALWARE_RULES
from .integrity import INTEGRITY_RULES

ALL_RULES: list[BaseRule] = (
    IDENTITY_RULES + ACCESS_RULES + AUDIT_RULES +
    INTRUSION_RULES + MALWARE_RULES + INTEGRITY_RULES
)

__all__ = ["BaseRule", "RuleResult", "ALL_RULES"]
