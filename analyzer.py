"""分析引擎 — 探测数据 vs 等保三级规则"""

import logging
from typing import Any

from rules import ALL_RULES, RuleResult

logger = logging.getLogger(__name__)


class Analyzer:
    """安全审计分析器"""

    def __init__(self):
        self.rules = ALL_RULES

    def analyze(self, probe_data: dict[str, Any]) -> dict[str, Any]:
        """对单台服务器执行全部规则检查"""
        if "error" in probe_data:
            return {
                "host": probe_data.get("host", ""),
                "name": probe_data.get("name", ""),
                "error": probe_data["error"],
                "results": [],
            }

        results: list[RuleResult] = []
        for rule in self.rules:
            try:
                result = rule.check(probe_data)
                results.append(result)
            except Exception as e:
                logger.warning(f"[{probe_data.get('name', '')}] 规则 {rule.rule_id} 执行异常: {e}")
                results.append(RuleResult(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    name=rule.name,
                    risk_level=rule.risk_level,
                    passed=False,
                    current_value=f"检查异常: {e}",
                    expected_value="",
                    description=rule.description,
                ))

        # 按风险等级排序
        risk_order = {"高危": 0, "中危": 1, "低危": 2, "信息": 3}
        results.sort(key=lambda r: (r.passed, risk_order.get(r.risk_level, 9)))

        # 统计
        total = len(results)
        passed = sum(1 for r in results if r.passed)
        failed = total - passed
        by_category: dict[str, dict] = {}
        for r in results:
            if r.category not in by_category:
                by_category[r.category] = {"total": 0, "passed": 0, "failed": 0}
            by_category[r.category]["total"] += 1
            if r.passed:
                by_category[r.category]["passed"] += 1
            else:
                by_category[r.category]["failed"] += 1

        by_risk: dict[str, int] = {}
        for r in results:
            if not r.passed:
                by_risk[r.risk_level] = by_risk.get(r.risk_level, 0) + 1

        return {
            "host": probe_data.get("host", ""),
            "name": probe_data.get("name", ""),
            "distro": probe_data.get("distro", ""),
            "system": probe_data.get("system", {}),
            "results": results,
            "stats": {
                "total": total,
                "passed": passed,
                "failed": failed,
                "pass_rate": round(passed / total * 100, 1) if total else 0,
                "by_category": by_category,
                "by_risk": by_risk,
            },
        }
