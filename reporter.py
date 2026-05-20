"""报告生成模块 — Word + Excel"""

import os
import logging
from datetime import datetime
from typing import Any

from docx import Document
from docx.shared import Inches, Pt, Cm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

from rules.base import RuleResult

logger = logging.getLogger(__name__)

RISK_COLORS = {
    "高危": RGBColor(0xDC, 0x26, 0x26),  # 红
    "中危": RGBColor(0xEA, 0x58, 0x0C),  # 橙
    "低危": RGBColor(0xCA, 0x8A, 0x04),  # 黄
    "信息": RGBColor(0x25, 0x63, 0xEB),  # 蓝
}

RISK_FILLS_XL = {
    "高危": PatternFill(start_color="FFCCCC", end_color="FFCCCC", fill_type="solid"),
    "中危": PatternFill(start_color="FFE0CC", end_color="FFE0CC", fill_type="solid"),
    "低危": PatternFill(start_color="FFF3CC", end_color="FFF3CC", fill_type="solid"),
    "信息": PatternFill(start_color="CCE5FF", end_color="CCE5FF", fill_type="solid"),
}

PASS_FILL = PatternFill(start_color="D5F5E3", end_color="D5F5E3", fill_type="solid")
FAIL_FILL = PatternFill(start_color="FADBD8", end_color="FADBD8", fill_type="solid")
HEADER_FILL = PatternFill(start_color="2C3E50", end_color="2C3E50", fill_type="solid")
HEADER_FONT = Font(bold=True, color="FFFFFF", size=11)
THIN_BORDER = Border(
    left=Side(style="thin"), right=Side(style="thin"),
    top=Side(style="thin"), bottom=Side(style="thin"),
)


class Reporter:
    """报告生成器"""

    def __init__(self, output_dir: str = "./reports"):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.date_str = datetime.now().strftime("%Y年%m月%d日")

    def generate_all(self, all_results: list[dict[str, Any]]) -> tuple[str, str]:
        """生成 Word + Excel 报告，返回文件路径"""
        word_path = self.generate_word(all_results)
        excel_path = self.generate_excel(all_results)
        return word_path, excel_path

    # ==================== Word 报告 ====================

    def generate_word(self, all_results: list[dict[str, Any]]) -> str:
        doc = Document()

        # 页面边距
        for section in doc.sections:
            section.top_margin = Cm(2.54)
            section.bottom_margin = Cm(2.54)
            section.left_margin = Cm(3.17)
            section.right_margin = Cm(3.17)

        # 默认字体
        style = doc.styles["Normal"]
        style.font.name = "宋体"
        style.font.size = Pt(10.5)
        style.element.rPr.rFonts.set(qn("w:eastAsia"), "宋体")

        self._word_cover(doc, all_results)
        self._word_summary(doc, all_results)

        for i, result in enumerate(all_results):
            if "error" in result:
                self._word_error_section(doc, result)
            else:
                self._word_server_section(doc, result, i + 1)

        self._word_remediation_appendix(doc, all_results)

        path = os.path.join(self.output_dir, f"等保三级安全审计报告_{self.timestamp}.docx")
        doc.save(path)
        logger.info(f"Word 报告已生成: {path}")
        return path

    def _word_cover(self, doc: Document, results: list):
        """封面"""
        for _ in range(6):
            doc.add_paragraph()

        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run("等保三级服务器安全审计报告")
        run.font.size = Pt(26)
        run.bold = True
        run.font.color.rgb = RGBColor(0x1A, 0x25, 0x2F)

        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(f"（基于 GB/T 22239-2019 信息安全技术 网络安全等级保护基本要求）")
        run.font.size = Pt(12)
        run.font.color.rgb = RGBColor(0x66, 0x66, 0x66)

        for _ in range(4):
            doc.add_paragraph()

        info = [
            f"审计日期：{self.date_str}",
            f"审计范围：{len(results)} 台服务器",
            f"审计工具：等保三级自动化审计系统 v1.0",
        ]
        for line in info:
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            run = p.add_run(line)
            run.font.size = Pt(12)

        doc.add_page_break()

    def _word_summary(self, doc: Document, results: list):
        """概览汇总"""
        doc.add_heading("一、审计概览", level=1)

        # 汇总表
        table = doc.add_table(rows=1, cols=6)
        table.style = "Table Grid"
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        headers = ["服务器", "IP", "系统", "检查总数", "合规数", "合规率"]
        for i, h in enumerate(headers):
            cell = table.rows[0].cells[i]
            cell.text = h
            for p in cell.paragraphs:
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                for run in p.runs:
                    run.bold = True
                    run.font.size = Pt(9)

        for r in results:
            row = table.add_row()
            stats = r.get("stats", {})
            vals = [
                r.get("name", ""),
                r.get("host", ""),
                r.get("distro", "N/A"),
                str(stats.get("total", 0)),
                str(stats.get("passed", 0)),
                f"{stats.get('pass_rate', 0)}%",
            ]
            for i, v in enumerate(vals):
                cell = row.cells[i]
                cell.text = v
                for p in cell.paragraphs:
                    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    for run in p.runs:
                        run.font.size = Pt(9)

        doc.add_paragraph()

    def _word_server_section(self, doc: Document, result: dict, idx: int):
        """单台服务器审计详情"""
        doc.add_heading(f"{'二三四五六七八九十'[idx - 1] if idx <= 10 else str(idx)}、{result['name']} ({result['host']})", level=1)

        # 基本信息表
        sys_info = result.get("system", {})
        doc.add_heading("服务器基本信息", level=2)
        info_table = doc.add_table(rows=5, cols=2)
        info_table.style = "Table Grid"
        infos = [
            ("主机名", sys_info.get("hostname", "N/A")),
            ("操作系统", result.get("distro", "N/A")),
            ("内核版本", sys_info.get("kernel", "N/A")),
            ("IP 地址", sys_info.get("ip_addr", "N/A")[:60]),
            ("运行时长", sys_info.get("uptime", "N/A")),
        ]
        for i, (k, v) in enumerate(infos):
            info_table.rows[i].cells[0].text = k
            info_table.rows[i].cells[1].text = v
            for cell in info_table.rows[i].cells:
                for p in cell.paragraphs:
                    for run in p.runs:
                        run.font.size = Pt(9)
        doc.add_paragraph()

        # 审计统计
        stats = result.get("stats", {})
        doc.add_heading("审计统计", level=2)
        p = doc.add_paragraph()
        p.add_run(f"检查总数: {stats['total']}  |  合规: {stats['passed']}  |  "
                   f"不合规: {stats['failed']}  |  合规率: {stats['pass_rate']}%")

        by_risk = stats.get("by_risk", {})
        if by_risk:
            p = doc.add_paragraph()
            risk_text = "  |  ".join(f"{k}: {v}项" for k, v in by_risk.items())
            run = p.add_run(f"不合规项风险分布: {risk_text}")
            run.font.size = Pt(9)

        doc.add_paragraph()

        # 不合规项详细列表
        failed = [r for r in result["results"] if not r.passed]
        if failed:
            doc.add_heading("不合规项详情", level=2)
            table = doc.add_table(rows=1, cols=6)
            table.style = "Table Grid"
            headers = ["规则ID", "类别", "检查项", "风险等级", "当前状态", "修复命令"]
            for i, h in enumerate(headers):
                cell = table.rows[0].cells[i]
                cell.text = h
                for p in cell.paragraphs:
                    for run in p.runs:
                        run.bold = True
                        run.font.size = Pt(8)

            for r in failed:
                row = table.add_row()
                vals = [r.rule_id, r.category, r.name, r.risk_level,
                        r.current_value[:80], r.remediation[:120]]
                for i, v in enumerate(vals):
                    cell = row.cells[i]
                    cell.text = v
                    for p in cell.paragraphs:
                        for run in p.runs:
                            run.font.size = Pt(7.5)
                            if i == 3 and r.risk_level in RISK_COLORS:
                                run.font.color.rgb = RISK_COLORS[r.risk_level]

        # 合规项列表（简要）
        passed_list = [r for r in result["results"] if r.passed]
        if passed_list:
            doc.add_paragraph()
            doc.add_heading("合规项列表", level=2)
            table = doc.add_table(rows=1, cols=4)
            table.style = "Table Grid"
            for i, h in enumerate(["规则ID", "类别", "检查项", "当前状态"]):
                cell = table.rows[0].cells[i]
                cell.text = h
                for p in cell.paragraphs:
                    for run in p.runs:
                        run.bold = True
                        run.font.size = Pt(8)
            for r in passed_list:
                row = table.add_row()
                for i, v in enumerate([r.rule_id, r.category, r.name, r.current_value[:80]]):
                    cell = row.cells[i]
                    cell.text = v
                    for p in cell.paragraphs:
                        for run in p.runs:
                            run.font.size = Pt(8)

        doc.add_page_break()

    def _word_error_section(self, doc: Document, result: dict):
        """连接失败的服务器"""
        doc.add_heading(f"{result.get('name', '')} ({result.get('host', '')})", level=1)
        p = doc.add_paragraph()
        run = p.add_run(f"⚠️ {result['error']}")
        run.font.color.rgb = RGBColor(0xDC, 0x26, 0x26)
        doc.add_page_break()

    def _word_remediation_appendix(self, doc: Document, all_results: list):
        """附录：修复命令汇总"""
        doc.add_heading("附录：修复命令汇总", level=1)
        doc.add_paragraph("以下命令可直接复制执行，请根据实际环境调整后使用。")

        for result in all_results:
            if "error" in result:
                continue
            doc.add_heading(f"{result['name']} ({result['host']})", level=2)
            failed = [r for r in result["results"] if not r.passed and r.remediation]
            if not failed:
                doc.add_paragraph("无需修复。")
                continue
            for r in failed:
                p = doc.add_paragraph()
                run = p.add_run(f"# [{r.risk_level}] {r.rule_id} - {r.name}")
                run.bold = True
                run.font.size = Pt(9)
                run.font.color.rgb = RISK_COLORS.get(r.risk_level, RGBColor(0, 0, 0))
                p = doc.add_paragraph()
                run = p.add_run(r.remediation)
                run.font.size = Pt(8)
                run.font.name = "Consolas"

    # ==================== Excel 报告 ====================

    def generate_excel(self, all_results: list[dict[str, Any]]) -> str:
        wb = Workbook()

        self._excel_overview(wb, all_results)
        self._excel_details(wb, all_results)
        self._excel_remediation(wb, all_results)

        # 删除默认 Sheet
        if "Sheet" in wb.sheetnames:
            del wb["Sheet"]

        path = os.path.join(self.output_dir, f"等保三级安全审计报告_{self.timestamp}.xlsx")
        wb.save(path)
        logger.info(f"Excel 报告已生成: {path}")
        return path

    def _style_header(self, ws, row: int, cols: int):
        """样式：表头行"""
        for col in range(1, cols + 1):
            cell = ws.cell(row=row, column=col)
            cell.fill = HEADER_FILL
            cell.font = HEADER_FONT
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = THIN_BORDER

    def _auto_width(self, ws):
        """自动列宽"""
        for col in ws.columns:
            max_len = 0
            col_letter = get_column_letter(col[0].column)
            for cell in col:
                try:
                    val = str(cell.value or "")
                    # 中文字符算2宽度
                    length = sum(2 if ord(c) > 127 else 1 for c in val)
                    max_len = max(max_len, min(length, 60))
                except:
                    pass
            ws.column_dimensions[col_letter].width = max_len + 4

    def _excel_overview(self, wb: Workbook, results: list):
        """Sheet1: 概览"""
        ws = wb.create_sheet("概览", 0)
        headers = ["服务器名称", "IP 地址", "操作系统", "检查总数", "合规数",
                    "不合规数", "合规率", "高危", "中危", "低危"]
        for i, h in enumerate(headers, 1):
            ws.cell(row=1, column=i, value=h)
        self._style_header(ws, 1, len(headers))

        for row_idx, r in enumerate(results, 2):
            stats = r.get("stats", {})
            by_risk = stats.get("by_risk", {})
            vals = [
                r.get("name", ""),
                r.get("host", ""),
                r.get("distro", "N/A"),
                stats.get("total", 0),
                stats.get("passed", 0),
                stats.get("failed", 0),
                f"{stats.get('pass_rate', 0)}%",
                by_risk.get("高危", 0),
                by_risk.get("中危", 0),
                by_risk.get("低危", 0),
            ]
            for col, v in enumerate(vals, 1):
                cell = ws.cell(row=row_idx, column=col, value=v)
                cell.border = THIN_BORDER
                cell.alignment = Alignment(horizontal="center", vertical="center")
                # 高危标红
                if col == 8 and isinstance(v, int) and v > 0:
                    cell.fill = PatternFill(start_color="FFCCCC", end_color="FFCCCC", fill_type="solid")
                    cell.font = Font(bold=True, color="CC0000")

        ws.auto_filter.ref = ws.dimensions
        ws.freeze_panes = "A2"
        self._auto_width(ws)

    def _excel_details(self, wb: Workbook, results: list):
        """Sheet2: 详细结果"""
        ws = wb.create_sheet("详细结果")
        headers = ["服务器", "IP", "规则ID", "类别", "检查项", "风险等级",
                    "结果", "当前值", "期望值", "修复命令"]
        for i, h in enumerate(headers, 1):
            ws.cell(row=1, column=i, value=h)
        self._style_header(ws, 1, len(headers))

        row = 2
        for r in results:
            if "error" in r:
                continue
            for item in r.get("results", []):
                vals = [
                    r["name"], r["host"], item.rule_id, item.category,
                    item.name, item.risk_level,
                    "✅ 合规" if item.passed else "❌ 不合规",
                    item.current_value[:100], item.expected_value[:100],
                    item.remediation[:200] if not item.passed else "",
                ]
                for col, v in enumerate(vals, 1):
                    cell = ws.cell(row=row, column=col, value=v)
                    cell.border = THIN_BORDER
                    cell.alignment = Alignment(vertical="center", wrap_text=True)
                    # 条件格式
                    if col == 7:
                        cell.fill = PASS_FILL if item.passed else FAIL_FILL
                    if col == 6 and not item.passed:
                        cell.fill = RISK_FILLS_XL.get(item.risk_level, PatternFill())
                row += 1

        ws.auto_filter.ref = ws.dimensions
        ws.freeze_panes = "A2"
        self._auto_width(ws)

    def _excel_remediation(self, wb: Workbook, results: list):
        """Sheet3: 修复清单"""
        ws = wb.create_sheet("修复清单")
        headers = ["服务器", "IP", "规则ID", "风险等级", "检查项", "当前状态", "修复命令"]
        for i, h in enumerate(headers, 1):
            ws.cell(row=1, column=i, value=h)
        self._style_header(ws, 1, len(headers))

        row = 2
        for r in results:
            if "error" in r:
                continue
            failed = [item for item in r.get("results", []) if not item.passed]
            for item in failed:
                vals = [
                    r["name"], r["host"], item.rule_id, item.risk_level,
                    item.name, item.current_value[:80], item.remediation,
                ]
                for col, v in enumerate(vals, 1):
                    cell = ws.cell(row=row, column=col, value=v)
                    cell.border = THIN_BORDER
                    cell.alignment = Alignment(vertical="center", wrap_text=True)
                    if col == 4:
                        cell.fill = RISK_FILLS_XL.get(item.risk_level, PatternFill())
                row += 1

        ws.auto_filter.ref = ws.dimensions
        ws.freeze_panes = "A2"
        self._auto_width(ws)
