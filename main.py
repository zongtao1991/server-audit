#!/usr/bin/env python3
"""等保三级服务器安全审计工具 — CLI 入口"""

import argparse
import logging
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import yaml
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn

from probe import ServerProbe
from analyzer import Analyzer
from reporter import Reporter

console = Console()
logger = logging.getLogger("server-audit")


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def probe_server(server_conf: dict, timeout: int = 30) -> dict[str, Any]:
    """探测单台服务器"""
    probe = ServerProbe(
        host=server_conf["host"],
        port=server_conf.get("port", 22),
        username=server_conf.get("username", "root"),
        password=server_conf.get("password"),
        key_file=server_conf.get("key_file"),
        timeout=timeout,
        name=server_conf.get("name", server_conf["host"]),
    )
    return probe.probe_all()


def print_summary(all_results: list[dict]):
    """终端打印审计概览"""
    table = Table(title="🔒 等保三级安全审计概览", show_lines=True)
    table.add_column("服务器", style="cyan")
    table.add_column("IP", style="dim")
    table.add_column("系统", style="green")
    table.add_column("总检查", justify="center")
    table.add_column("合规", justify="center", style="green")
    table.add_column("不合规", justify="center", style="red")
    table.add_column("合规率", justify="center")
    table.add_column("🔴高危", justify="center", style="red bold")
    table.add_column("🟠中危", justify="center", style="yellow")

    for r in all_results:
        if "error" in r:
            table.add_row(r.get("name", ""), r.get("host", ""), "❌ 连接失败",
                          "-", "-", "-", "-", "-", "-")
            continue
        stats = r["stats"]
        by_risk = stats.get("by_risk", {})
        rate = stats["pass_rate"]
        rate_style = "green" if rate >= 80 else "yellow" if rate >= 60 else "red"
        table.add_row(
            r["name"], r["host"], r.get("distro", "?"),
            str(stats["total"]),
            str(stats["passed"]),
            str(stats["failed"]),
            f"[{rate_style}]{rate}%[/]",
            str(by_risk.get("高危", 0)),
            str(by_risk.get("中危", 0)),
        )

    console.print(table)


def print_failed_details(all_results: list[dict]):
    """打印不合规项摘要"""
    for r in all_results:
        if "error" in r:
            continue
        failed = [item for item in r["results"] if not item.passed]
        if not failed:
            continue
        console.print(f"\n[bold red]⚠ {r['name']} ({r['host']}) — {len(failed)} 项不合规:[/]")
        detail_table = Table(show_lines=True, width=120)
        detail_table.add_column("ID", width=8)
        detail_table.add_column("风险", width=6, justify="center")
        detail_table.add_column("检查项", width=30)
        detail_table.add_column("当前状态", width=40)
        risk_style = {"高危": "red bold", "中危": "yellow", "低危": "dim", "信息": "blue"}
        for item in failed:
            style = risk_style.get(item.risk_level, "")
            detail_table.add_row(
                item.rule_id,
                f"[{style}]{item.risk_level}[/]",
                item.name,
                item.current_value[:60],
            )
        console.print(detail_table)


def main():
    parser = argparse.ArgumentParser(
        description="等保三级服务器安全审计工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  %(prog)s --config config.yaml              # 批量审计
  %(prog)s --host 10.0.0.1 -u root -p pass   # 单台审计
  %(prog)s --config config.yaml --format word  # 仅生成 Word
  %(prog)s --config config.yaml -o /tmp/       # 指定输出目录
        """,
    )
    parser.add_argument("--config", "-c", help="配置文件路径")
    parser.add_argument("--host", help="单台服务器 IP")
    parser.add_argument("--port", "-P", type=int, default=22, help="SSH 端口（默认 22）")
    parser.add_argument("--username", "-u", default="root", help="SSH 用户名")
    parser.add_argument("--password", "-p", help="SSH 密码")
    parser.add_argument("--key-file", "-k", help="SSH 私钥路径")
    parser.add_argument("--name", "-n", help="服务器显示名称")
    parser.add_argument("--format", "-f", choices=["word", "excel", "all"], default="all",
                        help="报告格式（默认 all）")
    parser.add_argument("--output", "-o", default="./reports", help="输出目录")
    parser.add_argument("--verbose", "-v", action="store_true", help="详细日志")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )

    # 构建服务器列表
    servers: list[dict] = []
    settings: dict = {"timeout": 30, "parallel": 4}

    if args.config:
        config = load_config(args.config)
        servers = config.get("servers", [])
        settings.update(config.get("settings", {}))
    elif args.host:
        servers = [{
            "host": args.host,
            "port": args.port,
            "username": args.username,
            "password": args.password,
            "key_file": args.key_file,
            "name": args.name or args.host,
        }]
    else:
        parser.print_help()
        console.print("\n[red]错误: 请指定 --config 或 --host[/]")
        sys.exit(1)

    if not servers:
        console.print("[red]错误: 无可用服务器[/]")
        sys.exit(1)

    output_dir = args.output or settings.get("output_dir", "./reports")
    parallel = settings.get("parallel", 4)
    timeout = settings.get("timeout", 30)

    # 探测阶段
    console.print(f"\n[bold]🔍 开始探测 {len(servers)} 台服务器...[/]\n")
    all_probe_data: list[dict] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        console=console,
    ) as progress:
        task = progress.add_task("探测中", total=len(servers))

        with ThreadPoolExecutor(max_workers=parallel) as pool:
            futures = {
                pool.submit(probe_server, srv, timeout): srv
                for srv in servers
            }
            for future in as_completed(futures):
                srv = futures[future]
                try:
                    result = future.result()
                    all_probe_data.append(result)
                    status = "✅" if "error" not in result else "❌"
                    console.print(f"  {status} {srv.get('name', srv['host'])}")
                except Exception as e:
                    console.print(f"  ❌ {srv.get('name', srv['host'])}: {e}")
                    all_probe_data.append({
                        "error": str(e),
                        "host": srv["host"],
                        "name": srv.get("name", srv["host"]),
                    })
                progress.advance(task)

    # 分析阶段
    console.print(f"\n[bold]📊 分析中...[/]")
    analyzer = Analyzer()
    all_results = [analyzer.analyze(d) for d in all_probe_data]

    # 终端输出
    print_summary(all_results)
    print_failed_details(all_results)

    # 生成报告
    console.print(f"\n[bold]📝 生成报告...[/]")
    reporter = Reporter(output_dir)

    if args.format in ("word", "all"):
        word_path = reporter.generate_word(all_results)
        console.print(f"  📄 Word: [green]{word_path}[/]")

    if args.format in ("excel", "all"):
        excel_path = reporter.generate_excel(all_results)
        console.print(f"  📊 Excel: [green]{excel_path}[/]")

    console.print(f"\n[bold green]✅ 审计完成！[/]")

    # 返回退出码
    has_critical = any(
        r.get("stats", {}).get("by_risk", {}).get("高危", 0) > 0
        for r in all_results if "error" not in r
    )
    sys.exit(2 if has_critical else 0)


if __name__ == "__main__":
    main()
