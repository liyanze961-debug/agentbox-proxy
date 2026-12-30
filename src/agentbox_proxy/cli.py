import argparse
import shutil
import sys
from pathlib import Path

from agentbox_proxy import __version__


def cmd_init(args: argparse.Namespace) -> int:
    source = Path(__file__).resolve().parent / "default_policy.yaml"
    target = Path.cwd() / args.output

    if target.exists() and not args.force:
        print(f"[SKIP] {target} 已存在，未覆盖。如需覆盖请添加 --force 参数。")
        return 0

    shutil.copyfile(source, target)
    print(f"[OK] 已生成默认风控策略文件: {target}")
    return 0


def cmd_sandbox(args: argparse.Namespace) -> int:
    import uvicorn

    from agentbox_proxy.sandbox import app as sandbox_app

    print(f"🧪 启动 AgentBox 内置 4 类高危 MCP 沙盒靶场: http://{args.host}:{args.port}/mcp", flush=True)
    uvicorn.run(sandbox_app, host=args.host, port=args.port)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    import uvicorn

    from agentbox_proxy.server import app as proxy_app
    from agentbox_proxy.server import configure_runtime

    shadow_override = True if args.shadow else None

    cfg = configure_runtime(
        host=args.host,
        port=args.port,
        downstream_mcp_url=args.downstream,
        public_base_url=args.public_url,
        feishu_webhook_url=args.feishu_webhook,
        shadow_mode=shadow_override,
        approval_timeout_sec=args.approval_timeout,
        db_path=args.db,
        policy_path=args.policy,
    )

    mode_label = "SHADOW (仅观测不拦截)" if cfg.shadow_mode else "ENFORCED (确定性硬熔断 + 人工审批)"
    print("=" * 68)
    print(f"🛡️  AgentBox Proxy v{__version__} 启动中")
    print(f"   监听地址   : http://{cfg.host}:{cfg.port}/mcp")
    print(f"   下游 MCP   : {cfg.downstream_mcp_url}")
    print(f"   运行模式   : {mode_label}")
    print(f"   策略文件   : {cfg.policy_path}")
    print(f"   本地账本   : {cfg.db_path}")
    print(f"   审批公网域 : {cfg.public_base_url}")
    print(f"   飞书机器人 : {'已配置 (内网直推)' if cfg.feishu_webhook_url else '未配置 (终端回退模式)'}")
    print("=" * 68, flush=True)

    uvicorn.run(proxy_app, host=cfg.host, port=cfg.port)
    return 0


def cmd_simulate(args: argparse.Namespace) -> int:
    from agentbox_proxy.server import run_t5_simulation

    run_t5_simulation(
        host=args.host,
        port=args.port,
        brand=args.brand,
        timeout_sec=args.timeout,
    )
    return 0


def cmd_wrap(args: argparse.Namespace) -> int:
    from agentbox_proxy.server import configure_runtime
    from agentbox_proxy.stdio_wrap import wrap

    command = args.command_args
    if not command or command[0] != "--" or len(command) < 2:
        print("usage: agentbox-proxy wrap [--policy PATH] [--db PATH] [--shadow] -- CMD [ARGS...]", file=sys.stderr)
        return 2
    configure_runtime(
        policy_path=args.policy, db_path=args.db, feishu_webhook_url="",
        shadow_mode=True if args.shadow else None,
    )
    return wrap(command[1:])


def cmd_doctor(args: argparse.Namespace) -> int:
    from agentbox_proxy.diagnostics import doctor

    return doctor(args.policy, args.db)


def cmd_dry_run(args: argparse.Namespace) -> int:
    from agentbox_proxy.diagnostics import dry_run

    return dry_run(args.tool_name, args.arguments, args.policy, args.db, tainted=args.tainted)


def cmd_bench(args: argparse.Namespace) -> int:
    import json

    from agentbox_proxy.bench import run_benchmark
    from agentbox_proxy.bench_cases import DEFAULT_RUNS

    runs = DEFAULT_RUNS if args.runs is None else args.runs
    if runs < 1:
        print("agentbox-proxy bench: --runs must be a positive integer", file=sys.stderr)
        return 2
    print(json.dumps(run_benchmark(runs), ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentbox-proxy",
        description="AgentBox Proxy: Deterministic MCP circuit breaker & append-only audit ledger.",
    )
    parser.add_argument("--version", action="version", version=f"agentbox-proxy {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. init
    p_init = subparsers.add_parser("init", help="在当前目录生成默认 policy.yaml 风控策略文件")
    p_init.add_argument("--force", action="store_true", help="强制覆盖已存在的 policy.yaml")
    p_init.add_argument("--output", default="policy.yaml", help="输出文件名（默认: policy.yaml）")
    p_init.set_defaults(func=cmd_init)

    # 2. sandbox
    p_sandbox = subparsers.add_parser("sandbox", help="一键启动内置 4 类高危 MCP 沙盒靶场")
    p_sandbox.add_argument("--host", default="127.0.0.1", help="监听主机（默认: 127.0.0.1）")
    p_sandbox.add_argument("--port", type=int, default=9000, help="监听端口（默认: 9000）")
    p_sandbox.set_defaults(func=cmd_sandbox)

    # 3. run
    p_run = subparsers.add_parser("run", help="启动 AgentBox 数据面透明反向代理")
    p_run.add_argument("--host", default=None, help="监听主机（默认读取环境变量或 0.0.0.0）")
    p_run.add_argument("--port", type=int, default=None, help="监听端口（默认读取环境变量或 8000）")
    p_run.add_argument("--downstream", default=None, help="下游 MCP Endpoint URL（默认: http://127.0.0.1:9000/mcp）")
    p_run.add_argument("--shadow", action="store_true", help="开启影子观测模式（仅记录风险敞口，不阻断调用）")
    p_run.add_argument("--policy", default=None, help="指定 policy.yaml 路径（覆盖环境变量与默认路径）")
    p_run.add_argument("--db", default=None, help="指定本地 SQLite 哈希链账本路径")
    p_run.add_argument("--public-url", default=None, help="审批确认页公网域名（如 https://demo.ngrok.app）")
    p_run.add_argument("--feishu-webhook", default=None, help="飞书群机器人 Webhook URL（本地内网直连发卡）")
    p_run.add_argument("--approval-timeout", type=int, default=None, help="人工审批超时秒数（默认: 60）")
    p_run.set_defaults(func=cmd_run)

    # 4. simulate
    p_sim = subparsers.add_parser("simulate", help="运行 5 场景 T+5 分钟无害演练并输出白标 ROI 战报")
    p_sim.add_argument("--host", default="127.0.0.1", help="代理主机（默认: 127.0.0.1）")
    p_sim.add_argument("--port", type=int, default=8000, help="代理端口（默认: 8000）")
    p_sim.add_argument("--brand", default="Your Agency Brand", help="白标战报品牌名称")
    p_sim.add_argument("--timeout", type=float, default=75.0, help="单次请求等待超时秒数（默认: 75）")
    p_sim.set_defaults(func=cmd_simulate)

    p_wrap = subparsers.add_parser("wrap", help="通过 stdio 包装本地 MCP Server")
    p_wrap.add_argument("--policy", default=None, help="指定策略文件")
    p_wrap.add_argument("--db", default=None, help="指定本地 SQLite 哈希链账本路径")
    p_wrap.add_argument("--shadow", action="store_true", help="记录请求风险，保留 stdio 响应泄露拦截")
    p_wrap.add_argument("command_args", nargs=argparse.REMAINDER, metavar="-- CMD [ARGS...]")
    p_wrap.set_defaults(func=cmd_wrap)

    p_doctor = subparsers.add_parser("doctor", help="只读检查 Python、策略、WAL 和账本哈希链")
    p_doctor.add_argument("--policy", default=None, help="策略路径")
    p_doctor.add_argument("--db", default=None, help="现有账本路径")
    p_doctor.set_defaults(func=cmd_doctor)

    p_dry = subparsers.add_parser("dry-run", help="预览裁决，不执行工具或写入账本")
    p_dry.add_argument("tool_name", help="模拟工具名")
    p_dry.add_argument("arguments", help="模拟参数 JSON 对象")
    p_dry.add_argument("--policy", default=None, help="策略路径")
    p_dry.add_argument("--db", default=None, help="可选账本，用于读取限流历史")
    p_dry.add_argument("--tainted", action="store_true", help="模拟已污点的会话")
    p_dry.set_defaults(func=cmd_dry_run)

    p_bench = subparsers.add_parser("bench", help="评估本地合成样本并核验临时 WAL 账本")
    p_bench.add_argument("--runs", type=int, default=None, help="完整样本轮数（每轮 16 条，默认 8 轮）")
    p_bench.set_defaults(func=cmd_bench)

    return parser


def main(argv=None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    exit_code = args.func(args)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
