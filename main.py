"""示例：python main.py DEMO-001"""

import argparse
import json
import re
from contextlib import nullcontext
from pathlib import Path
import llm
from advisories import CVE_MODES, run_advisory
from config import ROOT, VARIANTS, Config
from token_usage import track_usage


def save(folder, dest, cfg):
    from agent import run
    from graph import render

    with track_usage(dest, folder.name, cfg.variant) if cfg.llm else nullcontext():
        files, graph = run(folder, cfg)
    dest.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (dest / f"{name}.json").write_text(json.dumps(content, ensure_ascii=False, indent=2) + "\n", "utf-8")
    render(graph, [c for c in files["candidates"] if c["id"] in graph], dest / "evidence_graph.png")
    result = files["profile"]
    print(
        folder.name, result["metadata"]["stop_reason"], "未决问题", len(result["unresolved_items"]), "→", dest
    )


def main():
    p = argparse.ArgumentParser(description="DBEvidence · 数据库漏洞资料静态标注与证据融合")
    p.add_argument("case", nargs="?", help="本地资料目录名")
    p.add_argument("--cve", help="分别读取 CVE List、NVD 和它们直接引用的资料")
    p.add_argument("--all", action="store_true", help="遍历数据目录下的案例")
    p.add_argument("--data", type=Path, default=ROOT / "data")
    p.add_argument("--output", type=Path, default=ROOT / "output")
    p.add_argument("--variant", choices=(*VARIANTS, *CVE_MODES[1:]), default="full",
                   help="CVE 默认提取原文切片、构建证据图并生成画像。collect-only 仅归档，extract-only 仅生成来源概述和切片，model-only 复用提取结果构图，profile-only 复用提取结果和图生成画像，resume-profile 复用第三阶段首次决策")
    p.add_argument("--from-run", type=Path, help="使用已有 CVE 运行目录的本地快照，在新目录中输出结果")
    p.add_argument("--max-rounds", type=int, default=3, help="本地案例最多补读轮数，默认 3。CVE 画像设为 0 时只读图，正数允许一次合并回查")
    p.add_argument("--llm", action="store_true", help="将选中资料发送至配置的模型接口")
    args = p.parse_args()
    if not args.cve and (args.variant in CVE_MODES[1:] or args.from_run):
        p.error("CVE 专用模式和 --from-run 需要 --cve")
    if args.variant in ("model-only", "profile-only", "resume-profile") and not args.from_run:
        p.error(f"{args.variant} 需要 --from-run 指向前一阶段的运行目录")
    if args.from_run and args.variant == "collect-only":
        p.error("collect-only 不读取已有快照")
    if args.variant == "collect-only" and args.llm:
        p.error("collect-only 不调用模型，不能同时指定 --llm")
    if args.max_rounds < 0:
        p.error("max-rounds 应为非负整数")
    if args.variant in {"direct", "no-source"} and not args.llm:
        p.error("direct 和 no-source 需要 --llm，离线模式不调用提示词")
    cfg = Config(args.variant, args.max_rounds, args.llm or (args.cve is not None and args.variant != "collect-only"))
    if args.cve is not None:
        case = args.cve.strip().upper()
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", case):
            p.error("--cve 需要完整的 CVE 编号")
        if args.case or args.all or args.variant not in CVE_MODES:
            p.error(f"--cve 只接受 {', '.join(CVE_MODES)}，不能同时指定本地案例或 --all")
    if cfg.llm:
        try:
            llm.configure()
        except ValueError as exc:
            p.error(str(exc))
    if args.cve is not None:
        try:
            run_advisory(case, args.output, cfg, args.from_run)
        except (OSError, ValueError, RuntimeError) as exc:
            p.exit(1, f"处理失败 · {exc}\n")
        return
    folders = sorted(f for f in args.data.iterdir() if f.is_dir()) if args.all else [args.data / (args.case or "DEMO-001")]
    for folder in folders:
        mode = "llm" if args.llm else "offline"
        save(folder, args.output / folder.name / mode / args.variant, cfg)


if __name__ == "__main__":
    main()
