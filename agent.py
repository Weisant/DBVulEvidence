"""单代理闭环。每轮只新增一份资料，已访问来源不再请求。"""

import os
import networkx as nx
import llm
import graph
from collector import catalog, collect
from extractor import extract
from fusion import validate, gaps, profile


def choose(issues, available, cfg):
    if cfg.llm:
        answer = llm.ask("agent", {"unresolved": issues, "available": list(available.values())})
        eid = answer["id"]
        if eid is not None and eid not in available:
            raise ValueError("代理返回未列出的证据编号")
        return eid, answer["reason"]
    keys = {i["key"] for i in issues}

    def score(doc):
        return len(keys.intersection(doc.get("topics", [])))

    eid = max(available, key=lambda k: score(available[k]))
    return eid, "按未决字段与资料主题的重合数选择，相同则按目录顺序"


def run(folder, cfg):
    case, sources = catalog(folder)
    evidence, claims, history = {}, [], []
    g = nx.MultiDiGraph()
    replaced = set()
    ids = [k for k, s in sources.items() if s["initial"]]
    reason = "读取初始资料"
    while True:
        batch = collect(folder, sources, ids, evidence)
        fresh = extract(batch, len(claims) + 1, cfg)
        claims.extend(fresh)
        # 仅采信资料清单明确标注的全文替代，旧记录留在审计文件中。
        for source in batch:
            replaced.update(source.get("supersedes", []))
        active = [c for c in claims if c["evidence"] not in replaced]
        retired = {c["id"] for c in claims if c["evidence"] in replaced}
        g.remove_nodes_from(retired | replaced)
        graph.update(g, case, batch, [c for c in fresh if c["id"] not in retired], active, cfg)
        checks = validate(active, g, cfg)
        issues = gaps(active, checks)
        for x in retired:
            checks[x] = {"status": "superseded", "reason": "原资料已被明确替代"}
        history.append(
            dict(
                round=len(history),
                sources=ids,
                reason=reason,
                added=[c["id"] for c in fresh],
                superseded=sorted(replaced),
                unresolved=issues,
            )
        )
        available = {k: v for k, v in sources.items() if k not in evidence}
        if cfg.variant == "direct":
            stop = "direct"
        elif not issues:
            stop = "resolved"
        elif not cfg.enabled("retrieval"):
            stop = "retrieval_disabled"
        elif not available:
            stop = "sources_exhausted"
        elif len(history) - 1 >= cfg.max_rounds:
            stop = "round_limit"
        else:
            eid, reason = choose(issues, available, cfg)
            if eid is not None:
                ids = [eid]
                continue
            stop = "no_relevant_source"
            history[-1]["selection_reason"] = reason
        break
    meta = dict(
        variant=cfg.variant,
        mode="llm" if cfg.llm else "offline",
        model=os.getenv("LLM_MODEL") if cfg.llm else None,
        iterations=len(history) - 1,
        stop_reason=stop,
    )
    history[-1]["stop_reason"] = stop
    return (
        dict(
            evidence=evidence,
            candidates=claims,
            evidence_graph=graph.export(g),
            validation=checks,
            history=history,
            profile=profile(case, active, evidence, checks, issues, meta),
        ),
        g,
    )
