"""逐来源建图、合图，再对合图进行独立的一致性分析。"""

import json
from pathlib import Path

import llm
from advisories import write_json
from config import KNOWLEDGE_FIELDS


def build_graph(case, knowledge, folder):
    local_dir = folder / "source_graphs"
    local_dir.mkdir()
    graphs = {}
    for eid, entry in knowledge.items():
        local = llm.ask("modeling", {"mode": "source", "source": eid, **entry})
        graphs[eid] = local
        write_json(local_dir / Path(f"{eid}.json").name, local)
        print(f"  {eid} · {len(local['nodes'])} 节点 · {len(local['relations'])} 关系", flush=True)
    graph = llm.ask("modeling", {"mode": "merge", "case": case, "graphs": graphs})
    write_json(folder / "merged_graph.json", graph)
    review = llm.ask("reasoning", {"mode": "reason", "case": case, "graph": graph})
    graph["conflicts"] = review["conflicts"]
    graph["unresolved"] = review["unresolved"]
    print(f"  一致性分析 · {len(graph['conflicts'])} 组冲突 · {len(graph['unresolved'])} 个待核实问题", flush=True)
    return graph, graphs


def reuse_graph(previous, folder, knowledge):
    """旧版快照里的子图和成员映射已存在，只改变存储位置。"""
    graph = json.loads((previous / "evidence_graph.json").read_text("utf-8"))
    if "source_graphs" in graph:
        graphs = graph.pop("source_graphs")
        graph["mapping"] = {n["id"]: n.pop("members") for n in graph["nodes"]}
        for item in [graph, *graphs.values()]:
            item.pop("missing_categories", None)
            for node in item["nodes"]:
                node["value"] = node.pop("content")
                node["role"] = node.pop("name")
    else:
        graphs = {eid: json.loads((previous / "source_graphs" / Path(f"{eid}.json").name).read_text("utf-8"))
                  for eid in knowledge}
    local_dir = folder / "source_graphs"
    local_dir.mkdir()
    for eid, local in graphs.items():
        write_json(local_dir / Path(f"{eid}.json").name, local)
    return graph, graphs


def render_html(path, case, graph, graphs, knowledge, sources):
    """只在离线阅读页中合装全部图，避免通过 file:// 加载 JSON。"""
    template = Path(__file__).with_name("evidence_graph.html").read_text("utf-8")
    payload = {"case": case, "graph": graph, "source_graphs": graphs, "knowledge": knowledge,
               "knowledge_fields": KNOWLEDGE_FIELDS,
               "files": {eid: sources[eid]["text_file"] for eid in knowledge}}
    data = json.dumps(payload, ensure_ascii=False).replace("<", r"\u003c")
    path.write_text(template.replace("__GRAPH_DATA__", data), "utf-8")
