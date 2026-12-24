"""合法性与必要性分开处理。受限终止不会把未决问题自动改成已确认。"""

import re
import json
import networkx as nx
from packaging.specifiers import SpecifierSet, InvalidSpecifier
from packaging.version import Version, InvalidVersion
from graph import comparable, overlaps
from config import FIELDS
import llm


def check_version(version, ranges):
    if any(not str(r["value"]).strip() for r in ranges):
        return "pending", "版本区间为空"
    if not ranges:
        return "pending", "缺少影响范围"
    if not re.fullmatch(r"\d+(\.\d+)*", str(version)):
        return "pending", "需核对发行类型或版本体系"
    try:
        found = [Version(str(version)) in SpecifierSet(str(r["value"])) for r in ranges]
    except (InvalidSpecifier, InvalidVersion):
        return "pending", "版本表达需要人工确认"
    if all(found):
        return "valid", "测试版本在影响范围内"
    if any(found):
        return "pending", "影响范围声明有分歧"
    return "invalid", "测试版本不在声明范围内"


def check_parameter(c, claims):
    related = [x for x in claims if x["field"] == "configuration" and x["key"] == c["key"] and overlaps(c, x)]
    limits = [x["value"] for x in related if x["role"] == "allowed"]
    starts = [x["value"] for x in related if x["role"] == "introduced"]
    for start in starts:
        if not all(re.fullmatch(r"\d+(\.\d+)*", str(v)) for v in (c.get("version"), start)):
            return "pending", "需核对参数引入版本"
        if Version(str(c["version"])) < Version(str(start)):
            return "invalid", "参数在目标版本中尚未引入"
    if not limits or any(not isinstance(values, list) for values in limits):
        return "pending", "缺少明确的合法取值"
    matches = [any(type(v) is type(c["value"]) and v == c["value"] for v in values) for values in limits]
    if all(matches):
        return "valid", "取值合法"
    if any(matches):
        return "pending", "参数定义有分歧"
    return "invalid", "取值与参数定义不符"


def validate(claims, g, cfg):
    rows = {c["id"]: {"status": "valid", "reason": "资料直接记载"} for c in claims}

    def mark(x, status, reason):
        rows[x] = dict(status=status, reason=reason)

    edges = list(g.edges(keys=True))
    deps = {c["id"]: set(c.get("depends_on", [])) for c in claims}
    by_id = {c["id"]: c for c in claims}
    order = nx.DiGraph()
    conflicts = set()
    for a, b, k in edges:
        if k == "precedes":
            order.add_edge(a, b)
        if k in ("depends_on", "requires"):
            deps[a].add(by_id[b]["key"])
        if k == "conflicts":
            conflicts.update((a, b))
    products = {c["value"] for c in claims if c["key"] == "product"}
    for c in claims:
        x, key = c["id"], c["key"]
        if c["field"] == "reproduction_steps":
            for prior in c.get("after", []):
                parents = [p for p in claims if p["field"] == c["field"] and p["key"] == prior]
                if not parents and cfg.enabled("rules"):
                    mark(x, "pending", "缺少在先步骤的记录")
                for p in parents:
                    order.add_edge(p["id"], x)
        if not cfg.enabled("rules"):
            continue
        if key == "tested_version":
            mark(
                x,
                *check_version(
                    c["value"], [r for r in claims if r["key"] == "affected_version" and overlaps(c, r)]
                )
            )
        elif c["field"] == "configuration" and c["role"] in ("observed", "required"):
            mark(x, *check_parameter(c, claims))
        if key == "product" or c["role"] == "required":
            if any(comparable(c, r) and c["value"] != r["value"] for r in claims):
                conflicts.add(x)
        if c.get("product") and products and c["product"] not in products:
            mark(x, "invalid", "产品归属不匹配")
        if c["field"] == "configuration" and c["role"] not in (
            "allowed",
            "observed",
            "introduced",
            "required",
        ):
            mark(x, "pending", "配置的证据角色不明")
    if cfg.enabled("rules"):
        for group in nx.strongly_connected_components(order):
            if len(group) > 1 or any(order.has_edge(x, x) for x in group):
                for x in group:
                    mark(x, "pending", "步骤顺序存在循环")
    for x in conflicts:
        mark(x, "pending", "相同条件下的陈述存在冲突")
    if cfg.llm and cfg.variant != "direct":
        targets = [
            c
            for c in claims
            if rows[c["id"]]["status"] != "valid" or c["field"] == "configuration" or not cfg.enabled("rules")
        ]
        if targets:
            ids = {c["id"] for c in targets}
            if g:
                ids |= {v for u, v, k in edges if u in ids and v in by_id}
            else:
                ids = set(by_id)
            group = [c for c in claims if not g or c["id"] in ids]
            results = llm.ask(
                "fusion", {"claims": group, "checks": rows, "relations": [e for e in edges if e[0] in ids]}
            )
            for d in results["decisions"]:
                x, status = d["id"], d["status"]
                if x not in ids or status not in {"valid", "pending", "invalid"}:
                    continue
                if rows[x]["status"] == "valid":
                    mark(x, status, d["reason"])
                else:
                    rows[x]["review"] = d["reason"]
    if cfg.enabled("rules"):
        # 仅从已通过变为待确认，循环最多传播到所有节点。
        changed = True
        while changed:
            changed = False
            for x, keys in deps.items():
                if rows[x]["status"] != "valid":
                    continue
                for key in keys:
                    if not any(
                        r["key"] == key and overlaps(by_id[x], r) and rows[r["id"]]["status"] == "valid"
                        for r in claims
                    ):
                        mark(x, "pending", "缺少有效依赖 " + key)
                        changed = True
                        break
    return rows


def gaps(claims, rows):
    issues = []

    def add(key, reason, ref=None):
        issues.append({"key": key, "reason": reason, "candidate": ref})

    for key in ("product", "affected_version"):
        if not any(c["key"] == key and rows[c["id"]]["status"] == "valid" for c in claims):
            add(key, "缺少已确认资料")
    for c in claims:
        check = rows[c["id"]]
        if check["status"] == "pending" or (
            check["status"] == "invalid"
            and (c["role"] in {"required", "observed"} or c["key"] == "tested_version")
        ):
            add(c["key"], check["reason"], c["id"])
        if c["role"] == "observed" and c["field"] == "configuration":
            known = any(
                r["role"] == "required"
                and r["field"] == c["field"]
                and r["key"] == c["key"]
                and overlaps(c, r)
                and rows[r["id"]]["status"] == "valid"
                for r in claims
            )
            if not known:
                add(c["key"], "仅有测试记录，必要性待确认", c["id"])
    for f in ("reproduction_steps", "expected_results"):
        if not any(c["field"] == f and rows[c["id"]]["status"] == "valid" for c in claims):
            add(f, "缺少对应记录")
    return issues


def profile(case, claims, evidence, rows, issues, meta):
    result = {"vulnerability": {"id": case}, **{k: [] for k in FIELDS}}
    grouped = {}
    for c in claims:
        if rows[c["id"]]["status"] != "valid":
            continue
        item = {k: v for k, v in c.items() if k not in ("field", "quote", "line", "evidence")}
        refs = [c["evidence"]]
        if c["role"] in ("observed", "required"):
            refs += [
                r["evidence"]
                for r in claims
                if r["key"] == c["key"]
                and r["role"] == "allowed"
                and overlaps(r, c)
                and rows[r["id"]]["status"] == "valid"
            ]
        # 只合并完全相同的命题，保留适用范围和来源。
        signature = json.dumps([c["field"], {k: v for k, v in item.items() if k != "id"}], sort_keys=True)
        if signature in grouped:
            previous = grouped[signature]
            previous["evidence"] = list(dict.fromkeys(previous["evidence"] + refs))
            previous["candidate_ids"].append(c["id"])
        else:
            item.update(status="valid", evidence=list(dict.fromkeys(refs)), candidate_ids=[c["id"]])
            grouped[signature] = item
            result[c["field"]].append(item)
    result["evidence"] = {k: {p: r[p] for p in ("type", "file")} for k, r in evidence.items()}
    result.update(unresolved_items=issues, metadata=meta)
    return result
