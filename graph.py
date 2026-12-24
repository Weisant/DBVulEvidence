"""图的节点保留引用，正文保存在 evidence.json，避免复制长文本。"""

import networkx as nx
import llm

RELATIONS = {"equivalent", "conflicts", "depends_on", "requires", "precedes", "results_in", "applies_to"}


def overlaps(a, b):
    return all(
        not a.get(k) or not b.get(k) or a[k] == b[k] for k in ("version", "scope", "product", "branch")
    )


def comparable(a, b):
    return (a["field"], a["key"], a["role"]) == (b["field"], b["key"], b["role"]) and overlaps(a, b)


def update(g, case, batch, fresh, claims, cfg):
    if not cfg.enabled("graph"):
        return
    g.add_node(case, kind="vulnerability")
    for doc in batch:
        g.add_node(doc["id"], kind="evidence", file=doc["file"])

    def link(x, y, kind, reason=""):
        g.add_edge(x, y, key=kind, type=kind, reason=reason)
        if kind in {"conflicts", "equivalent"}:
            g.add_edge(y, x, key=kind, type=kind, reason=reason)

    for c in fresh:
        x = c["id"]
        kind = "version" if c["key"].endswith("_version") else c["field"]
        g.add_node(x, kind=kind, **c)
        link(case, x, "associated_with")
        link(c["evidence"], x, "supports")
    new = {c["id"] for c in fresh}
    for a in claims:
        for b in claims:
            x, y = a["id"], b["id"]
            if x == y or not new.intersection((x, y)) or not overlaps(a, b):
                continue
            if comparable(a, b):
                if a["value"] == b["value"]:
                    link(x, y, "equivalent")
                elif a["field"] == "configuration" and a["role"] == "required":
                    link(x, y, "conflicts")
            if (
                a["field"] == b["field"] == "configuration"
                and a["key"] == b["key"]
                and a["role"] in {"required", "observed"}
                and b["role"] == "allowed"
            ):
                link(x, y, "checked_by", "参照参数定义校验合法性")
            if b["key"] == "tested_version" and a.get("version") == b["value"]:
                link(x, y, "applies_to")
            if b["key"] in a.get("depends_on", []):
                link(x, y, "requires" if a["field"] == "reproduction_steps" else "depends_on")
            if b["key"] in a.get("after", []) and b["field"] == "reproduction_steps":
                link(y, x, "precedes" if a["field"] == "reproduction_steps" else "results_in")
    if cfg.llm and fresh:
        pairs = llm.ask("relation", {"new": sorted(new), "claims": claims})["relations"]
        ids = {c["id"] for c in claims}
        for p in pairs:
            x, y, k = p["source"], p["target"], p["type"]
            if x in ids and y in ids and x != y and k in RELATIONS and new.intersection((x, y)):
                link(x, y, k, p["reason"])


def export(g):
    return {
        "nodes": [dict(d, id=x) for x, d in g.nodes(data=True)],
        "edges": [dict(d, source=x, target=y) for x, y, d in g.edges(data=True)],
    }


def render(g, claims, dest):
    """左侧为证据来源，中间为候选，右侧列出带方向的邻接关系。"""
    from PIL import Image, ImageDraw, ImageFont
    from pathlib import Path

    fonts = [
        "C:/Windows/Fonts/msyh.ttc",
        "/System/Library/Fonts/PingFang.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    ]
    font = next((s for s in fonts if Path(s).exists()), "DejaVuSans.ttf")

    def face(size):
        try:
            return ImageFont.truetype(font, size)
        except OSError:
            return ImageFont.load_default(size)

    dark, teal, blue = "#172f48", "#08765e", "#275a91"
    im = Image.new("RGB", (1680, 210 + 98 * max(len(claims), 1)), "white")
    d = ImageDraw.Draw(im)

    def label(x, y, s, w, color=dark, size=26):
        f = face(size)
        if d.textlength(s, font=f) > w:
            while s and d.textlength(s + "…", font=f) > w:
                s = s[:-1]
            s += "…"
        d.text((x, y), s, font=f, fill=color, anchor="lm")

    label(45, 55, str(next(iter(g), "Graph disabled")) + "    /    Evidence graph", 1570, size=36)
    for x, s in [(45, "SOURCE"), (465, "CANDIDATE  /  ROLE"), (1100, "OUTGOING RELATIONS")]:
        label(x, 124, s, 520, blue, 23)
    groups = {}
    if not g:
        label(45, 205, "Graph disabled for this variant", 1450)
    for i, c in enumerate(claims if g else []):
        y = 206 + 98 * i
        x = c["id"]
        groups.setdefault(c["evidence"], []).append(y)
        d.rounded_rectangle((435, y - 40, 1065, y + 40), 10, "#eef4fb")
        label(462, y - 17, x + "   " + c["key"] + "   [" + c["role"] + "]", 586, blue, 24)
        label(462, y + 17, str(c["value"]), 575, size=23)
        links = [f"{k} → {v}" for _, v, k in g.out_edges(x, keys=True)]
        label(1100, y, "    ".join(links) or "—", 546, teal, 23)
    for eid, ys in groups.items():
        mid = (ys[0] + ys[-1]) // 2
        d.rounded_rectangle((36, mid - 36, 317, mid + 36), 10, "#e1f4ee")
        label(49, mid, eid + "   " + g.nodes[eid]["file"], 260, teal, 21)
        d.line([(317, mid), (370, mid)], teal, 3)
        d.line([(370, ys[0]), (370, ys[-1])], teal, 3)
        for y in ys:
            d.line([(370, y), (418, y)], teal, 3)
            d.polygon([(418, y - 7), (431, y), (418, y + 7)], teal)
    im.save(dest)
