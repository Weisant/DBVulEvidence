"""离线模式识别示例句式或 claims 标注。自由文本使用 --llm。"""

import json
import re
import llm
from config import FIELDS

FOCUS = {
    "advisory": "产品及影响版本",
    "nvd": "产品及影响版本",
    "report": "测试事实、初始状态和观测",
    "poc": "已有测试记录的描述",
    "patch": "修复前后差异",
    "regression": "修复后的预期行为",
    "documentation": "合法取值及适用版本",
    "supplement": "明确的必要条件",
}


def local_claims(text):
    if text.startswith("{"):
        return json.loads(text).get("claims", [])
    rows = []
    for line in text.splitlines():
        s = line.strip().rstrip("。")

        def add(field, key, value, role="fact", **attrs):
            rows.append(dict(field=field, key=key, value=value, role=role, quote=s, **attrs))

        if m := re.fullmatch(r"产品为 (.+)", s):
            add(FIELDS[0], "product", m[1])
        elif m := re.fullmatch(r"受影响正式版为 (\S+) 至 (\S+)", s):
            add(FIELDS[0], "affected_version", f">={m[1]},<={m[2]}", release="stable")
        elif m := re.fullmatch(r"测试版本为 (\S+)", s):
            add(FIELDS[0], "tested_version", m[1])
        elif m := re.fullmatch(r"版本 (\S+) 支持参数 (\S+)，可开启或关闭", s):
            add(FIELDS[1], m[2], [True, False], "allowed", version=m[1])
        elif m := re.fullmatch(r"版本 (\S+) (测试时|要求)参数 (\S+) (开启|关闭)", s):
            role = "observed" if m[2] == "测试时" else "required"
            add(FIELDS[1], m[3], m[4] == "开启", role, version=m[1])
        elif m := re.fullmatch(r"(初始状态|前提条件|阶段名称|预期现象)为 (.+)", s):
            field = dict(zip(["初始状态", "前提条件", "阶段名称", "预期现象"], FIELDS[2:]))[m[1]]
            add(field, field, m[2])
    return rows


def normalize(row, source, number):
    quote = row["quote"].strip()
    if not quote or quote not in source["text"] or row["field"] not in FIELDS:
        raise ValueError(f"{source['id']} 引文或分类无效: {quote[:60]}")
    value = row["value"]
    if row["key"] == "product" and str(value).lower() in ("postgres", "postgresql"):
        value = "PostgreSQL"
    pos = source["text"].index(quote)
    return {
        **row,
        "value": value,
        "id": f"C{number}",
        "evidence": source["id"],
        "role": row.get("role", "fact"),
        "key": row["key"].strip(),
        "quote": quote,
        "line": source["text"].count("\n", 0, pos) + 1,
    }


def extract(batch, start, cfg):
    result = []
    if cfg.variant == "direct":
        docs = {s["id"]: s["text"] for s in batch}
        rows = llm.ask("direct", {"fields": FIELDS, "documents": docs})["claims"]
        index = {s["id"]: s for s in batch}
        return [normalize(r, index[r["evidence"]], start + i) for i, r in enumerate(rows)]
    for source in batch:
        if cfg.llm:
            payload = {"text": source["text"], "fields": FIELDS}
            if cfg.enabled("source"):
                payload["focus"] = FOCUS.get(source["type"], "复现要素")
            rows = llm.ask("extract", payload)["claims"]
        else:
            rows = local_claims(source["text"])
        for row in rows:
            result.append(normalize(row, source, start + len(result)))
    return result
