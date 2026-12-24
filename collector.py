"""只读取案例目录中的文本资料。目录清单先于正文进入代理。"""

import json

TYPES = {
    "poc": "poc",
    "patch": "patch",
    "regression": "regression",
    "doc": "documentation",
    "advisory": "advisory",
    "nvd": "nvd",
    "report": "report",
    "supplement": "supplement",
}


def catalog(folder):
    manifest = folder / "metadata.json"
    meta = json.loads(manifest.read_text("utf-8-sig")) if manifest.exists() else {}
    entries = meta.get("sources")
    if entries is None:
        entries = []
        for path in sorted(folder.iterdir()):
            if path == manifest or path.suffix.lower() not in {".txt", ".md", ".json", ".diff"}:
                continue
            kind = next((v for k, v in TYPES.items() if path.stem.lower().startswith(k)), "report")
            entries.append(dict(file=path.name, type=kind, initial=kind != "supplement"))
    result = {}
    for i, item in enumerate(entries, 1):
        eid = item.get("id", f"E{i}")
        if eid in result:
            raise ValueError(f"证据编号重复: {eid}")
        result[eid] = {"initial": True, **item, "id": eid}
    if not any(s["initial"] for s in result.values()):
        raise ValueError(f"{folder} 没有初始资料")
    return meta.get("id", folder.name), result


def collect(folder, sources, ids, evidence):
    added = []
    for eid in ids:
        entry = sources[eid]
        path = (folder / entry["file"]).resolve()
        path.relative_to(folder.resolve())
        text = path.read_text("utf-8-sig").strip()
        duplicate = next((k for k, v in evidence.items() if v["text"] == text), None)
        evidence[eid] = {**entry, "text": text, "duplicate_of": duplicate}
        if duplicate is None:
            added.append(evidence[eid])
    return added
