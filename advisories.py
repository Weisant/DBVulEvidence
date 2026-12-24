"""归档公开资料，调度原文切片、证据图和文献画像。"""

import json
import re
import shutil
import zlib
from datetime import datetime, timezone
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import urljoin
from uuid import uuid4

import llm
from advisory_sources import canonical, publication_blocks, snapshot
from token_usage import track_usage

CVE_MODES = ("full", "collect-only", "extract-only", "model-only", "profile-only", "resume-profile")


def write_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", "utf-8")


def read_entry(source, raw, case):
    """读取公告原文和结构化字段，保留 JSON 指针，另外登记一级引用。"""
    data = json.loads(raw)
    blocks, references = {}, []

    def add_block(path, value):
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        if not text.strip():
            return
        blocks[path] = text

    def read_refs(path, values):
        for i, ref in enumerate(values or []):
            if not isinstance(ref, dict):
                ref = {"url": ref}
            references.append({"source": source["id"], "locator": f"{path}/{i}",
                               "url": ref.get("url"), "tags": ref.get("tags", [])})

    if source["id"] == "E1":
        meta = data["cveMetadata"]
        if meta["cveId"] != case:
            raise ValueError("入口编号不符")
        source.update(state=meta["state"], updated=meta.get("dateUpdated"))
        if meta["state"] != "PUBLISHED":
            source["status"] = meta["state"].lower()
            return blocks, references
        add_block("/cveMetadata", meta)
        containers = data["containers"]
        publishers = [("cna", containers["cna"])]
        publishers.extend((f"adp/{i}", v) for i, v in enumerate(containers.get("adp", [])))
        for name, obj in publishers:
            base = "/containers/" + name
            read_refs(base + "/references", obj.get("references", []))
            for key, value in obj.items():
                if key in {"references", "x_legacyV4Record", "exploits"}:
                    continue
                if key == "affected":
                    for i, item in enumerate(value):
                        add_block(f"{base}/{key}/{i}", item)
                elif key == "descriptions":
                    for i, item in enumerate(value):
                        add_block(f"{base}/{key}/{i}/value", item["value"])
                else:
                    add_block(f"{base}/{key}", value)
    else:
        found = next(((i, v["cve"]) for i, v in enumerate(data["vulnerabilities"]) if v["cve"]["id"] == case), None)
        if found is None:
            source["status"] = "not_found"
            return blocks, references
        i, record = found
        base = f"/vulnerabilities/{i}/cve"
        source.update(state=record.get("vulnStatus"), updated=record.get("lastModified"))
        if source["state"] == "Rejected":
            source["status"] = "rejected"
            return blocks, references
        read_refs(base + "/references", record.get("references", []))
        for key, value in record.items():
            if key == "references":
                continue
            if key == "descriptions":
                for j, desc in enumerate(value):
                    add_block(f"{base}/descriptions/{j}/value", desc["value"])
            elif key == "configurations":
                for j, config in enumerate(value):
                    add_block(f"{base}/configurations/{j}", config)
            else:
                add_block(f"{base}/{key}", value)
    return blocks, references


def text_batches(blocks, limit=12000):
    batch, size = {}, 0
    for locator, text in blocks.items():
        while text:
            end = len(text)
            if end > limit:
                boundary = text.rfind("\n", 0, limit)
                if boundary == -1:
                    boundary = text.rfind(" ", 0, limit)
                end = boundary + 1 if boundary >= limit // 2 else limit
            piece, text = text[:end], text[end:]
            if locator in batch:
                yield batch
                batch, size = {}, 0
            if batch and size + len(piece) > limit:
                yield batch
                batch, size = {}, 0
            batch[locator] = piece
            size += len(piece)
    if batch:
        yield batch


def describe_source(source, blocks):
    """一次提交当前来源的全部归档文本，直接保存模型返回的概述和原文切片。"""
    source["llm_text_chars"] = 0
    result = llm.ask("knowledge", {
        "source": source["id"], "content_scope": source["content_scope"], "text": blocks,
    })
    source["llm_text_chars"] = sum(map(len, blocks.values()))
    return result


SOURCE_ERRORS = (ValueError, LookupError, TypeError, OSError, HTTPException, EOFError, zlib.error)


def record_error(source, exc):
    source["status"] = "error"
    source["error"] = f"HTTP {exc.code}" if isinstance(exc, HTTPError) else str(exc)


def save_blocks(folder, source, blocks):
    if blocks is None:
        source["status"] = "unsupported_format"
        return
    source["text_chars"] = sum(len(value) for value in blocks.values())
    name = source["id"] + ".text.json"
    write_json(folder / name, blocks)
    source.update(text_file=name, status="read" if any(v.strip() for v in blocks.values()) else "no_readable_text")


def collect_entry(case, source, folder):
    """分别存档官方记录和详情页。任一请求失败时仍处理另一份响应。"""
    refs, page_refs = [], []
    page = source["page"]
    try:
        raw = snapshot(source, folder)
        blocks, refs = read_entry(source, raw, case)
        if source["status"] == "registered":
            save_blocks(folder, source, blocks)
    except SOURCE_ERRORS as exc:
        record_error(source, exc)

    try:
        raw = snapshot(page, folder)
        blocks = publication_blocks(raw, page, entry_refs=page_refs)
        save_blocks(folder, page, blocks)
        # 动态页面可能只返回一个空壳，不能当作成功读取了对应编号的公告。
        if not blocks or not re.search(rf"\b{re.escape(case)}\b", blocks.get("body", ""), re.I):
            page["status"] = "no_record_text"
            page_refs = []
    except SOURCE_ERRORS as exc:
        record_error(page, exc)
        page_refs = []

    if source["status"] in {"rejected", "reserved"}:
        return []
    if page["status"] == "read" and source["status"] in {"error", "not_found", "no_readable_text"}:
        source["record_status"] = source["status"]
        if "error" in source:
            source["record_error"] = source.pop("error")
        source.update(status="read", text_file=page["text_file"], text_chars=page["text_chars"])
    return [(source, refs), (page, page_refs)]


def collect_sources(case, folder):
    _, year, number = case.split("-")
    bucket = number[:-3].lstrip("0") or "0"
    entries = [
        (f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{case}.json",
         f"https://www.cve.org/CVERecord?id={case}"),
        (f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds={case}",
         f"https://nvd.nist.gov/vuln/detail/{case}"),
    ]
    sources, by_url, by_content = {}, {}, {}
    groups = []
    for i, (url, page_url) in enumerate(entries, 1):
        eid = f"E{i}"
        page = dict(id=eid + ".page", entry_id=eid, url=page_url, content_scope="page")
        source = dict(id=eid, url=url, level=0, references=[], status="registered", content_scope="entry", page=page)
        sources[eid] = source
        groups.extend(collect_entry(case, source, folder))
        for document in (source, page):
            by_url[document["url"]] = eid
            if "final_url" in document:
                by_url[document["final_url"]] = eid

    # 两个入口都处理完再合并。保留每个来源的原始链接、位置及标签。
    for document, refs in groups:
        for ref in refs:
            try:
                href = ref["url"]
                if not isinstance(href, str) or not href.strip() or href.strip().startswith("#"):
                    raise ValueError("缺少有效链接")
                url = canonical(urljoin(document["final_url"], href.strip()))
            except ValueError as exc:
                sources[ref["source"]].setdefault("invalid_references", []).append({**ref, "error": str(exc)})
                continue
            if url not in by_url:
                eid = f"E{len(sources) + 1}"
                by_url[url] = eid
                sources[eid] = dict(id=eid, url=url, level=1, references=[], status="registered", content_scope="article")
            sources[by_url[url]]["references"].append(ref)

    for eid, source in sources.items():
        if source["level"] == 0:
            continue
        try:
            raw = snapshot(source, folder)
            digest = source["sha256"]
            if digest in by_content:
                original = sources[by_content[digest]]
                source.update(status="duplicate", duplicate_of=original["id"],
                              text_file=original["text_file"], text_chars=original["text_chars"])
                continue
            save_blocks(folder, source, publication_blocks(raw, source))
            if source["status"] == "read":
                by_content[digest] = eid
        except SOURCE_ERRORS as exc:
            record_error(source, exc)
    return sources


def process_sources(sources, folder, process):
    results = {}
    for eid, source in sources.items():
        if source["status"] == "read":
            try:
                blocks = json.loads((folder / source["text_file"]).read_text("utf-8"))
                results[eid] = process(source, blocks)
            except SOURCE_ERRORS as exc:
                record_error(source, exc)
        elif source.get("duplicate_of") in results:
            results[eid] = results[source["duplicate_of"]]
    return results


def reuse_sources(previous, folder, case, *, refresh_html=True):
    """复制归档文件，保留原始取材时间，不覆盖输入或沿用旧图。"""
    previous = previous.resolve()
    sources = json.loads((previous / "evidence.json").read_text("utf-8"))
    entry = sources.get("E1") if isinstance(sources, dict) else None
    if not isinstance(entry, dict) or not str(entry.get("url", "")).endswith(f"/{case}.json"):
        raise ValueError("快照中 E1 的 CVE 编号与 --cve 不符")
    for source in sources.values():
        for part in (source, source.get("page", {})):
            for key in ("file", "text_file"):
                name = part.get(key)
                if not name:
                    continue
                if not re.fullmatch(r"(?:evidence/)?E\d+(?:\.page)?(?:\.text)?\.(json|html|txt|bin)", name):
                    raise ValueError("快照中的归档文件名无效")
                path = (previous / name).resolve()
                if path.parent not in (previous, previous / "evidence"):
                    raise ValueError("归档文件不在当前快照目录内")
                part[key] = path.name
                if refresh_html and key == "text_file" and "file" in part and "html" in part.get("mime", ""):
                    raw = (folder / part["file"]).read_bytes()
                    blocks = publication_blocks(raw, part)
                    write_json(folder / path.name, blocks)
                    part["text_chars"] = len(blocks["body"])
                elif not (folder / path.name).exists():
                    shutil.copyfile(path, folder / path.name)
    return sources


def run_advisory(case, output, cfg, previous=None):
    mode = {"full": "three-stage", "resume-profile": "profile-only"}.get(cfg.variant, cfg.variant)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:10]
    folder = output / case / mode / run_id
    folder.mkdir(parents=True)
    print(f"{case} · 本次输出 → {folder}", flush=True)
    archive = folder / "evidence"
    archive.mkdir()
    if previous:
        sources = reuse_sources(previous, archive, case, refresh_html=mode in ("three-stage", "extract-only"))
    else:
        sources = collect_sources(case, archive)
    for source in sources.values():
        for part in (source, source.get("page", {})):
            for key in ("file", "text_file"):
                if key in part:
                    part[key] = "evidence/" + part[key]
    write_json(folder / "evidence.json", sources)
    if mode == "collect-only":
        print(f"{case} · 归档清单 → {folder / 'evidence.json'}")
        return folder

    with track_usage(folder, case, cfg.variant):
        return _run_stages(case, folder, sources, cfg, mode, previous)


def _run_stages(case, folder, sources, cfg, mode, previous):
    intermediate = folder / "intermediate"
    intermediate.mkdir()
    if mode in ("model-only", "profile-only"):
        prior = previous / "intermediate" if (previous / "intermediate").is_dir() else previous
        knowledge = json.loads((prior / "knowledge.json").read_text("utf-8"))
        print("复用第一阶段提取结果", flush=True)
    else:
        knowledge = process_sources(sources, folder, describe_source)
        write_json(folder / "evidence.json", sources)
        print(f"第一阶段完成 · {len(knowledge)}/{len(sources)} 个来源", flush=True)
    write_json(intermediate / "knowledge.json", knowledge)
    if not knowledge:
        raise ValueError(f"没有可用的来源提取结果，请检查 {folder / 'evidence.json'}")
    if mode == "extract-only":
        print(f"{case} · 原文切片 → {intermediate / 'knowledge.json'}", flush=True)
        return folder

    from modeling import build_graph, render_html, reuse_graph

    if mode == "profile-only":
        graph, graphs = reuse_graph(prior, intermediate, knowledge)
        print("复用第二阶段证据图", flush=True)
    else:
        graph, graphs = build_graph(case, knowledge, intermediate)
        print(f"第二阶段完成 · {len(graph['nodes'])} 个节点 · {len(graph['relations'])} 条关系")
    write_json(intermediate / "evidence_graph.json", graph)
    render_html(folder / "evidence_graph.html", case, graph, graphs, knowledge, sources)
    if mode == "model-only":
        return folder

    from profiling import build_profile

    draft_run = previous if cfg.variant == "resume-profile" else None
    build_profile(case, graph, knowledge, sources, folder, cfg.max_rounds, draft_run)
    print(f"第三阶段完成 → {folder / 'profile.html'}")
    return folder
