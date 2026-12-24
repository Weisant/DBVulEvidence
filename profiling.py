"""读图并根据 overview 选源，必要时一次核对第一阶段的 details。"""

import json
from pathlib import Path

import llm
from advisories import write_json
from config import KNOWLEDGE_FIELDS


PROFILE_SCHEMA = {
    "overview": "",
    "details": {field: [] for field in KNOWLEDGE_FIELDS},
}


def resume_analysis(run):
    """复用首次选源结果。旧版初稿及未决问题交给 analyze 选源。"""
    nested = (run / "intermediate").is_dir()
    log = run / ("logs/history.json" if nested else "review_history.json")
    first = json.loads(log.read_text("utf-8"))[0]
    if first["mode"] == "analyze":
        if first["requests"]:
            return {"requests": first["requests"]}
        return json.loads((run / "profile.json").read_text("utf-8"))

    draft = (run / "intermediate" if nested else run) / "profile_draft.json"
    profile = json.loads(draft.read_text("utf-8"))
    if first["next_action"] == "finish":
        return profile
    return {"draft": profile, "questions": first["review_requests"]}


def build_profile(case, graph, knowledge, sources, folder, max_rounds, draft_run=None):
    logs = folder / "logs"
    raw = logs / "responses"
    raw.mkdir(parents=True)
    history = []
    context = {"case": case, "schema": PROFILE_SCHEMA, "graph": graph}

    def ask(mode, **data):
        name = f"{len(history) + 1:03d}-{mode}.txt"
        result = llm.ask("profile", {"mode": mode, **context, **data}, raw_path=raw / name)
        event = {"mode": mode, "response": "responses/" + name}
        if mode == "analyze":
            event["requests"] = result.get("requests", [])
        else:
            event["sources"] = list(data["details"])
        history.append(event)
        write_json(logs / "history.json", history)
        return result

    current = resume_analysis(draft_run) if draft_run and max_rounds else {}
    if current and "draft" not in current:
        history.append({"mode": "analyze", "from_run": draft_run.name, "requests": current.get("requests", [])})
        write_json(logs / "history.json", history)
    else:
        overviews = {eid: item["overview"] for eid, item in knowledge.items()} if max_rounds else {}
        current = ask("analyze", overviews=overviews, **current)

    if max_rounds and current.get("requests"):
        requests = current["requests"]
        details = {r["source"]: knowledge[r["source"]]["details"] for r in requests}
        current = ask("finalize", requests=requests, details=details)

    if not isinstance(current.get("overview"), str) or not isinstance(current.get("details"), dict):
        raise ValueError("画像应包含字符串 overview 和对象 details")
    write_json(folder / "profile.json", current)
    template = Path(__file__).with_name("profile.html").read_text("utf-8")
    files = {eid: sources[eid]["text_file"] for eid in knowledge}
    data = {"case": case, "overview": current["overview"], "details": current["details"],
            "labels": KNOWLEDGE_FIELDS, "files": files}
    payload = json.dumps(data, ensure_ascii=False).replace("<", r"\u003c")
    (folder / "profile.html").write_text(template.replace("__PROFILE_DATA__", payload), "utf-8")
