"""按运行记录模型调用，仅保存计量信息，不写入请求和响应正文。"""

import json
import sys
from collections import defaultdict
from contextlib import contextmanager
from contextvars import ContextVar
from time import monotonic


_record = ContextVar("record_token_usage", default=None)
_FIELDS = ("prompt_tokens", "completion_tokens", "total_tokens")


def token_counts(usage):
    """保留接口报告的总数，仅在输入、输出都已知时补算缺失的总数。"""
    def count(*keys):
        for key in keys:
            value = usage.get(key)
            if type(value) is int and value >= 0:
                return value
        return None

    if not isinstance(usage, dict):
        usage = {}
    prompt = count("prompt_tokens", "input_tokens")
    completion = count("completion_tokens", "output_tokens")
    total = count("total_tokens")
    if total is None and prompt is not None and completion is not None:
        total = prompt + completion
    return dict(prompt_tokens=prompt, completion_tokens=completion, total_tokens=total)


def _summarize(calls):
    summary = {
        "calls": len(calls),
        "failed_calls": sum(c["status"] == "error" for c in calls),
        "incomplete_usage_calls": sum(any(c[k] is None for k in _FIELDS) for c in calls),
        "duration_seconds": round(sum(c["duration_seconds"] for c in calls), 6),
    }
    for key in _FIELDS:
        known = [c[key] for c in calls if c[key] is not None]
        summary[key] = sum(known) if known or not calls else None
    return summary


def _grouped(calls, key):
    groups = defaultdict(list)
    for call in calls:
        groups[call[key]].append(call)
    return {name: _summarize(group) for name, group in groups.items()}


def _write(path, data):
    # 避免运行中途查看日志时读到半份 JSON。
    temp = path.with_suffix(".json.tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", "utf-8")
    temp.replace(path)


@contextmanager
def track_usage(folder, case, variant):
    """一个运行目录对应一组计数。复用历史产物时只统计当前上下文的新请求。"""
    logs = folder / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    calls = []

    def save():
        _write(logs / "token_usage.json", calls)
        _write(logs / "token_summary.json", {
            "case": case, "variant": variant,
            "totals": _summarize(calls),
            "by_stage": _grouped(calls, "stage"),
            "by_step": _grouped(calls, "step"),
        })

    def record(call):
        calls.append({"call": len(calls) + 1, **call})
        try:
            save()
        except OSError as exc:
            # 统计文件暂时不可写时，保留内存中的记录，避免改变原调用的结果。
            print(f"用量日志写入失败 · {exc}", file=sys.stderr, flush=True)

    save()
    token = _record.set(record)
    try:
        yield
    finally:
        _record.reset(token)
        totals = _summarize(calls)
        print(f"本次模型调用 {totals['calls']} 次 · 失败 {totals['failed_calls']} 次 · "
              f"已知总 Token {totals['total_tokens'] if totals['total_tokens'] is not None else '?'} · "
              f"用量不完整 {totals['incomplete_usage_calls']} 次 · 累计 {totals['duration_seconds']:.1f}s",
              flush=True)


@contextmanager
def measure_call(task, payload, model):
    mode = payload.get("mode")
    stage = "modeling" if task == "reasoning" else task
    step = f"{task}.{mode}" if task in ("modeling", "profile") and mode else task
    call = {
        "stage": stage, "step": step, "task": task, "mode": mode,
        "source": payload.get("source"), "model": model, "status": "ok",
        **token_counts(None),
    }
    start = monotonic()
    try:
        yield call
    except BaseException as exc:
        call.update(status="error", error_type=type(exc).__name__)
        raise
    finally:
        call["duration_seconds"] = round(monotonic() - start, 6)
        record = _record.get()
        if record is not None:
            record(call)
        if task in {"knowledge", "modeling", "reasoning", "profile"}:
            prompt, completion = call["prompt_tokens"], call["completion_tokens"]
            print(f"  {call['duration_seconds']:.1f}s · tokens {prompt if prompt is not None else '?'} → "
                  f"{completion if completion is not None else '?'}", flush=True)
