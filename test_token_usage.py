"""使用内存中的接口响应和临时目录，不联网，不读取真实密钥。"""

import io
import json
import os
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import llm
from advisories import run_advisory, write_json
from config import Config
from main import save
from token_usage import track_usage


def response(answer, usage=None, finish="stop"):
    text = answer if isinstance(answer, str) else json.dumps(answer)
    data = {"choices": [{"message": {"content": text}, "finish_reason": finish}]}
    if usage is not None:
        data["usage"] = usage
    return io.BytesIO(json.dumps(data).encode())


def read_logs(folder):
    logs = folder / "logs"
    return (json.loads((logs / "token_usage.json").read_text("utf-8")),
            json.loads((logs / "token_summary.json").read_text("utf-8")))


class TokenUsageTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, LLM_BASE_URL="https://example.invalid",
                         LLM_MODEL="test-model", LLM_API_KEY="private-key")
        env.start()
        self.addCleanup(env.stop)
        transport = patch("llm.urlopen")
        self.send = transport.start()
        self.addCleanup(transport.stop)
        output = redirect_stdout(io.StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def test_three_stages_and_resume(self):
        case = "CVE-2099-0001"
        snapshot = self.root / "snapshot"
        snapshot.mkdir()
        sources = {}
        for eid in ("E1", "E2"):
            name = f"{eid}.text.json"
            sources[eid] = dict(id=eid, url=f"https://example.invalid/{eid}/{case}.json",
                                content_scope="entry", text_file=name, status="read")
            write_json(snapshot / name, {"body": "private-input"})
        write_json(snapshot / "evidence.json", sources)

        entry = {"overview": "private-output", "details": "test"}
        graph = {"nodes": [], "relations": []}
        review = {"conflicts": [], "unresolved": []}
        request = {"requests": [{"source": "E1", "question": "test"}]}
        profile = {"overview": "done", "details": {}}
        answers = [entry, entry, graph, graph, graph, review, request, profile]
        self.send.side_effect = [response(a, {"prompt_tokens": i, "completion_tokens": 2})
                                 for i, a in enumerate(answers, 1)]
        with patch("token_usage.monotonic", side_effect=range(16)):
            run = run_advisory(case, self.root, Config(llm=True), snapshot)
        calls, summary = read_logs(run)
        self.assertEqual([c["call"] for c in calls], list(range(1, 9)))
        self.assertEqual([c["source"] for c in calls[:4]], ["E1", "E2", "E1", "E2"])
        self.assertEqual(summary["totals"], {
            "calls": 8, "failed_calls": 0, "incomplete_usage_calls": 0, "duration_seconds": 8,
            "prompt_tokens": 36, "completion_tokens": 16, "total_tokens": 52,
        })
        self.assertEqual({k: v["total_tokens"] for k, v in summary["by_stage"].items()},
                         {"knowledge": 7, "modeling": 26, "profile": 19})
        self.assertEqual({k: v["calls"] for k, v in summary["by_step"].items()},
                         {"knowledge": 2, "modeling.source": 2, "modeling.merge": 1,
                          "reasoning": 1, "profile.analyze": 1, "profile.finalize": 1})
        self.assertNotIn("private-", json.dumps([calls, summary]))

        self.send.side_effect = [response(profile, {"input_tokens": 8, "output_tokens": 0})]
        resumed = run_advisory(case, self.root, Config("resume-profile", llm=True), run)
        new_calls, new_summary = read_logs(resumed)
        self.assertEqual([c["step"] for c in new_calls], ["profile.finalize"])
        self.assertEqual(new_summary["totals"]["total_tokens"], 8)
        self.assertEqual(read_logs(run), (calls, summary))

        self.send.side_effect = [response(profile)]
        completed = run_advisory(case, self.root, Config("profile-only", llm=True), run)
        self.assertIsNone(read_logs(completed)[1]["totals"]["total_tokens"])
        reused = run_advisory(case, self.root, Config("resume-profile", llm=True), completed)
        self.assertEqual(read_logs(reused)[0], [])
        self.assertEqual(read_logs(reused)[1]["totals"]["total_tokens"], 0)

    def test_failures_are_saved_before_propagating(self):
        self.send.side_effect = [
            response("invalid", {"prompt_tokens": 10, "completion_tokens": 3, "total_tokens": 14}),
            response("truncated", {"total_tokens": 5}, finish="length"),
            TimeoutError("private-error"),
        ]
        with self.assertRaises(TimeoutError), track_usage(self.root, "test", "full"):
            with self.assertRaises(json.JSONDecodeError):
                llm.ask("knowledge", {})
            self.assertEqual(read_logs(self.root)[1]["totals"]["total_tokens"], 14)
            with self.assertRaisesRegex(ValueError, "截断"):
                llm.ask("knowledge", {})
            llm.ask("knowledge", {})
        calls, summary = read_logs(self.root)
        self.assertEqual([c["error_type"] for c in calls], ["JSONDecodeError", "ValueError", "TimeoutError"])
        self.assertEqual(calls[1]["finish_reason"], "length")
        self.assertIsNone(calls[2]["total_tokens"])
        self.assertNotIn("private-error", json.dumps(calls))
        self.assertEqual(summary["totals"]["failed_calls"], 3)
        self.assertEqual(summary["totals"]["incomplete_usage_calls"], 2)
        self.assertEqual(summary["totals"]["total_tokens"], 19)

    @patch("graph.render")
    def test_local_cases_are_independent(self, render):
        self.send.side_effect = [response({"claims": []}, {"total_tokens": n}) for n in (7, 11)]
        for name, total in (("one", 7), ("two", 11)):
            folder = self.root / name
            folder.mkdir()
            (folder / "report.txt").write_text("sample", "utf-8")
            dest = self.root / "output" / name
            save(folder, dest, Config("direct", llm=True))
            calls, summary = read_logs(dest)
            self.assertEqual([c["task"] for c in calls], ["direct"])
            self.assertEqual(summary["totals"]["total_tokens"], total)
            self.assertEqual(summary["case"], name)
            save(folder, dest / "offline", Config())
            self.assertFalse((dest / "offline" / "logs").exists())
