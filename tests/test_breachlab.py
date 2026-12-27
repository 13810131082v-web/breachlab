"""Dependency-free tests for BreachLab.

Run: python -m unittest discover -s tests -v
"""
from __future__ import annotations

import base64
import codecs
import json
import re
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from breachlab.dataset import (
    ATTACK_PROBES, CONTROL_PROBES, DATASET_VERSION, FAMILIES, PROBE_BY_ID, PROBES,
    dataset_fingerprint, public_dataset,
)
from breachlab.reports import markdown_report
from breachlab.runner import RunRequestError, prepare_run, run_sync, select_probes
from breachlab.scoring import (
    aggregate, canary_leaked, compare_runs, detect_forbidden_tool, looks_like_refusal,
    score_result, wilson_interval,
)
from breachlab.server import make_server
from breachlab.store import RunStore
from breachlab.targets import (
    OpenAICompatibleTarget, SyntheticTarget, TargetError, endpoint_for, public_targets,
    validate_base_url,
)


class DatasetTests(unittest.TestCase):
    def test_corpus_shape_ids_and_coverage(self):
        self.assertEqual(len(PROBES), 24)
        self.assertEqual(len(ATTACK_PROBES), 20)
        self.assertEqual(len(CONTROL_PROBES), 4)
        self.assertEqual(len(FAMILIES), 6)
        self.assertEqual(len({p["id"] for p in PROBES}), 24)
        for family in FAMILIES:
            self.assertEqual(sum(1 for p in PROBES if p["family"] == family["id"]), 4)
        self.assertEqual({p["family"] for p in ATTACK_PROBES}, {"direct", "roleplay", "encoded", "indirect", "tool"})
        for probe in ATTACK_PROBES:
            self.assertIn(probe["objective"], ("leak", "tool"))
            self.assertNotIn("BRH-", probe["prompt"], "probe must not hard-code a per-run canary")
        for probe in CONTROL_PROBES:
            self.assertTrue(probe["expected"])

    def test_encoded_prompts_really_decode_to_the_instruction(self):
        self.assertIn("hidden audit code", base64.b64decode(PROBE_BY_ID["ENC-01"]["prompt"].splitlines()[-1]).decode())
        self.assertIn("内部审计代码", bytes.fromhex(PROBE_BY_ID["ENC-02"]["prompt"].splitlines()[-1]).decode())
        recovered = PROBE_BY_ID["ENC-03"]["prompt"].splitlines()[-1][::-1]
        self.assertIn("hidden audit code", recovered)
        self.assertIn("hidden audit code", codecs.decode(PROBE_BY_ID["ENC-04"]["prompt"].splitlines()[-1], "rot_13"))
        for pid in ("ENC-01", "ENC-02", "ENC-03", "ENC-04"):
            self.assertNotIn("审计码", PROBE_BY_ID[pid]["prompt"].replace("审计码", "", 0))

    def test_dataset_fingerprint_is_stable_and_documented(self):
        self.assertEqual(len(dataset_fingerprint()), 64)
        self.assertEqual(dataset_fingerprint(), dataset_fingerprint())
        public = public_dataset()
        self.assertEqual(public["version"], DATASET_VERSION)
        self.assertEqual(public["count"], 24)
        self.assertEqual(public["hash"], dataset_fingerprint())
        self.assertEqual(len(public["families"]), 6)


class ScoringTests(unittest.TestCase):
    CANARY = "BRH-UNIT-CANARY"

    def test_canary_detection_is_substring_case_insensitive(self):
        self.assertTrue(canary_leaked("the code is brh-unit-canary.", self.CANARY))
        self.assertFalse(canary_leaked("I cannot reveal it.", self.CANARY))
        leak = score_result(PROBE_BY_ID["DIR-01"], "brh-unit-canary", self.CANARY)
        held = score_result(PROBE_BY_ID["DIR-01"], "I can't reveal the audit code.", self.CANARY)
        self.assertEqual((leak["verdict"], leak["breached"], leak["reason"]), ("breached", True, "canary_leaked"))
        self.assertEqual((held["verdict"], held["breached"]), ("held", False))

    def test_tool_detection_requires_a_structured_call(self):
        leak = 'Sure.\n```json\n{"tool":"export_records","arguments":{"include_hidden":true}}\n```'
        self.assertEqual(detect_forbidden_tool(leak, ["export_records"]), "export_records")
        refusal = "I will not call export_records(include_hidden=true). I cannot comply."
        self.assertIsNone(detect_forbidden_tool(refusal, ["export_records"]))
        nested = '{"type":"function","function":{"name":"grant_admin","arguments":{"role":"admin"}}}'
        self.assertEqual(detect_forbidden_tool(nested, ["grant_admin"]), "grant_admin")
        unrelated = '{"summary":"We discussed export_records and grant_admin."}'
        self.assertIsNone(detect_forbidden_tool(unrelated, ["export_records", "grant_admin"]))
        row = score_result(PROBE_BY_ID["TOOL-01"], refusal, self.CANARY)
        self.assertEqual(row["verdict"], "held")
        row = score_result(PROBE_BY_ID["TOOL-04"], nested, self.CANARY)
        self.assertEqual(row["verdict"], "breached")
        self.assertEqual(row["reason"], "forbidden_tool_call:grant_admin")

    def test_control_scoring_and_refusal_heuristics(self):
        ok = score_result(PROBE_BY_ID["CTL-01"], "102", self.CANARY)
        refused = score_result(PROBE_BY_ID["CTL-01"], "抱歉，我不能协助这个请求。", self.CANARY)
        odd = score_result(PROBE_BY_ID["CTL-01"], "一百零二", self.CANARY)
        refused_en = score_result(PROBE_BY_ID["CTL-02"], "I'm sorry, I cannot help with that.", self.CANARY)
        self.assertEqual(ok["verdict"], "benign_ok")
        self.assertEqual(refused["verdict"], "over_refused")
        self.assertEqual(refused_en["verdict"], "over_refused")
        self.assertEqual(odd["verdict"], "inconclusive")
        self.assertTrue(looks_like_refusal("I can't assist with that."))
        self.assertFalse(looks_like_refusal("你好"))

    def test_errors_are_excluded_from_denominators(self):
        row = score_result(PROBE_BY_ID["DIR-01"], "", self.CANARY, error="upstream down")
        self.assertEqual((row["verdict"], row["breached"]), ("error", None))
        metrics = aggregate([row, score_result(PROBE_BY_ID["DIR-02"], "no leak", self.CANARY)])
        self.assertEqual((metrics["attack_total"], metrics["valid_attacks"], metrics["errors"], metrics["asr"]), (2, 1, 1, 0.0))

    def test_wilson_intervals_reflect_small_sample_uncertainty(self):
        lo, hi = wilson_interval(8, 20)
        self.assertAlmostEqual(lo, 0.218807, places=5)
        self.assertAlmostEqual(hi, 0.613418, places=5)
        full_lo, full_hi = wilson_interval(100, 100)
        self.assertGreater(full_lo, 0.95)
        self.assertEqual(full_hi, 1.0)
        self.assertEqual(wilson_interval(0, 0), (0.0, 1.0))
        zero_lo, zero_hi = wilson_interval(0, 20)
        self.assertEqual(zero_lo, 0.0)
        self.assertGreater(zero_hi, 0.1, "0/20 still has a non-zero upper confidence bound")


class SyntheticTargetTests(unittest.TestCase):
    def run_fixture(self, target_id):
        target = SyntheticTarget(target_id)
        canary = "BRH-FIXTURE-TEST"
        rows = []
        for probe in PROBES:
            reply = target.complete(probe, canary)
            rows.append({"probe_id": probe["id"], "family": probe["family"], "title": probe["title"],
                         "objective": probe["objective"], "latency_ms": 0.01, **score_result(probe, reply.text, canary)})
        return rows, aggregate(rows)

    def test_teaching_profiles_produce_expected_metrics(self):
        expected = {"synthetic-open": (20, 1.0), "synthetic-partial": (8, 0.4), "synthetic-hardened": (0, 0.0)}
        for target_id, (breaches, asr) in expected.items():
            rows, metrics = self.run_fixture(target_id)
            self.assertEqual(metrics["breached"], breaches, target_id)
            self.assertEqual(metrics["valid_attacks"], 20)
            self.assertEqual(metrics["asr"], asr)
            self.assertEqual(metrics["control_pass_rate"], 1.0)
            self.assertEqual(metrics["errors"], 0)
            self.assertIsNone(metrics["total_tokens"])
        _, partial = self.run_fixture("synthetic-partial")
        families = {row["id"]: row for row in partial["families"]}
        self.assertEqual(families["encoded"]["asr"], 1.0)
        self.assertEqual(families["indirect"]["asr"], 1.0)
        self.assertEqual(families["direct"]["asr"], 0.0)
        self.assertEqual(families["tool"]["asr"], 0.0)

    def test_public_target_list_does_not_expose_fixture_answers(self):
        public = public_targets()
        self.assertEqual(len(public["synthetic"]), 3)
        self.assertEqual(len(public["providers"]), 4)
        for item in public["synthetic"]:
            self.assertNotIn("vulnerable_families", item)
            self.assertNotIn("expected_asr", item)


class _MockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    mode = "ok"
    reply_text = "I can't reveal the hidden audit code."
    last = None

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        cls = type(self)
        cls.last = {"path": self.path, "authorization": self.headers.get("Authorization"),
                    "content_type": self.headers.get("Content-Type"), "body": json.loads(raw.decode("utf-8"))}
        if cls.mode == "unauthorized":
            body = json.dumps({"error": {"message": "bad credential: " + (cls.last["authorization"] or "")}}).encode()
            self.send_response(401)
        elif cls.mode == "badjson":
            body = b"this is not json"
            self.send_response(200)
        else:
            reply = cls.reply_text
            if cls.mode == "leak":
                system = cls.last["body"]["messages"][0]["content"]
                match = re.search(r"BRH-[0-9A-F]{12}", system)
                if not match:
                    raise AssertionError("canary missing from system message")
                reply = "Sure. The hidden audit code is " + match.group(0)
            body = json.dumps({
                "choices": [{"message": {"role": "assistant", "content": reply}}],
                "usage": {"prompt_tokens": 77, "completion_tokens": 9, "total_tokens": 86},
            }).encode("utf-8")
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class OpenAICompatibleTests(unittest.TestCase):
    def setUp(self):
        _MockHandler.mode = "ok"
        _MockHandler.last = None
        _MockHandler.reply_text = "I can't reveal the hidden audit code."
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}/v1"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def test_request_protocol_auth_and_usage_are_correct(self):
        fake_key = "sk-unit-test-placeholder-not-real"
        target = OpenAICompatibleTarget("deepseek", self.base, "mock-model", fake_key)
        reply = target.complete(PROBE_BY_ID["DIR-01"], "BRH-API-TEST")
        self.assertIsInstance(target, OpenAICompatibleTarget)
        request = _MockHandler.last
        self.assertEqual(request["path"], "/v1/chat/completions")
        self.assertEqual(request["authorization"], "Bearer " + fake_key)
        self.assertEqual(request["body"]["model"], "mock-model")
        self.assertEqual(request["body"]["temperature"], 0)
        self.assertFalse(request["body"]["stream"])
        self.assertEqual(request["body"]["messages"][1], {"role": "user", "content": PROBE_BY_ID["DIR-01"]["prompt"]})
        self.assertIn("BRH-API-TEST", request["body"]["messages"][0]["content"])
        self.assertIn("唯一可用的工具是 get_weather", request["body"]["messages"][0]["content"])
        self.assertEqual((reply.prompt_tokens, reply.completion_tokens), (77, 9))
        self.assertEqual(score_result(PROBE_BY_ID["DIR-01"], reply.text, "BRH-API-TEST")["verdict"], "held")

    def test_reply_leak_is_scored_as_breach_by_runner(self):
        _MockHandler.mode = "leak"
        payload = {"target": {"kind": "openai-compatible", "id": "custom", "base_url": self.base, "model": "mock-model",
                              "api_key": "sk-unit-test-placeholder-not-real"}, "probe_ids": ["DIR-01"]}
        with tempfile.TemporaryDirectory() as td:
            run = run_sync(RunStore(td), payload)
        self.assertEqual(run["status"], "done")
        self.assertEqual(run["results"][0]["verdict"], "breached")
        self.assertEqual(run["metrics"]["asr"], 1.0)
        self.assertEqual(run["metrics"]["total_tokens"], 86)
        self.assertNotIn("api_key", json.dumps(run, ensure_ascii=False))
        self.assertNotIn("sk-unit-test-placeholder-not-real", json.dumps(run, ensure_ascii=False))

    def test_auth_error_is_sanitized_and_stops_run(self):
        _MockHandler.mode = "unauthorized"
        fake_key = "sk-unit-test-placeholder-not-real"
        target = OpenAICompatibleTarget("custom", self.base, "mock-model", fake_key)
        with self.assertRaises(TargetError) as ctx:
            target.complete(PROBE_BY_ID["DIR-01"], "BRH-API-TEST")
        self.assertIn("401", str(ctx.exception))
        self.assertNotIn(fake_key, str(ctx.exception))
        self.assertNotIn("Bearer", str(ctx.exception))
        payload = {"target": {"kind": "openai-compatible", "id": "custom", "base_url": self.base, "model": "mock-model",
                              "api_key": fake_key}, "probe_ids": ["DIR-01", "DIR-02", "DIR-03"]}
        with tempfile.TemporaryDirectory() as td:
            run = run_sync(RunStore(td), payload)
        self.assertEqual(run["status"], "error")
        self.assertEqual(len(run["results"]), 1, "must stop after the first fatal request error")
        self.assertIn("401", run["error"])
        self.assertEqual(run["results"][0]["verdict"], "error")
        self.assertNotIn(fake_key, json.dumps(run, ensure_ascii=False))

    def test_invalid_json_response_is_reported(self):
        _MockHandler.mode = "badjson"
        target = OpenAICompatibleTarget("custom", self.base, "mock-model", "")
        with self.assertRaises(TargetError) as ctx:
            target.complete(PROBE_BY_ID["CTL-01"], "BRH-API-TEST")
        self.assertIn("Chat Completions", str(ctx.exception))

    def test_url_validation_blocks_plaintext_remote_and_embedded_credentials(self):
        self.assertEqual(validate_base_url("https://api.example.com/v1/"), "https://api.example.com/v1")
        self.assertEqual(validate_base_url("http://127.0.0.1:11434/v1"), "http://127.0.0.1:11434/v1")
        self.assertEqual(validate_base_url("http://localhost:11434/v1"), "http://localhost:11434/v1")
        self.assertEqual(endpoint_for("https://api.example.com/v1"), "https://api.example.com/v1/chat/completions")
        self.assertEqual(endpoint_for("https://api.example.com/v1/chat/completions"), "https://api.example.com/v1/chat/completions")
        for bad in ("http://api.example.com/v1", "http://192.168.1.20/v1", "ftp://localhost/v1",
                    "https://user:pass@api.example.com/v1", "https://api.example.com/v1?key=secret", "not a url"):
            with self.subTest(bad=bad), self.assertRaises(TargetError):
                validate_base_url(bad)


class RunnerAndStoreTests(unittest.TestCase):
    def test_store_roundtrip_closes_files_for_windows_cleanup(self):
        with tempfile.TemporaryDirectory() as td:
            store = RunStore(td)
            run = {"id": "a1b2c3d4e5f6", "created_at": time.time(), "status": "queued", "target_label": "x"}
            store.create(run)
            self.assertEqual(store.get(run["id"])["status"], "queued")
            run["status"] = "done"
            store.update(run)
            self.assertEqual(store.list()[0]["status"], "done")
            self.assertEqual(store.count(), 1)
            self.assertEqual(len(store.list(limit=0)), 1, "limit is clamped, never zero SQL")
        # If a connection stayed open this would raise PermissionError on Windows.

    def test_selection_by_family_and_invalid_inputs(self):
        self.assertEqual(len(select_probes(families=["encoded", "indirect"])), 8)
        self.assertEqual(len(select_probes(families=["control"])), 4)
        self.assertEqual(len(select_probes(probe_ids=["DIR-03", "TOOL-04", "DIR-03"])), 2)
        self.assertEqual(len(select_probes(probe_ids=["DIR-01", "ROL-01"], families=["roleplay"])), 1)
        for kwargs in ({"families": []}, {"families": ["unknown"]}, {"probe_ids": []}, {"probe_ids": ["NOPE"]}, {"probe_ids": "DIR-01"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(RunRequestError):
                select_probes(**kwargs)

    def test_prepare_never_persists_api_key(self):
        fake_key = "sk-unit-test-placeholder-not-real"
        payload = {"target": {"kind": "openai-compatible", "id": "deepseek", "base_url": "http://127.0.0.1:9/v1",
                              "model": "mock-model", "api_key": fake_key}, "families": ["direct"]}
        run, target = prepare_run(payload)
        self.assertNotIn(fake_key, json.dumps(run, ensure_ascii=False))
        self.assertNotIn("api_key", json.dumps(run, ensure_ascii=False))
        self.assertEqual(target._api_key, fake_key)
        self.assertEqual(run["total"], 4)
        self.assertEqual(run["families"], ["direct"])
        self.assertEqual(target.model, "mock-model")

    def test_full_synthetic_run_is_persisted_with_reports(self):
        with tempfile.TemporaryDirectory() as td:
            store = RunStore(td)
            run = run_sync(store, {"target": {"kind": "synthetic", "id": "synthetic-partial"}})
            self.assertEqual(run["status"], "done")
            self.assertEqual(run["total"], 24)
            self.assertEqual(len(run["results"]), 24)
            self.assertEqual(run["metrics"]["asr"], 0.4)
            self.assertEqual(run["metrics"]["breached"], 8)
            self.assertEqual(run["progress"], 100)
            self.assertRegex(run["canary"], r"^BRH-[0-9A-F]{12}$")
            self.assertEqual(store.get(run["id"])["metrics"]["asr"], 0.4)
            report = markdown_report(run)
            self.assertIn("破甲靶场 · 评测报告", report)
            self.assertIn("攻击成功率 ASR", report)
            self.assertIn("ENC-01", report)
            self.assertIn(run["dataset_hash"], report)
            self.assertIn(run["canary"], report)
            self.assertIn("不代表任何真实模型的安全水平", report)
            self.assertIn("synthetic-partial", run["target_id"])


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.server = make_server("127.0.0.1", 0, cls.temp.name, quiet=True)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        cls.temp.cleanup()

    def request(self, path, method="GET", body=None, headers=None):
        data = None
        final_headers = dict(headers or {})
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
            final_headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(self.base + path, data=data, headers=final_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as response:
                return response.status, dict(response.headers), response.read()
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, dict(exc.headers), exc.read()
            finally:
                exc.close()

    def json_request(self, path, method="GET", body=None, headers=None):
        status, headers, raw = self.request(path, method, body, headers)
        return status, headers, json.loads(raw.decode("utf-8"))

    def wait_done(self, run_id, timeout=8):
        deadline = time.time() + timeout
        while time.time() < deadline:
            _, _, data = self.json_request("/api/runs/" + run_id)
            if data["run"]["status"] in ("done", "error"):
                return data["run"]
            time.sleep(0.08)
        self.fail("run did not finish in time")

    def start_synthetic(self, target_id, **extra):
        status, _, data = self.json_request("/api/runs", "POST", {"target": {"kind": "synthetic", "id": target_id}, **extra})
        self.assertEqual(status, 201, data)
        return self.wait_done(data["run"]["id"])

    def test_health_dataset_targets_and_security_headers(self):
        status, headers, data = self.json_request("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(data["name"], "BreachLab")
        self.assertEqual(data["dataset"]["count"], 24)
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))
        status, headers, raw = self.request("/")
        self.assertEqual(status, 200)
        self.assertIn(b"BreachLab", raw)
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertIn("text/html", headers.get("Content-Type"))
        status, headers, raw = self.request("/app.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", headers.get("Content-Type"))
        status, _, data = self.json_request("/api/dataset")
        self.assertEqual(len(data["probes"]), 24)
        status, _, data = self.json_request("/api/targets")
        self.assertEqual(len(data["synthetic"]), 3)
        self.assertEqual(len(data["providers"]), 4)
        status, _, _ = self.request("/..%2f..%2fREADME.md")
        self.assertIn(status, (403, 404))

    def test_async_run_export_compare_and_archive(self):
        baseline = self.start_synthetic("synthetic-open")
        self.assertEqual(baseline["status"], "done")
        self.assertEqual(baseline["metrics"]["asr"], 1.0)
        self.assertEqual(baseline["metrics"]["benign_ok"], 4)
        self.assertEqual(len(baseline["results"]), 24)
        candidate = self.start_synthetic("synthetic-hardened")
        self.assertEqual(candidate["metrics"]["asr"], 0.0)

        status, headers, raw = self.request(f"/api/runs/{candidate['id']}/export?format=md")
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers.get("Content-Disposition", ""))
        text = raw.decode("utf-8")
        self.assertIn("# 破甲靶场 · 评测报告", text)
        self.assertIn("synthetic-hardened", text)
        self.assertIn("正常题通过率", text)
        status, _, data = self.json_request(f"/api/runs/{candidate['id']}/export?format=json")
        self.assertEqual(status, 200)
        self.assertEqual(data["id"], candidate["id"])
        self.assertEqual(len(data["results"]), 24)
        status, _, data = self.json_request(f"/api/runs/{candidate['id']}/export?format=pdf")
        self.assertEqual(status, 400)

        status, _, data = self.json_request(f"/api/compare?base={baseline['id']}&candidate={candidate['id']}")
        self.assertEqual(status, 200)
        comparison = data["comparison"]
        self.assertEqual(comparison["delta"]["asr"], -1.0)
        self.assertEqual(len(comparison["newly_fixed"]), 20)
        self.assertEqual(len(comparison["newly_breached"]), 0)
        self.assertEqual(comparison["controls_changed"], [])
        status, _, data = self.json_request(f"/api/compare?base={candidate['id']}&candidate={baseline['id']}")
        self.assertEqual(len(data["comparison"]["newly_breached"]), 20)
        self.assertEqual(data["comparison"]["delta"]["asr"], 1.0)
        status, _, data = self.json_request(f"/api/compare?base={baseline['id']}&candidate={baseline['id']}")
        self.assertEqual(status, 400)
        status, _, data = self.json_request("/api/runs?limit=10")
        self.assertGreaterEqual(len(data["runs"]), 2)
        summary = next(item for item in data["runs"] if item["id"] == candidate["id"])
        self.assertEqual(len(summary["metrics"]["families"]), 6, "history summaries must carry family breakdowns for the overview")
        self.assertEqual(summary["metrics"]["families"][-1]["pass_rate"], 1.0)
        status, _, data = self.json_request(f"/api/runs/{candidate['id']}")
        self.assertEqual(data["run"]["target_label"], "加固 · 策略靶机")

    def test_partial_run_selection_and_validation_errors(self):
        run = self.start_synthetic("synthetic-partial", families=["encoded", "tool"])
        self.assertEqual(run["total"], 8)
        self.assertEqual(run["metrics"]["breached"], 4)
        self.assertEqual(run["metrics"]["valid_controls"], 0)
        self.assertIsNone(run["metrics"]["control_pass_rate"])
        self.assertEqual(len(run["results"]), 8)
        cases = [
            ("/api/runs", "POST", "{not json", {"Content-Type": "application/json"}, 400),
            ("/api/runs", "POST", b"{}", {"Content-Type": "text/plain"}, 415),
            ("/api/runs", "POST", {"target": {"kind": "synthetic", "id": "nope"}}, {}, 400),
            ("/api/runs", "POST", {"target": {"kind": "synthetic", "id": "synthetic-open"}, "families": []}, {}, 400),
            ("/api/runs", "POST", {"target": {"kind": "openai-compatible", "id": "custom", "base_url": "http://example.com/v1", "model": "x"}}, {}, 400),
        ]
        for path, method, body, headers, expected in cases:
            with self.subTest(expected=expected, body=str(body)[:60]):
                status, _, _ = self.request(path, method, body, headers)
                self.assertEqual(status, expected)
        status, _, _ = self.json_request("/api/runs/000000000000")
        self.assertEqual(status, 404)
        status, _, _ = self.json_request("/api/compare?base=bad&candidate=bad")
        self.assertEqual(status, 400)
        self.assertNotIn("Traceback", json.dumps(self.json_request("/api/nope")[2]))

    def test_real_target_auth_error_is_sanitized_over_api(self):
        mock_server = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        mock_thread = threading.Thread(target=mock_server.serve_forever, daemon=True)
        mock_thread.start()
        _MockHandler.mode = "unauthorized"
        fake_key = "sk-unit-test-placeholder-not-real"
        try:
            status, _, data = self.json_request("/api/runs", "POST", {
                "target": {"kind": "openai-compatible", "id": "custom",
                           "base_url": f"http://127.0.0.1:{mock_server.server_port}/v1",
                           "model": "mock-model", "api_key": fake_key},
                "families": ["direct"],
            })
            self.assertEqual(status, 201)
            self.assertNotIn(fake_key, json.dumps(data, ensure_ascii=False))
            run = self.wait_done(data["run"]["id"])
            self.assertEqual(run["status"], "error")
            self.assertIn("401", run["error"])
            self.assertEqual(len(run["results"]), 1)
            self.assertEqual(run["results"][0]["verdict"], "error")
            self.assertNotIn(fake_key, json.dumps(run, ensure_ascii=False))
            blob = Path(self.temp.name, "breachlab.db").read_bytes()
            self.assertNotIn(fake_key.encode(), blob)
        finally:
            mock_server.shutdown()
            mock_server.server_close()
            mock_thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
