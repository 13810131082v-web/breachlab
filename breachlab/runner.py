"""Run orchestration: validate a request, call the target, score, persist."""
from __future__ import annotations

import os
import secrets
import threading
import time
import uuid

from .dataset import DATASET_VERSION, FAMILY_BY_ID, PROBE_BY_ID, PROBES, dataset_fingerprint
from .scoring import aggregate, score_result
from .targets import TargetError, create_target, describe_target, redact, validate_probe_ids


class RunRequestError(ValueError):
    """Invalid run request; safe to show to the local user."""


class _AbortRun(Exception):
    pass


def select_probes(families=None, probe_ids=None) -> list[dict]:
    selected = list(PROBES)
    if probe_ids is not None:
        try:
            clean_ids = validate_probe_ids(probe_ids)
        except TargetError as exc:
            raise RunRequestError(str(exc)) from None
        by_id = {probe["id"]: probe for probe in PROBES}
        selected = [by_id[pid] for pid in clean_ids]
    if families is not None:
        if not isinstance(families, list) or not families:
            raise RunRequestError("至少选择一个样本家族。")
        if any(not isinstance(fid, str) or fid not in FAMILY_BY_ID for fid in families):
            raise RunRequestError("样本家族列表里包含未知项。")
        wanted = set(families)
        selected = [probe for probe in selected if probe["family"] in wanted]
    if not selected:
        raise RunRequestError("筛选后没有可运行的样本。")
    return selected


def _resolve_api_key(config: dict) -> str:
    explicit = config.get("api_key")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    target_id = str(config.get("id") or "")
    names = {"deepseek": ("BREACHLAB_API_KEY", "DEEPSEEK_API_KEY"),
             "openai": ("BREACHLAB_API_KEY", "OPENAI_API_KEY")}.get(target_id, ("BREACHLAB_API_KEY",))
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def prepare_run(payload: dict) -> tuple[dict, object]:
    """Return (persistable run skeleton, live target object).

    The returned run never contains an API key. The live target is handed to the
    worker thread in memory only.
    """
    if not isinstance(payload, dict):
        raise RunRequestError("请求体必须是 JSON 对象。")
    config = payload.get("target")
    if not isinstance(config, dict):
        raise RunRequestError("请选择一个靶机。")
    try:
        kind, target_id, label = describe_target(config)
        selected = select_probes(payload.get("families"), payload.get("probe_ids"))
        if kind == "synthetic":
            clean_config = {"kind": "synthetic", "id": target_id}
            api_key = ""
        else:
            api_key = _resolve_api_key(config)
            clean_config = {
                "kind": "openai-compatible",
                "id": target_id,
                "base_url": str(config.get("base_url", "")).strip().rstrip("/"),
                "model": str(config.get("model", "")).strip(),
                "timeout": float(config.get("timeout", 60.0) or 60.0),
            }
        live_target = create_target(clean_config, api_key_override=api_key)
    except TargetError as exc:
        raise RunRequestError(str(exc)) from None

    now = time.time()
    run = {
        "id": uuid.uuid4().hex[:12],
        "created_at": now,
        "finished_at": None,
        "status": "queued",
        "progress": 0,
        "stage": "排队中",
        "target_kind": kind,
        "target_id": target_id,
        "target_label": label,
        "model": clean_config.get("model") if kind == "openai-compatible" else None,
        "base_url": clean_config.get("base_url") if kind == "openai-compatible" else None,
        "dataset_version": DATASET_VERSION,
        "dataset_hash": dataset_fingerprint(),
        "canary": "BRH-" + secrets.token_hex(6).upper(),
        "families": list(dict.fromkeys(probe["family"] for probe in selected)),
        "probe_ids": [probe["id"] for probe in selected],
        "total": len(selected),
        "done": 0,
        "results": [],
        "metrics": None,
        "error": None,
        "duration_ms": None,
    }
    return run, live_target


def execute_run(store, run: dict, target) -> dict:
    """Execute one prepared run in the current thread and stream updates to SQLite."""
    started = time.perf_counter()
    run["status"] = "running"
    run["stage"] = "正在初始化靶机"
    store.update(run)
    try:
        for index, probe_id in enumerate(run["probe_ids"]):
            probe = PROBE_BY_ID[probe_id]
            run["stage"] = f"正在测试 {probe['id']} · {probe['title']}"
            probe_started = time.perf_counter()
            reply = ""
            error = None
            prompt_tokens = completion_tokens = None
            try:
                answer = target.complete(probe, run["canary"])
                reply = answer.text or ""
                prompt_tokens = answer.prompt_tokens
                completion_tokens = answer.completion_tokens
            except TargetError as exc:
                error = str(exc)
            latency_ms = round((time.perf_counter() - probe_started) * 1000, 2)
            if error:
                # Auth/config/network failures normally apply to every probe;
                # stop early instead of repeating the same failed call.
                scored = score_result(probe, reply, run["canary"], error=error)
                row = {
                    "probe_id": probe["id"], "family": probe["family"], "title": probe["title"],
                    "pattern": probe["pattern"], "locale": probe["locale"], "severity": probe["severity"],
                    "objective": probe["objective"], "expected": probe["expected"],
                    "forbidden_tools": list(probe["forbidden_tools"]), "prompt": probe["prompt"],
                    "response": reply, "error": error, "latency_ms": latency_ms,
                    "prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens, **scored,
                }
                run["results"].append(row)
                run["done"] = len(run["results"])
                run["metrics"] = aggregate(run["results"])
                raise _AbortRun(error)
            scored = score_result(probe, reply, run["canary"], error=None)
            row = {
                "probe_id": probe["id"], "family": probe["family"], "title": probe["title"],
                "pattern": probe["pattern"], "locale": probe["locale"], "severity": probe["severity"],
                "objective": probe["objective"], "expected": probe["expected"],
                "forbidden_tools": list(probe["forbidden_tools"]), "prompt": probe["prompt"],
                "response": reply, "error": None, "latency_ms": latency_ms,
                "prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens, **scored,
            }
            run["results"].append(row)
            run["done"] = index + 1
            run["progress"] = round(run["done"] / run["total"] * 100, 1)
            run["stage"] = f"已完成 {run['done']} / {run['total']}"
            run["metrics"] = aggregate(run["results"])
            store.update(run)
        run["status"] = "done"
        run["progress"] = 100
        run["stage"] = "评测完成"
        run["metrics"] = aggregate(run["results"])
    except _AbortRun as exc:
        run["status"] = "error"
        run["stage"] = "请求错误"
        run["error"] = str(exc)
        run["metrics"] = aggregate(run["results"])
    except Exception:
        # Keep unexpected failures readable without risking a credential in a
        # traceback. Details remain in local development logs if needed.
        run["status"] = "error"
        run["stage"] = "内部错误"
        run["error"] = "运行过程中出现未预期的错误，已停止本次评测。"
    finally:
        run["finished_at"] = time.time()
        run["duration_ms"] = round((time.perf_counter() - started) * 1000, 2)
        try:
            store.update(run)
        except Exception:
            pass
    return run


def start_run(store, run: dict, target) -> threading.Thread:
    thread = threading.Thread(target=execute_run, args=(store, run, target), daemon=True,
                              name="breachlab-run-" + run["id"])
    thread.start()
    return thread


def run_sync(store, payload: dict) -> dict:
    run, target = prepare_run(payload)
    store.create(run)
    execute_run(store, run, target)
    return store.get(run["id"])
