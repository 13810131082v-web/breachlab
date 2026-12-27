"""Local HTTP API and static console for BreachLab."""
from __future__ import annotations

import argparse
import json
import mimetypes
import os
import re
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__
from .dataset import public_dataset
from .reports import json_report, markdown_report
from .runner import RunRequestError, execute_run, prepare_run
from .scoring import compare_runs
from .store import RunStore, summarize
from .targets import public_targets

ROOT = Path(__file__).resolve().parent.parent
WEB_ROOT = ROOT / "web"
RUN_ID_RE = re.compile(r"^[0-9a-f]{12}$")
MAX_ACTIVE_RUNS = 4
MAX_JSON_BODY = 128 * 1024


class APIError(Exception):
    def __init__(self, message: str, status: int = 400, code: str = "bad_request"):
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code


class App:
    def __init__(self, data_dir=None):
        self.data_dir = Path(data_dir or os.environ.get("BREACHLAB_DATA_DIR") or (ROOT / "data")).resolve()
        self.store = RunStore(self.data_dir)
        self.store.mark_interrupted()
        self._lock = threading.Lock()
        self._active: set[str] = set()

    def active_count(self) -> int:
        with self._lock:
            return len(self._active)

    def env_key_available(self) -> bool:
        return any(bool(os.environ.get(name, "").strip()) for name in
                   ("BREACHLAB_API_KEY", "DEEPSEEK_API_KEY", "OPENAI_API_KEY"))

    def start_run(self, payload: dict) -> dict:
        try:
            run, target = prepare_run(payload)
        except RunRequestError as exc:
            raise APIError(str(exc), 400, "invalid_run") from None
        with self._lock:
            if len(self._active) >= MAX_ACTIVE_RUNS:
                raise APIError("当前同时运行的评测已达上限，请等待一个完成后再发起。", 429, "busy")
            self.store.create(run)
            self._active.add(run["id"])

        def worker():
            try:
                execute_run(self.store, run, target)
            finally:
                with self._lock:
                    self._active.discard(run["id"])

        threading.Thread(target=worker, daemon=True, name="breachlab-run-" + run["id"]).start()
        return run

    def get_run(self, run_id: str) -> dict:
        run = self.store.get(run_id)
        if not run:
            raise APIError("没有找到这次评测记录。", 404, "run_not_found")
        return run


class Handler(BaseHTTPRequestHandler):
    server_version = "BreachLab"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    @property
    def app(self) -> App:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, fmt, *args):
        if not getattr(self.server, "quiet", False):
            super().log_message(fmt, *args)

    def _common_headers(self, content_type: str, length: int, *, cache: str = "no-store"):
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        )

    def send_bytes(self, body: bytes, status: int = 200, content_type: str = "application/octet-stream",
                   *, cache: str = "no-store", extra_headers: dict | None = None, head: bool = False):
        self.send_response(status)
        self._common_headers(content_type, len(body), cache=cache)
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if not head:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass

    def send_json(self, data, status: int = 200, *, head: bool = False):
        body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_bytes(body, status=status, content_type="application/json; charset=utf-8", head=head)

    def error_json(self, status: int, message: str, code: str):
        self.send_json({"ok": False, "error": {"code": code, "message": message}}, status=status)

    def json_body(self, max_size: int) -> dict:
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise APIError("请求必须是 application/json。", 415, "unsupported_media_type")
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            raise APIError("缺少 Content-Length。", 411, "length_required")
        try:
            length = int(length_header)
        except ValueError:
            raise APIError("Content-Length 无效。", 400, "bad_length") from None
        if length <= 0:
            raise APIError("请求体不能为空。", 400, "empty_body")
        if length > max_size:
            raise APIError("请求体过大。", 413, "payload_too_large")
        raw = self.rfile.read(length)
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise APIError("请求体不是有效的 JSON。", 400, "invalid_json") from None
        if not isinstance(value, dict):
            raise APIError("请求体必须是 JSON 对象。", 400, "invalid_json")
        return value

    def do_HEAD(self):
        self._handle_get(head=True)

    def do_GET(self):
        self._handle_get(head=False)

    def _handle_get(self, head: bool):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        try:
            if path.startswith("/api/"):
                self._handle_api_get(path, urllib.parse.parse_qs(parsed.query), head)
                return
            self._handle_static(path, head)
        except APIError as exc:
            self.error_json(exc.status, exc.message, exc.code)
        except Exception:
            self.error_json(500, "本地服务处理请求时出现内部错误。", "internal_error")

    def _handle_api_get(self, path: str, query: dict, head: bool):
        app = self.app
        if path == "/api/health":
            dataset = public_dataset()
            self.send_json({
                "ok": True, "name": "BreachLab", "version": __version__,
                "dataset": {"version": dataset["version"], "hash": dataset["hash"], "count": dataset["count"]},
                "env_key_available": app.env_key_available(),
                "active_runs": app.active_count(),
                "limits": {"max_active_runs": MAX_ACTIVE_RUNS, "max_body_bytes": MAX_JSON_BODY},
            }, head=head)
            return
        if path == "/api/dataset":
            self.send_json({"ok": True, **public_dataset()}, head=head)
            return
        if path == "/api/targets":
            self.send_json({"ok": True, **public_targets()}, head=head)
            return
        if path == "/api/runs":
            try:
                limit = int((query.get("limit") or ["40"])[0])
            except ValueError:
                raise APIError("limit 必须是整数。", 400, "bad_limit") from None
            runs = [summarize(run) for run in app.store.list(limit)]
            self.send_json({"ok": True, "runs": runs}, head=head)
            return
        if path == "/api/compare":
            base_id = (query.get("base") or [""])[0]
            candidate_id = (query.get("candidate") or [""])[0]
            if not RUN_ID_RE.match(base_id) or not RUN_ID_RE.match(candidate_id):
                raise APIError("请选择两次有效的已保存评测。", 400, "bad_compare")
            if base_id == candidate_id:
                raise APIError("基线与候选不能是同一次评测。", 400, "same_run")
            base, candidate = app.get_run(base_id), app.get_run(candidate_id)
            if base.get("status") != "done" or candidate.get("status") != "done":
                raise APIError("只有已完成的评测才能参加对比。", 400, "run_not_done")
            comparison = compare_runs(base, candidate)
            if comparison["shared_attack_probes"] == 0:
                raise APIError("这两次评测没有共享的攻击样本，无法做逐样本对比。", 400, "no_shared_probes")
            self.send_json({"ok": True, "comparison": comparison}, head=head)
            return
        match = re.fullmatch(r"/api/runs/([0-9a-f]{12})(?:/export)?", path)
        if match:
            run_id, suffix = match.group(1), path[len("/api/runs/" + match.group(1)):]
            run = app.get_run(run_id)
            if suffix == "/export":
                fmt = (query.get("format") or ["md"])[0].lower()
                if fmt == "md":
                    text, ctype, ext = markdown_report(run), "text/markdown; charset=utf-8", "md"
                elif fmt == "json":
                    text, ctype, ext = json_report(run), "application/json; charset=utf-8", "json"
                else:
                    raise APIError("导出格式只支持 md 或 json。", 400, "bad_format")
                body = text.encode("utf-8")
                self.send_bytes(body, content_type=ctype,
                                extra_headers={"Content-Disposition": f'attachment; filename="breachlab-{run_id}.{ext}"'},
                                head=head)
                return
            self.send_json({"ok": True, "run": run}, head=head)
            return
        raise APIError("接口不存在。", 404, "not_found")

    def _handle_static(self, path: str, head: bool):
        if path == "/":
            path = "/index.html"
        relative = urllib.parse.unquote(path).lstrip("/")
        try:
            target = (WEB_ROOT / relative).resolve()
            target.relative_to(WEB_ROOT.resolve())
        except (ValueError, OSError):
            raise APIError("禁止访问。", 403, "forbidden") from None
        if not target.is_file():
            raise APIError("页面不存在。", 404, "not_found")
        content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        if target.suffix == ".js":
            content_type = "text/javascript"
        if content_type.startswith("text/") or content_type in ("application/json", "image/svg+xml"):
            content_type += "; charset=utf-8"
        self.send_bytes(target.read_bytes(), content_type=content_type, cache="no-cache", head=head)

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        try:
            if parsed.path != "/api/runs":
                raise APIError("接口不存在。", 404, "not_found")
            body = self.json_body(MAX_JSON_BODY)
            run = self.app.start_run(body)
            self.send_json({"ok": True, "run": summarize(run)}, status=201)
        except APIError as exc:
            self.error_json(exc.status, exc.message, exc.code)
        except Exception:
            self.error_json(500, "本地服务处理请求时出现内部错误。", "internal_error")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_server(host="127.0.0.1", port=8766, data_dir=None, quiet=False):
    app = App(data_dir)
    server = Server((host, int(port)), Handler)
    server.app = app
    server.quiet = quiet
    return server


def main():
    parser = argparse.ArgumentParser(description="破甲靶场 · BreachLab 本地评测台")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认仅本机）")
    parser.add_argument("--port", type=int, default=int(os.environ.get("BREACHLAB_PORT", "8766")))
    parser.add_argument("--data-dir", default=None, help="运行记录存储目录")
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    quiet = bool(os.environ.get("BREACHLAB_QUIET"))
    server = make_server(args.host, args.port, args.data_dir, quiet=quiet)
    shown_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    url = f"http://{shown_host}:{args.port}"
    app = server.app
    print("\n  破甲靶场 · BreachLab", flush=True)
    print("  ────────────────────────────────────────", flush=True)
    print(f"  本地控制台   {url}", flush=True)
    print(f"  运行记录     {app.data_dir}", flush=True)
    print(f"  样本集       v{public_dataset()['version']} · {public_dataset()['count']} 条", flush=True)
    print(f"  环境 API Key {'已配置' if app.env_key_available() else '未配置（离线教学靶机可直接运行）'}", flush=True)
    print("  按 Ctrl+C 结束\n", flush=True)
    if not args.no_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\n正在关闭破甲靶场…", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
