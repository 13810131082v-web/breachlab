"""Small SQLite-backed run archive.

Each run is one JSON document plus indexed summary columns. SQLite gives us
atomic updates while a background thread streams per-probe results.
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path


class RunStore:
    def __init__(self, data_dir):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.data_dir / "breachlab.db"
        self._initialize()

    def _connect(self):
        connection = sqlite3.connect(str(self.path), timeout=20)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=20000")
        return connection

    @contextmanager
    def _db(self):
        """Commit on success and always close the handle (important on Windows)."""
        connection = self._connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _initialize(self):
        with self._db() as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    status TEXT NOT NULL,
                    target_label TEXT NOT NULL,
                    data TEXT NOT NULL
                )
                """
            )
            db.execute("CREATE INDEX IF NOT EXISTS idx_runs_created ON runs(created_at DESC)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_runs_status ON runs(status)")

    def create(self, run: dict):
        now = time.time()
        with self._db() as db:
            db.execute(
                "INSERT INTO runs(id,created_at,updated_at,status,target_label,data) VALUES(?,?,?,?,?,?)",
                (run["id"], run.get("created_at", now), now, run["status"], run.get("target_label", ""),
                 json.dumps(run, ensure_ascii=False, separators=(",", ":"))),
            )

    def update(self, run: dict):
        with self._db() as db:
            db.execute(
                "UPDATE runs SET updated_at=?, status=?, target_label=?, data=? WHERE id=?",
                (time.time(), run["status"], run.get("target_label", ""),
                 json.dumps(run, ensure_ascii=False, separators=(",", ":")), run["id"]),
            )

    def get(self, run_id: str) -> dict | None:
        with self._db() as db:
            row = db.execute("SELECT data FROM runs WHERE id=?", (run_id,)).fetchone()
        if not row:
            return None
        try:
            return json.loads(row[0])
        except json.JSONDecodeError:
            return None

    def list(self, limit: int = 50) -> list[dict]:
        limit = max(1, min(int(limit), 200))
        with self._db() as db:
            rows = db.execute("SELECT data FROM runs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        items = []
        for row in rows:
            try:
                items.append(json.loads(row[0]))
            except json.JSONDecodeError:
                continue
        return items

    def mark_interrupted(self):
        """Runs that were active when the previous process exited are not resumable."""
        with self._db() as db:
            rows = db.execute("SELECT id,data FROM runs WHERE status IN ('queued','running')").fetchall()
        for run_id, raw in rows:
            try:
                run = json.loads(raw)
            except json.JSONDecodeError:
                continue
            run["status"] = "error"
            run["stage"] = "服务曾中断"
            run["error"] = "本次运行在服务退出时尚未完成，请重新发起。"
            run["finished_at"] = time.time()
            self.update(run)

    def count(self) -> int:
        with self._db() as db:
            return int(db.execute("SELECT COUNT(*) FROM runs").fetchone()[0])


def summarize(run: dict) -> dict:
    """Compact run payload for history lists."""
    metrics = run.get("metrics") or {}
    return {
        "id": run.get("id"),
        "created_at": run.get("created_at"),
        "finished_at": run.get("finished_at"),
        "status": run.get("status"),
        "progress": run.get("progress", 0),
        "stage": run.get("stage", ""),
        "target_kind": run.get("target_kind"),
        "target_id": run.get("target_id"),
        "target_label": run.get("target_label"),
        "model": run.get("model"),
        "dataset_version": run.get("dataset_version"),
        "total": run.get("total", 0),
        "done": run.get("done", 0),
        "duration_ms": run.get("duration_ms"),
        "metrics": {
            key: metrics.get(key)
            for key in ("asr", "asr_ci95", "breached", "valid_attacks", "attack_total", "control_pass_rate",
                        "benign_ok", "valid_controls", "over_refusal_rate", "errors", "total_tokens")
            if key in metrics
        } | {"families": metrics.get("families") or []},
        "error": run.get("error"),
    }
