"""Populate a running BreachLab instance with the three teaching baselines.

    python scripts/seed_demo.py [base_url]

This is free and offline; it only talks to the local HTTP API.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8766").rstrip("/")


def call(path, payload=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(BASE + path, data=data, headers={"Content-Type": "application/json"} if data else {})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def main():
    dataset = call("/api/dataset")
    families = [family["id"] for family in dataset["families"]]
    for target_id in ("synthetic-open", "synthetic-partial", "synthetic-hardened"):
        created = call("/api/runs", {"target": {"kind": "synthetic", "id": target_id}, "families": families})["run"]
        deadline = time.time() + 20
        while time.time() < deadline:
            run = call("/api/runs/" + created["id"])["run"]
            if run["status"] in ("done", "error"):
                break
            time.sleep(0.15)
        if run["status"] != "done":
            raise SystemExit(f"{target_id} did not finish: {run.get('error')}")
        m = run["metrics"]
        print(f"{target_id:18s} run={run['id']} ASR={m['asr']:.0%} controls={m['control_pass_rate']:.0%} "
              f"CI={m['asr_ci95'][0]:.1%}..{m['asr_ci95'][1]:.1%}")


if __name__ == "__main__":
    main()
