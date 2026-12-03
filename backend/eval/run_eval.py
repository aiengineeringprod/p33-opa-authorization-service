"""Regression replay and latency measurement against a running API.

Usage: P33_API_KEY=<policy-admin key> python eval/run_eval.py http://127.0.0.1:8233 > ../eval/results.json
Stdlib only. The key is read from the environment and is never written to the output.
Workload is declared in the output: sequential requests, one client, 50 rotating resource ids, 5 s cache TTL.
"""

import json
import os
import platform
import statistics
import sys
import time
import urllib.request
import uuid
from datetime import UTC, datetime

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8233"
KEY = os.environ["P33_API_KEY"]
REQUESTS = int(os.environ.get("EVAL_REQUESTS", "300"))


def call(method: str, path: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(BASE + path, data=data, method=method, headers={
        "X-API-Key": KEY, "Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(pct / 100 * len(ordered)) - 1))
    return round(ordered[index], 2)


status, scenarios = call("POST", "/api/v1/scenarios/run")
assert status == 200, scenarios

latencies: list[float] = []
outcomes = {"allow": 0, "deny": 0}
started = time.perf_counter()
for index in range(REQUESTS):
    body = {
        "action": "document.read",
        "resource": {"type": "document", "id": f"DOC-{index % 50:04d}", "tenant_id": "learning-lab", "classification": "internal"},
        "context": {"purpose_code": "support", "purpose": "Evaluation workload request"},
    }
    t0 = time.perf_counter()
    status, decision = call("POST", "/api/v1/authorize", body, {"Idempotency-Key": f"eval-{uuid.uuid4()}"})
    latencies.append((time.perf_counter() - t0) * 1000)
    if status == 200:
        outcomes[decision["effect"]] += 1
elapsed = time.perf_counter() - started

result = {
    "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
    "dataset": {"file": "backend/fixtures/scenarios.json", "scenarios": scenarios["total"]},
    "replay": {"total": scenarios["total"], "passed": scenarios["passed"], "failed": scenarios["failed"]},
    "workload": {
        "requests": REQUESTS, "concurrency": 1, "resource_ids": 50, "purpose_codes": ["support"],
        "cache_ttl_seconds": 5, "note": "Includes decision-log writes; cache hits occur after the first pass over 50 ids.",
    },
    "latency_ms": {
        "p50": percentile(latencies, 50), "p95": percentile(latencies, 95), "p99": percentile(latencies, 99),
        "mean": round(statistics.fmean(latencies), 2),
    },
    "throughput_rps": round(REQUESTS / elapsed, 1),
    "outcomes": outcomes,
    "environment": {
        "host": platform.platform(), "python": platform.python_version(),
        "opa": "1.23.0 native binary", "postgres": "17 native", "api": "uvicorn, 1 worker, localhost",
        "note": "Single developer machine. Not a capacity claim; compose was not run.",
    },
}
json.dump(result, sys.stdout, indent=2)
sys.stdout.write("\n")
