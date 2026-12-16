"""監視の画面向けのルーター（統計の参照・後片付け・WebSocket での配信）。"""
import asyncio
import json
import os
import pathlib
import time

from fastapi import APIRouter, WebSocket

router = APIRouter(prefix="/monitor", tags=["monitor"])

JOBS_DIR = pathlib.Path(os.environ.get("LAB_JOBS_DIR", "/app/data/jobs"))
STATS = {"started_at": time.time(), "requests_total": 0, "jobs_done": 0, "jobs_failed": 0, "cleanups": 0}


def snapshot() -> dict:
    jobs_on_disk = sum(1 for _ in JOBS_DIR.glob("*.json")) if JOBS_DIR.exists() else 0
    return {
        "type": "stats",
        "uptime_s": round(time.time() - STATS["started_at"], 1),
        "requests_total": STATS["requests_total"],
        "jobs_done": STATS["jobs_done"],
        "jobs_failed": STATS["jobs_failed"],
        "jobs_on_disk": jobs_on_disk,
        "cleanups": STATS["cleanups"],
    }


@router.get("/stats")
async def stats() -> dict:
    return snapshot()


@router.post("/actions/cleanup")
async def cleanup() -> dict:
    """破壊的な操作：終わったジョブの記録を消し、カウンタを0に戻す。"""
    removed = 0
    for path in JOBS_DIR.glob("*.json"):
        try:
            job = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if job.get("status") in ("done", "failed"):
            path.unlink(missing_ok=True)
            removed += 1
    STATS.update(requests_total=0, jobs_done=0, jobs_failed=0)
    STATS["cleanups"] += 1
    return {"removed_jobs": removed, "cleanups": STATS["cleanups"]}


@router.websocket("/ws")
async def monitor_ws(websocket: WebSocket) -> None:
    """統計を1秒ごとに配信する。"""
    await websocket.accept()
    try:
        while True:
            await websocket.send_json(snapshot())
            await asyncio.sleep(1.0)
    except Exception:  # noqa: BLE001  切断されたら終える
        return
