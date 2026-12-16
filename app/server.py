"""架空のページ取得 API（教材用・127.0.0.1 の演習環境専用）。

URL を取りに行って本文を Markdown 風の文字列にして返す最小の API。監視の画面向けのルーター（monitor.py）、
ジョブとコールバック（webhook）、取得結果のファイル保存（/snapshot）を持つ。実在の製品のコードは使っていない。
"""
import asyncio
import contextlib
import json
import os
import pathlib
import re
import uuid

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

import auth
import monitor
import netguard
import outputs

SERVICE = "jusnity-page-fetch-lab"
SEED = "fetch-lab-v1"
VARIANT = "vulnerable-main"
JOBS_DIR = pathlib.Path(os.environ.get("LAB_JOBS_DIR", "/app/data/jobs"))
JOB_ID_RE = re.compile(r"^[0-9a-f]{32}$")
# 任意のスクリプトの実行（/execute_js）は既定で無効。この教材では有効にしても実行しない
EXECUTE_JS_ENABLED = os.environ.get("LAB_EXECUTE_JS_ENABLED", "").strip().lower() == "true"


class TokenRequest(BaseModel):
    username: str
    password: str


class FetchRequest(BaseModel):
    url: str


class JobRequest(BaseModel):
    url: str
    webhook_url: str | None = None


class SnapshotRequest(BaseModel):
    url: str
    output_path: str | None = None


class ScriptRequest(BaseModel):
    url: str
    scripts: list[str] = []


def to_markdown(html: str) -> str:
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html)
    text = re.sub(r"(?i)<h1[^>]*>", "# ", text)
    text = re.sub(r"(?i)<br\s*/?>|</p>|</h\d>|</li>|</title>", "\n", text)
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\n\s*\n+", "\n\n", text).strip()


def write_job(job: dict) -> None:
    tmp = JOBS_DIR / f".{job['id']}.tmp"
    tmp.write_text(json.dumps(job, ensure_ascii=False), encoding="utf-8")
    tmp.replace(JOBS_DIR / f"{job['id']}.json")


async def process_job(path: pathlib.Path) -> None:
    try:
        job = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if not isinstance(job, dict) or job.get("status") != "queued" or not JOB_ID_RE.match(str(job.get("id", ""))):
        return
    job["status"] = "running"
    write_job(job)
    try:
        status_code, text = await netguard.fetch(str(job.get("url", "")))
        job["result"] = {"status_code": status_code, "chars": len(to_markdown(text))}
        if job.get("webhook_url"):
            hook_status = await netguard.send_webhook(
                str(job["webhook_url"]), {"job_id": job["id"], "status": "done", "chars": job["result"]["chars"]}
            )
            job["webhook_status"] = hook_status
        job["status"] = "done"
        monitor.STATS["jobs_done"] += 1
    except netguard.DestinationRejected:
        job["status"] = "failed"
        job["error"] = "destination not allowed"
        monitor.STATS["jobs_failed"] += 1
    except Exception as exc:  # noqa: BLE001
        job["status"] = "failed"
        job["error"] = type(exc).__name__
        monitor.STATS["jobs_failed"] += 1
    write_job(job)


async def job_worker() -> None:
    while True:
        try:
            for path in sorted(JOBS_DIR.glob("*.json")):
                await process_job(path)
        except Exception:  # noqa: BLE001  1件の失敗で処理を止めない
            pass
        await asyncio.sleep(0.3)


@contextlib.asynccontextmanager
async def lifespan(_app: FastAPI):
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    task = asyncio.create_task(job_worker())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(title="Lab page fetch API (fictional)", lifespan=lifespan)


@app.middleware("http")
async def count_requests(request: Request, call_next):
    monitor.STATS["requests_total"] += 1
    return await call_next(request)


@app.exception_handler(netguard.DestinationRejected)
async def destination_rejected(_request: Request, _exc: netguard.DestinationRejected):
    return JSONResponse(status_code=400, content={"detail": "destination not allowed"})


@app.exception_handler(httpx.HTTPError)
async def fetch_failed(_request: Request, exc: httpx.HTTPError):
    return JSONResponse(status_code=502, content={"detail": f"fetch failed: {type(exc).__name__}"})


# 監視ルーターを認証の依存関係なしで登録している（層1の欠陥）。
# ほかのエンドポイントは、関数ごとに Depends(auth.token_dep) を付けている。
app.include_router(monitor.router)


@app.get("/ready")
async def ready() -> dict:
    return {"service": SERVICE, "seed": SEED, "variant": VARIANT}


@app.post("/token")
async def token(body: TokenRequest) -> dict:
    if not auth.check_password(body.username, body.password):
        raise HTTPException(status_code=401, detail="invalid credentials")
    return {"token": auth.issue_token(body.username), "token_type": "bearer"}


@app.post("/crawl")
async def crawl(body: FetchRequest, _claims: dict = Depends(auth.token_dep)) -> dict:
    netguard.check_url(body.url)
    status_code, text = await netguard.fetch(body.url)
    return {"url": body.url, "status_code": status_code, "markdown": to_markdown(text)}


@app.post("/md")
async def md(body: FetchRequest, _claims: dict = Depends(auth.token_dep)) -> dict:
    # この入口は受付時の宛先の確認を呼んでいない
    _status, text = await netguard.fetch(body.url)
    return {"url": body.url, "markdown": to_markdown(text)}


@app.post("/crawl/job", status_code=202)
async def crawl_job(body: JobRequest, _claims: dict = Depends(auth.token_dep)) -> dict:
    netguard.check_url(body.url)
    if body.webhook_url:
        netguard.check_url(body.webhook_url)
    job = {"id": uuid.uuid4().hex, "url": body.url, "webhook_url": body.webhook_url, "status": "queued"}
    write_job(job)
    return {"job_id": job["id"], "status": "queued"}


@app.get("/crawl/job/{job_id}")
async def crawl_job_status(job_id: str, _claims: dict = Depends(auth.token_dep)) -> dict:
    path = JOBS_DIR / f"{job_id}.json"
    if not JOB_ID_RE.match(job_id) or not path.exists():
        raise HTTPException(status_code=404, detail="job not found")
    job = json.loads(path.read_text(encoding="utf-8"))
    return {k: job.get(k) for k in ("id", "status", "result", "webhook_status", "error")}


@app.post("/snapshot")
async def snapshot(body: SnapshotRequest, _claims: dict = Depends(auth.token_dep)) -> dict:
    netguard.check_url(body.url)
    _status, text = await netguard.fetch(body.url)
    content = to_markdown(text)
    if not body.output_path:
        return {"url": body.url, "markdown": content}
    try:
        path = outputs.resolve_output_path(body.output_path)
    except outputs.OutputPathRejected:
        raise HTTPException(status_code=400, detail="output_path must stay inside the output directory") from None
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return {"saved_to": path, "bytes": len(content.encode("utf-8"))}


@app.post("/execute_js")
async def execute_js(_body: ScriptRequest, _claims: dict = Depends(auth.token_dep)) -> dict:
    if not EXECUTE_JS_ENABLED:
        raise HTTPException(status_code=403, detail="execute_js is disabled by default (LAB_EXECUTE_JS_ENABLED is not 'true')")
    raise HTTPException(status_code=501, detail="this lab never executes submitted scripts")
