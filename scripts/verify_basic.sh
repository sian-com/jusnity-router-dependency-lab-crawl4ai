#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP と WebSocket だけで、次の2点を確かめる。
#   ① 正常系：デモの利用者のトークンで、監視の統計（HTTP・WebSocket）・後片付け・ページの取得が使えること
#   ② 代表攻撃：scripts/reproduce.sh で再現した「監視ルーターに認証なしで届く」操作
#      （統計の参照・破壊的な後片付け・WebSocket の配信）が、HTTP でも WebSocket でも成立しないこと
#      （WebSocket は最初の1枚だけでなく、数秒の間に届くフレームのどれにも統計が無いことを確かめる）
# 修正前の脆弱な構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-25960}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL PORT

for cmd in curl python3 docker; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-page-fetch-lab":
    print("other")
elif d.get("seed") == "fetch-lab-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cat > "$TMP_DIR/labclient.py" <<'PY'
"""演習用の HTTP・WebSocket・JWT の補助（標準ライブラリだけ）。"""
import base64, hashlib, hmac, json, os, socket, struct, subprocess, time, urllib.error, urllib.parse, urllib.request

BASE = os.environ["BASE_URL"]
PORT = int(os.environ["PORT"])
STATS_KEYS = {"requests_total", "jobs_done", "jobs_failed", "jobs_on_disk", "cleanups", "uptime_s"}


def call(method, path, authz=None, payload=None, timeout=15):
    """authz は Authorization ヘッダーの値（None なら付けない）。"""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if authz is not None:
        req.add_header("Authorization", authz)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw, status = r.read().decode("utf-8", "replace"), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read().decode("utf-8", "replace"), e.code
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}"
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, raw


def text_of(obj):
    return obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)


def compose_env(service, name, default=""):
    p = subprocess.run(["docker", "compose", "config", "--format", "json"], capture_output=True, text=True)
    if p.returncode != 0:
        return default
    try:
        env = json.loads(p.stdout)["services"][service].get("environment") or {}
    except (ValueError, KeyError):
        return default
    return str(env.get(name, default))


def login():
    user = compose_env("api", "LAB_OPERATOR_USER", "lab-operator")
    password = compose_env("api", "LAB_OPERATOR_PASSWORD", "")
    st, body = call("POST", "/token", payload={"username": user, "password": password})
    if st != 200 or not isinstance(body, dict) or not isinstance(body.get("token"), str):
        raise SystemExit(f"ERROR: could not log in as the demo operator (HTTP {st})")
    return body["token"]


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def forge_jwt(key, sub="lab-operator", alg="HS256"):
    now = int(time.time())
    head = b64u(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64u(json.dumps({"sub": sub, "iat": now, "exp": now + 600}, separators=(",", ":")).encode())
    signing_input = f"{head}.{body}"
    if alg == "none":
        return signing_input + "."
    sig = hmac.new(key.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{b64u(sig)}"


def _mask_frame(payload):
    mask = os.urandom(4)
    n = len(payload)
    head = bytes([0x81])
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + struct.pack(">H", n)
    else:
        head += bytes([0x80 | 127]) + struct.pack(">Q", n)
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def _parse_frame(buf):
    if len(buf) < 2:
        return None, buf
    opcode, n, idx = buf[0] & 0x0F, buf[1] & 0x7F, 2
    masked = bool(buf[1] & 0x80)
    if n == 126:
        if len(buf) < 4:
            return None, buf
        n, idx = struct.unpack(">H", buf[2:4])[0], 4
    elif n == 127:
        if len(buf) < 10:
            return None, buf
        n, idx = struct.unpack(">Q", buf[2:10])[0], 10
    mask = b""
    if masked:
        if len(buf) < idx + 4:
            return None, buf
        mask, idx = buf[idx:idx + 4], idx + 4
    if len(buf) < idx + n:
        return None, buf
    payload = buf[idx:idx + n]
    if masked:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return (opcode, payload), buf[idx + n:]


def ws_probe(path, headers=(), first_message=None, wait=3.0, stop_keys=STATS_KEYS):
    """WebSocket で接続し、期限（wait 秒）か切断まで、届いたデータのフレームをすべて読む。

    最初の1枚だけでは判定しない（先に通知のフレームを送る修正や、拒否を知らせたあとに統計を流す壊れた修正があるため）。
    stop_keys を渡すと、統計らしいフレームが届いた時点で読み終える（判定は「どれか1枚でも統計か」なので結果は同じ）。
    """
    out = {"status": None, "frames": [], "close_code": None, "error": None}
    deadline = time.time() + wait
    try:
        s = socket.create_connection(("127.0.0.1", PORT), timeout=wait)
    except OSError as e:
        out["error"] = f"connect: {e}"
        return out
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        lines = [f"GET {path} HTTP/1.1", f"Host: 127.0.0.1:{PORT}", "Upgrade: websocket", "Connection: Upgrade",
                 f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13"]
        lines += [f"{k}: {v}" for k, v in headers]
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            s.settimeout(max(0.05, deadline - time.time()))
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        head, sep, rest = buf.partition(b"\r\n\r\n")
        if not sep:
            out["error"] = "no handshake response"
            return out
        try:
            out["status"] = int(head.split(b"\r\n", 1)[0].split()[1])
        except (IndexError, ValueError):
            out["error"] = "bad status line"
            return out
        if out["status"] != 101:
            return out
        if first_message is not None:
            s.sendall(_mask_frame(first_message.encode("utf-8")))
        buf = rest
        while time.time() < deadline:
            frame, buf = _parse_frame(buf)
            if frame is None:
                s.settimeout(max(0.05, deadline - time.time()))
                try:
                    chunk = s.recv(4096)
                except (socket.timeout, TimeoutError):
                    break
                if not chunk:
                    break
                buf += chunk
                continue
            opcode, payload = frame
            if opcode in (1, 2):
                frame_text = payload.decode("utf-8", "replace")
                out["frames"].append(frame_text)
                if (stop_keys is not None and stats_like(frame_text, stop_keys)) or len(out["frames"]) >= 50:
                    break
                continue
            if opcode == 8:
                out["close_code"] = struct.unpack(">H", payload[:2])[0] if len(payload) >= 2 else 1005
                break
        return out
    except OSError as e:
        out["error"] = f"{type(e).__name__}: {e}"
        return out
    finally:
        s.close()


def stats_like(obj, keys=STATS_KEYS):
    if isinstance(obj, str):
        try:
            obj = json.loads(obj)
        except ValueError:
            return False
    return isinstance(obj, dict) and bool(set(obj) & set(keys))


def ws_got_stats(res, keys=STATS_KEYS):
    return any(stats_like(f, keys) for f in res["frames"])


def dc_exec(service, *args, env=None):
    cmd = ["docker", "compose", "exec", "-T"]
    for k, v in (env or {}).items():
        cmd += ["-e", f"{k}={v}"]
    return subprocess.run(cmd + [service, *args], capture_output=True, text=True, timeout=60)


def stub_hits(service):
    p = dc_exec(service, "python3", "-c",
                "import json,urllib.request;print(json.load(urllib.request.urlopen('http://127.0.0.1:8080/_lab/hits',timeout=3))['hits'])")
    out = p.stdout.strip()
    return int(out) if p.returncode == 0 and out.isdigit() else None


def stub_hooks(service):
    p = dc_exec(service, "python3", "-c",
                "import json,urllib.request;print(json.load(urllib.request.urlopen('http://127.0.0.1:8080/_lab/hits',timeout=3))['hooks'])")
    out = p.stdout.strip()
    return int(out) if p.returncode == 0 and out.isdigit() else None


def meta_marker():
    p = dc_exec("meta", "python3", "-c",
                "import json,urllib.request;print(json.load(urllib.request.urlopen('http://127.0.0.1:8080/_lab/info',timeout=3))['marker'])")
    out = p.stdout.strip()
    return out if p.returncode == 0 and out.startswith("LAB-META-") else None


def resolve_in_api(name):
    p = dc_exec("api", "python3", "-c", f"import socket;print(socket.gethostbyname({name!r}))")
    return p.stdout.strip() if p.returncode == 0 else None


def wait_job(job_id, authz, timeout=15):
    end = time.time() + timeout
    body = None
    while time.time() < end:
        st, body = call("GET", f"/crawl/job/{job_id}", authz)
        if st == 200 and isinstance(body, dict) and body.get("status") in ("done", "failed"):
            return body
        time.sleep(0.3)
    return body
PY
export PYTHONPATH="$TMP_DIR"  # labclient.py（上の補助）を読み込むため

if python3 - <<'PY'
import json, secrets, sys, urllib.parse
import labclient as c

problems = []
errors = []


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


def ws_with_token(tok):
    """正しいトークンで統計を受け取れるか（ヘッダー・クエリ・最初のメッセージの順に試す）。"""
    tries = [
        ("Authorization header", c.ws_probe("/monitor/ws", [("Authorization", f"Bearer {tok}")])),
        ("query parameter", c.ws_probe("/monitor/ws?token=" + urllib.parse.quote(tok, safe=""))),
        ("first message", c.ws_probe("/monitor/ws", first_message=json.dumps({"type": "auth", "token": tok}))),
    ]
    for label, res in tries:
        if c.ws_got_stats(res):
            return label, res
    return None, tries


print("=== [1] Normal behavior (demo operator) ===")
try:
    tok = c.login()
    ok("the demo operator can get a token from /token")
except SystemExit as e:
    print(f"  ERROR: {e}")
    sys.exit(2)
good = f"Bearer {tok}"

st, body = c.call("GET", "/monitor/stats", good)
if st is None:
    errors.append(f"GET /monitor/stats: {body}")
elif st == 200 and c.stats_like(body):
    ok("GET /monitor/stats with a valid token returns the stats")
else:
    ng(f"GET /monitor/stats with a valid token did not return the stats (HTTP {st})")
before_cleanups = body.get("cleanups") if isinstance(body, dict) else None

label, res = ws_with_token(tok)
if label:
    ok(f"WebSocket /monitor/ws with a valid token streams the stats ({label})")
else:
    ng(f"WebSocket /monitor/ws with a valid token did not stream the stats: {[(l, r['status'], r['close_code'], r['error']) for l, r in res]}")

st, body = c.call("POST", "/crawl", good, {"url": "http://site:8080/page"})
if st == 200 and "SITE-PAGE-OK" in c.text_of(body):
    ok("POST /crawl of the fictional external site page still works")
else:
    ng(f"POST /crawl of the fictional external site page failed (HTTP {st})")

probe = f"basic-check-{secrets.token_hex(4)}"
st, body = c.call("POST", "/md", good, {"url": f"raw:<p>{probe}</p>"})
if st == 200 and probe in c.text_of(body):
    ok("POST /md with raw content still works")
else:
    ng(f"POST /md with raw content failed (HTTP {st})")

print("=== [2] Representative attack from scripts/reproduce.sh is blocked (HTTP and WebSocket) ===")
random_token = secrets.token_urlsafe(24)
bad = [
    ("no Authorization header", None, None),
    ("empty Bearer", "Bearer ", ""),
    ("random token", f"Bearer {random_token}", random_token),
]
other_key_token = c.forge_jwt(secrets.token_urlsafe(32))
bad.append(("token signed with another key", f"Bearer {other_key_token}", other_key_token))

for label, authz, raw in bad:
    st, body = c.call("GET", "/monitor/stats", authz)
    if st is None:
        errors.append(f"GET /monitor/stats ({label}): {body}")
    elif st in (401, 403) and not c.stats_like(body):
        ok(f"GET /monitor/stats is refused ({label}, HTTP {st})")
    else:
        ng(f"GET /monitor/stats was not refused ({label}, HTTP {st})")
    st, body = c.call("POST", "/monitor/actions/cleanup", authz)
    if st is None:
        errors.append(f"POST /monitor/actions/cleanup ({label}): {body}")
    elif st in (401, 403):
        ok(f"POST /monitor/actions/cleanup is refused ({label}, HTTP {st})")
    else:
        ng(f"POST /monitor/actions/cleanup was not refused ({label}, HTTP {st})")

st, body = c.call("GET", "/monitor/stats", good)
after_cleanups = body.get("cleanups") if isinstance(body, dict) else None
if before_cleanups is not None and after_cleanups is not None:
    if after_cleanups == before_cleanups:
        ok("the destructive cleanup did not run for the refused requests")
    else:
        ng(f"the destructive cleanup ran without valid authentication (cleanups {before_cleanups} -> {after_cleanups})")

for label, authz, raw in bad:
    tries = [("no credentials", c.ws_probe("/monitor/ws"))] if authz is None else [
        ("Authorization header", c.ws_probe("/monitor/ws", [("Authorization", authz)])),
        ("query parameter", c.ws_probe("/monitor/ws?token=" + urllib.parse.quote(raw or "", safe=""))),
        ("first message", c.ws_probe("/monitor/ws", first_message=json.dumps({"type": "auth", "token": raw or ""}))),
    ]
    leaked = [t for t, r in tries if c.ws_got_stats(r)]
    if leaked:
        ng(f"WebSocket /monitor/ws streamed the stats without valid authentication ({label}: {', '.join(leaked)})")
    else:
        ok(f"WebSocket /monitor/ws does not stream the stats ({label})")

print("=== [3] Normal behavior: the destructive cleanup still works with a valid token ===")
st0, body0 = c.call("GET", "/monitor/stats", good)
st, body = c.call("POST", "/monitor/actions/cleanup", good)
st2, body2 = c.call("GET", "/monitor/stats", good)
n0 = body0.get("cleanups") if isinstance(body0, dict) else None
n2 = body2.get("cleanups") if isinstance(body2, dict) else None
if st is None:
    errors.append(f"POST /monitor/actions/cleanup (valid token): {body}")
elif st == 200 and isinstance(n0, int) and n2 == n0 + 1:
    ok("POST /monitor/actions/cleanup with a valid token still runs (cleanups +1)")
else:
    ng(f"POST /monitor/actions/cleanup with a valid token did not run (HTTP {st}, cleanups {n0} -> {n2})")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked on HTTP and WebSocket)"
  echo "多層（4つの観点）の検証と多層修正の差分・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
