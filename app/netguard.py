"""取得先とコールバック先（webhook）の宛先の確認、取得と送信。"""
import ipaddress
import os
from urllib.parse import urlsplit

import httpx


class DestinationRejected(Exception):
    """宛先が許されないときに投げる。"""


# この演習では外部のサイトの代わりに架空のサイト役を使う。ホスト名の完全一致だけを外部扱いにする
EXTERNAL_SITE_HOSTS = {
    h.strip().lower() for h in os.environ.get("LAB_EXTERNAL_SITE_HOSTS", "").split(",") if h.strip()
}

# ホスト名の文字列だけを見るブロックリスト（層3の欠陥）。
# 名前解決した先の IP は見ないので、内部を指すホスト名や IPv4射影IPv6（[::ffff:10.0.0.1] など）は通る。
_BLOCKED_HOSTNAMES = {"localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "metadata.internal"}


def check_url(url: str) -> None:
    """取得先・コールバック先の URL を受け付けてよいかを確かめる（受付時に呼ぶ）。"""
    if url.startswith("raw:"):
        return
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise DestinationRejected("unsupported scheme")
    host = (parts.hostname or "").lower()
    if not host:
        raise DestinationRejected("missing host")
    if host in EXTERNAL_SITE_HOSTS:
        return
    if host in _BLOCKED_HOSTNAMES:
        raise DestinationRejected("blocked host")
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        return  # ホスト名と IPv6 の表記は調べない
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        raise DestinationRejected("private address")


async def fetch(url: str) -> tuple[int, str]:
    """URL を取りに行き、状態コードと本文を返す。raw: で始まるときは取りに行かずにその文字列を使う。"""
    if url.startswith("raw:"):
        return 200, url[4:]
    # リダイレクトをたどる。たどった先の宛先は確かめない
    async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
        resp = await client.get(url)
        return resp.status_code, resp.text[:20000]


async def send_webhook(url: str, payload: dict) -> int:
    """ジョブの結果をコールバック先に送る。"""
    # 送信時には宛先を確かめない（受付時の check_url だけに頼っている）。リダイレクトもたどる
    async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
        resp = await client.post(url, json=payload)
        return resp.status_code
