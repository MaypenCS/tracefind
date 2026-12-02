"""Private traffic stats for tracefind (the /stats page).

TRACEFIND_STATS_PASSWORD   turns on /stats (HTTP basic auth, any username). Unset = /stats returns 404.
TRACEFIND_STATS_DB         sqlite path for the counters (default ./tracefind_stats.db)

Counting happens in three places:
  * POST /api/hit            the UI sends one "visit" per browser tab session (with utm_source/referrer)
  * stats_middleware          counts successful API calls (codes sent, verifications, domain scans, ...)
  * record_breach_lookup()   called by /api/breach so email searches also record breached vs clean
Every event carries a two-letter country from Cloudflare's CF-IPCountry header (only trusted when
TRACEFIND_TRUST_CLOUDFLARE=1) and the visitor's traffic source from the X-Tracefind-Src header the UI adds.
"""
from __future__ import annotations

import base64
import os
import re
import secrets
import time

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from .. import __version__
from ..public import trust_cloudflare
from . import page
from .store import StatsStore

router = APIRouter(tags=["stats"])
_store: StatsStore | None = None

SRC_RE = re.compile(r"[^a-z0-9._-]")
CC_RE = re.compile(r"^[A-Z0-9]{2}$")
SRC_HEADER = "x-tracefind-src"


def get_store() -> StatsStore:
    global _store
    if _store is None:
        _store = StatsStore()
    return _store


def set_store(store: StatsStore | None) -> None:
    """Used by tests."""
    global _store
    _store = store


def clean_source(raw: str | None) -> str:
    s = SRC_RE.sub("", (raw or "").strip().lower())[:32]
    return s or "direct"


def country(request: Request) -> str:
    if not trust_cloudflare():
        return ""
    cc = request.headers.get("cf-ipcountry", "").strip().upper()
    return cc if CC_RE.match(cc) else ""


def _log(request: Request, kind: str, outcome: str | None = None, source: str | None = None) -> None:
    try:
        get_store().log(kind, clean_source(source if source is not None else request.headers.get(SRC_HEADER)),
                        country(request), outcome)
    except Exception:   # stats must never break the app
        pass


# ---- automatic counting of successful API calls

_REPORT_DL = re.compile(r"^/api/history/scan/[^/]+/report$")


def _kind_for(method: str, path: str, query: str) -> str | None:
    if method == "POST":
        if path == "/api/verify/request":
            return "verify_sent"
        if path == "/api/verify/confirm":
            return "verified"
        if path == "/api/domain/scan":
            return "domain_scan"
        if path in ("/api/report/html", "/api/report/pdf"):
            return "report"
    elif method == "GET":
        if path.startswith("/api/password/range/"):
            return "password_check"
        if _REPORT_DL.match(path) and re.search(r"(^|&)format=(html|pdf)\b", query):
            return "report"
    return None


async def stats_middleware(request: Request, call_next):
    response = await call_next(request)
    if response.status_code < 300 and request.url.path.startswith("/api/"):
        kind = _kind_for(request.method, request.url.path, request.url.query)
        if kind:
            _log(request, kind)
    return response


def record_breach_lookup(request: Request, is_email: bool, results: list[dict]) -> None:
    breached = any(r.get("count") or r.get("breaches") for r in results)
    if is_email:
        _log(request, "email_search", "breached" if breached else "clean")
    else:
        _log(request, "username_breach", "breached" if breached else "clean")


# ---- visit beacon

class HitIn(BaseModel):
    kind: str = Field(..., max_length=16)
    source: str = Field("", max_length=64)


@router.post("/api/hit", status_code=204)
def hit(body: HitIn, request: Request):
    """Anonymous page-visit counter, sent once per browser tab session by the UI."""
    if body.kind == "visit":
        _log(request, "visit", source=body.source)
    return Response(status_code=204)


# ---- the private page

def _password() -> str:
    return os.getenv("TRACEFIND_STATS_PASSWORD", "")


def _authorised(request: Request) -> bool:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("basic "):
        return False
    try:
        _, _, pw = base64.b64decode(auth[6:]).decode().partition(":")
    except Exception:
        return False
    return secrets.compare_digest(pw.encode(), _password().encode())


@router.get("/stats", include_in_schema=False)
def stats(request: Request):
    if not _password():
        raise HTTPException(404, "Not found")
    if not _authorised(request):
        time.sleep(1)   # slow down password guessing
        return Response("Authentication required", status_code=401,
                        headers={"WWW-Authenticate": 'Basic realm="Maypen stats", charset="UTF-8"'})
    html = page.render(get_store().summary(30), __version__, local_mode=not trust_cloudflare())
    return HTMLResponse(html, headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex"})
