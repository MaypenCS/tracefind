import base64
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from tracefind import stats
from tracefind.app import app
from tracefind.stats.store import StatsStore


@pytest.fixture
def store(tmp_path, monkeypatch):
    s = StatsStore(str(tmp_path / "stats.db"))
    stats.set_store(s)
    yield s
    stats.set_store(None)


def _auth(pw):
    return {"Authorization": "Basic " + base64.b64encode(f"x:{pw}".encode()).decode()}


def test_summary_windows_and_outcomes(store):
    now = datetime.now(timezone.utc)
    store.log("visit", "facebook", "JM")
    store.log("visit", "direct", "CA")
    store.log("email_search", "facebook", "JM", "breached")
    store.log("email_search", "direct", "CA", "clean")
    store.log("visit", "google", "US", at=now - timedelta(days=3))
    store.log("email_search", "google", "US", "breached", at=now - timedelta(days=10))
    store.log("bogus-kind")
    s = store.summary(30)
    assert s["day"]["visit"] == 2 and s["day"]["email_search"] == 2 and s["day"]["breached"] == 1
    assert s["week"]["visit"] == 3 and s["week"]["email_search"] == 2
    assert s["month"]["email_search"] == 3 and s["month"]["breached"] == 2
    countries = dict(s["countries"])
    assert countries["JM"]["visit"] == 1 and countries["JM"]["email_search"] == 1
    assert dict(s["sources"])["facebook"]["email_search"] == 1
    assert len(s["daily"]) == 14 and s["daily"][0][1]["visit"] == 2


def test_hit_counts_visit_with_country_only_behind_cloudflare(store, monkeypatch):
    c = TestClient(app)
    c.post("/api/hit", json={"kind": "visit", "source": "FaceBook!"}, headers={"CF-IPCountry": "JM"})
    monkeypatch.setenv("TRACEFIND_TRUST_CLOUDFLARE", "1")
    c.post("/api/hit", json={"kind": "visit", "source": ""}, headers={"CF-IPCountry": "jm"})
    c.post("/api/hit", json={"kind": "nope"})
    s = store.summary()
    assert s["day"]["visit"] == 2
    assert dict(s["countries"]) .keys() == {"", "JM"}
    assert set(dict(s["sources"])) == {"facebook", "direct"}


def test_middleware_counts_successful_api_calls(store, monkeypatch):
    monkeypatch.setenv("TRACEFIND_TRUST_CLOUDFLARE", "1")
    c = TestClient(app)
    c.post("/api/report/html", json={"bad": "body"})                 # 422 -> not counted
    c.get("/api/report/demo?format=html")                             # demo -> not counted
    c.get("/api/health", headers={"X-Tracefind-Src": "tiktok"})       # not a counted route
    assert store.summary()["day"]["report"] == 0
    assert stats._kind_for("POST", "/api/verify/request", "") == "verify_sent"
    assert stats._kind_for("POST", "/api/domain/scan", "") == "domain_scan"
    assert stats._kind_for("GET", "/api/password/range/ABCDE", "") == "password_check"
    assert stats._kind_for("GET", "/api/history/scan/abc/report", "format=pdf") == "report"
    assert stats._kind_for("GET", "/api/history/scan/abc/report", "format=json") is None


def test_breach_lookup_records_email_search(store, monkeypatch):
    from tracefind import app as app_mod

    async def fake_lookup(term, providers=None):
        return [{"provider": "xposedornot", "count": 2, "breaches": [{"name": "X"}]}]

    monkeypatch.setattr(app_mod.breach, "lookup", fake_lookup)
    monkeypatch.setattr(app_mod, "get_verification_service",
                        lambda: type("V", (), {"is_verified": lambda self, *a: True})())
    monkeypatch.setattr(app_mod, "save_and_report", lambda scan: {"scan_id": "s1", "report": app_mod.build_report(scan)})
    monkeypatch.setenv("TRACEFIND_TRUST_CLOUDFLARE", "1")
    r = TestClient(app).post("/api/breach", json={"term": "a@b.com"},
                             headers={"CF-IPCountry": "TT", "X-Tracefind-Src": "instagram"})
    assert r.status_code == 200, r.text
    s = store.summary()
    assert s["day"]["email_search"] == 1 and s["day"]["breached"] == 1
    assert dict(s["countries"])["TT"]["email_search"] == 1
    assert dict(s["sources"])["instagram"]["email_search"] == 1


def test_stats_page_auth(store, monkeypatch):
    c = TestClient(app)
    monkeypatch.delenv("TRACEFIND_STATS_PASSWORD", raising=False)
    assert c.get("/stats").status_code == 404
    monkeypatch.setenv("TRACEFIND_STATS_PASSWORD", "s3cret")
    monkeypatch.setattr(stats.time, "sleep", lambda s: None)
    assert c.get("/stats").status_code == 401
    assert c.get("/stats", headers=_auth("wrong")).status_code == 401
    store.log("visit", "facebook", "JM")
    store.log("email_search", "facebook", "JM", "breached")
    r = c.get("/stats", headers=_auth("s3cret"))
    assert r.status_code == 200 and "TraceFind traffic" in r.text
    assert "Jamaica" in r.text and "email searches" in r.text
    assert r.headers["cache-control"] == "no-store"
