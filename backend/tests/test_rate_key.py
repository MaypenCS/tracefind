"""IPv6 visitors are rate-limited per /64, so rotating addresses can't skip the limits."""
import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from tracefind import app as appmod
from tracefind import public
from tracefind.public import RateLimiter, client_key, rate_key


@pytest.mark.parametrize("ip, key", [
    ("203.0.113.7", "203.0.113.7"),
    (" 203.0.113.7 ", "203.0.113.7"),
    ("2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::/64"),
    ("2001:db8:1:2::1", "2001:db8:1:2::/64"),
    ("2001:DB8:1:2::FFFF", "2001:db8:1:2::/64"),
    ("fe80::1%eth0", "fe80::/64"),
    ("::ffff:198.51.100.9", "198.51.100.9"),
    ("::1", "::/64"),
    ("testclient", "testclient"),
    ("", "unknown"),
])
def test_rate_key(ip, key):
    assert rate_key(ip) == key


def test_rate_key_separates_different_64s():
    assert rate_key("2001:db8:1:2::1") != rate_key("2001:db8:1:3::1")


def test_rate_key_caps_junk_length():
    assert len(rate_key("x" * 5000)) == 64


def _request(host: str, headers: dict[str, str] | None = None) -> Request:
    raw = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    return Request({"type": "http", "method": "GET", "path": "/", "headers": raw, "client": (host, 1234)})


def test_client_key_uses_cloudflare_header_only_when_trusted(monkeypatch):
    req = _request("127.0.0.1", {"CF-Connecting-IP": "2001:db8:9:9::42"})
    monkeypatch.delenv("TRACEFIND_TRUST_CLOUDFLARE", raising=False)
    assert client_key(req) == "127.0.0.1"
    monkeypatch.setenv("TRACEFIND_TRUST_CLOUDFLARE", "1")
    assert client_key(req) == "2001:db8:9:9::/64"


def test_verify_router_groups_ipv6(monkeypatch):
    from tracefind.verify.router import _client_ip
    monkeypatch.setenv("TRACEFIND_TRUST_CLOUDFLARE", "1")
    a = _client_ip(_request("127.0.0.1", {"CF-Connecting-IP": "2001:db8:5:5::1"}))
    b = _client_ip(_request("127.0.0.1", {"CF-Connecting-IP": "2001:db8:5:5:ffff::2"}))
    assert a == b == "2001:db8:5:5::/64"


@pytest.fixture
def pub(monkeypatch):
    monkeypatch.setenv("TRACEFIND_PUBLIC", "1")
    monkeypatch.setenv("TRACEFIND_TRUST_CLOUDFLARE", "1")
    monkeypatch.setattr(public, "limiter", RateLimiter(rules=[("*", "/api/", 2, 3600)]))
    return TestClient(appmod.app)


def test_rotating_ipv6_addresses_in_one_64_is_still_limited(pub):
    codes = [pub.get("/api/health", headers={"CF-Connecting-IP": f"2001:db8:7:7::{i}"}).status_code
             for i in range(1, 4)]
    assert codes == [200, 200, 429]


def test_other_64_and_ipv4_have_their_own_budget(pub):
    for i in range(1, 3):
        assert pub.get("/api/health", headers={"CF-Connecting-IP": f"2001:db8:7:7::{i}"}).status_code == 200
    assert pub.get("/api/health", headers={"CF-Connecting-IP": "2001:db8:7:8::1"}).status_code == 200
    assert pub.get("/api/health", headers={"CF-Connecting-IP": "198.51.100.1"}).status_code == 200
    r = pub.get("/api/health", headers={"CF-Connecting-IP": "2001:db8:7:7::99"})
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0
