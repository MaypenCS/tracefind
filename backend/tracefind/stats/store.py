"""Anonymous usage counters for the private /stats page.

Each row is one event: when, what kind, a short traffic-source label, a two-letter country code
(from Cloudflare's CF-IPCountry header) and, for email searches, whether breaches were found.
No IP address, email, domain or user id is ever stored here.
"""
from __future__ import annotations

import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    created_at TEXT NOT NULL,
    kind TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'direct',
    country TEXT NOT NULL DEFAULT '',
    outcome TEXT
);
CREATE INDEX IF NOT EXISTS events_t ON events(created_at);
"""

# visit          a browser tab opened the site (counted once per tab session)
# verify_sent    a verification code was emailed (someone started an email search)
# verified       the code was entered correctly
# email_search   breach results were shown for an email   (outcome: breached | clean)
# username_breach a breach check on a username (public site: providers that support it)
# domain_scan    a Domain tab scan finished
# password_check a Pwned Passwords check
# report         an Exposure Report was downloaded (HTML or PDF)
EVENT_KINDS = ("visit", "verify_sent", "verified", "email_search", "username_breach",
               "domain_scan", "password_check", "report")
KEEP_DAYS = 400


def _empty() -> dict:
    return {k: 0 for k in EVENT_KINDS} | {"breached": 0}


class StatsStore:
    def __init__(self, path: str | None = None):
        self.path = path or os.getenv("TRACEFIND_STATS_DB", "tracefind_stats.db")
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock:
            self._db.executescript(SCHEMA)
            self._db.execute("DELETE FROM events WHERE created_at<?",
                             ((self._now() - timedelta(days=KEEP_DAYS)).isoformat(),))
            self._db.commit()

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc)

    def log(self, kind: str, source: str = "direct", country: str = "", outcome: str | None = None,
            at: datetime | None = None) -> None:
        if kind not in EVENT_KINDS:
            return
        with self._lock:
            self._db.execute("INSERT INTO events VALUES (?,?,?,?,?)",
                             ((at or self._now()).isoformat(), kind, source or "direct", country or "", outcome))
            self._db.commit()

    def summary(self, days: int = 30) -> dict:
        """Aggregates for the stats page. Windows are rolling (last 24h / 7d / 30d); daily rows are UTC days."""
        now = self._now()
        since = (now - timedelta(days=days)).isoformat()

        def fill(rows) -> dict:
            out = _empty()
            for kind, outcome, n in rows:
                out[kind] += n
                if kind == "email_search" and outcome == "breached":
                    out["breached"] += n
            return out

        with self._lock:
            q = self._db.execute
            windows = {}
            for name, delta in (("day", timedelta(days=1)), ("week", timedelta(days=7)), ("month", timedelta(days=days))):
                windows[name] = fill(q("SELECT kind, outcome, COUNT(*) FROM events WHERE created_at>=? GROUP BY 1,2",
                                       ((now - delta).isoformat(),)).fetchall())

            by_day: dict[str, list] = {}
            for d, kind, outcome, n in q("SELECT substr(created_at,1,10), kind, outcome, COUNT(*) FROM events "
                                         "WHERE created_at>=? GROUP BY 1,2,3", (since,)).fetchall():
                by_day.setdefault(d, []).append((kind, outcome, n))
            daily = [(d, fill(by_day.get(d, []))) for d in
                     ((now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(min(days, 14)))]

            def grouped(col: str):
                groups: dict[str, list] = {}
                for key, kind, outcome, n in q(f"SELECT {col}, kind, outcome, COUNT(*) FROM events "
                                               "WHERE created_at>=? GROUP BY 1,2,3", (since,)).fetchall():
                    groups.setdefault(key, []).append((kind, outcome, n))
                rows = [(k, fill(v)) for k, v in groups.items()]
                return sorted(rows, key=lambda kv: (-kv[1]["visit"], -kv[1]["email_search"], kv[0]))

            countries = grouped("country")
            sources = grouped("source")
        return {**windows, "daily": daily, "countries": countries, "sources": sources}
