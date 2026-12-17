import asyncio
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, Mock

import httpx
import psycopg
import pytest

from . import feeds, main, providers


def test_threatfox_scope_and_deduplication():
    record = dict(ioc_type="domain", ioc="EXAMPLE.org", first_seen="2026-01-01 10:00:00 UTC")
    data = [record, dict(record, last_seen="2026-01-03 10:00:00 UTC", malware_printable="Test"),
            dict(record, ioc_type="url"), dict(record, ioc_type="ip:port"),
            dict(record, ioc="private.local")]
    rows = list(feeds.parse(feeds.FOX, json.dumps(dict(query_status="ok", data=data))))
    assert len(rows) == 1
    assert rows[0][0] == "example.org" and rows[0][3] == "Test"
    assert rows[0][-1] > rows[0][-2]


def test_malware_csv():
    body = f'# header\n"2026-01-01 10:00:00", "{"a"*64}", "", "", "", "one,two", "", "", "Family"'
    row, = feeds.parse(feeds.MB, body.encode())
    assert row[0] == "a"*64 and row[3] == "Family"
    assert providers.instant("2026-01-01T15:30:00+05:30") == row[-2]


@pytest.mark.parametrize("source", list(feeds.HOURS))
def test_invalid_snapshot(source):
    with pytest.raises(ValueError):
        feeds.parse(source, b"<html>invalid response</html>")


def test_storage_limit_precedes_copy():
    db = MagicMock()
    db.execute.return_value.fetchone.return_value = (349999999,)
    with pytest.raises(ValueError, match="Storage guard"):
        feeds.replace_snapshot(db, feeds.TIF, [None])


def test_evidence_expiry_and_conflicts():
    now = datetime.now(timezone.utc)
    match = (None,"Family",90,now,None)
    stale = feeds.evidence(feeds.MB, now, now-timedelta(hours=12), match)
    assert stale["status"] == "Unavailable" and "match" not in stale
    current = feeds.evidence(feeds.MB,now,now,match)
    assert main.assess("", "", [current], now)["score"] == 80
    context = feeds.evidence(feeds.IPS,now,now,(None,)*5)
    low = dict(providers.dated(providers.VT,"","negative",now.timestamp()),
               counts=dict(malicious=0,suspicious=0,harmless=5))
    assert main.assess("", "", [low,context], now)["score"] is None
    assert main.assess("", "", [feeds.evidence(feeds.MB,now,now,None)], now)["band"] == "Unknown"


def test_batch_limits_and_failure(monkeypatch):
    monkeypatch.setattr(main,"LIVE",True)
    monkeypatch.setattr(main,"MODE","local")
    monkeypatch.setattr(main,"FEEDS",True)
    monkeypatch.setattr(main,"pool",object())
    monkeypatch.setattr(main,"last_batch",0)
    lookup = Mock(return_value={"example.org":[providers.missing(feeds.TIF)]})
    monkeypatch.setattr(feeds,"lookup",lookup)
    async def check():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app),base_url="http://localhost") as client:
            async def send(values, **kwargs):
                return await client.post("/api/batch",json=dict(values=values),**kwargs)
            assert (await send(["example.org"]*501)).status_code == 422
            assert (await send(["127.0.0.1"])).status_code == 400
            assert (await send(["example.org"],headers={"sec-fetch-site":"cross-site"})).status_code == 403
            lookup.assert_not_called()
            response = await send(["example.org"]*500)
            assert len(response.json()) == 1 and response.json()[0]["score"] is None
            assert response.headers["cache-control"] == "no-store"
            assert (await send(["example.org"])).status_code == 429
            monkeypatch.setattr(main,"last_batch",0)
            lookup.side_effect = psycopg.OperationalError()
            assert (await send(["example.org"])).status_code == 503
    asyncio.run(check())


def test_classification_no_guess():
    details = {"popular_threat_classification":{"popular_threat_category":[{"value":"trojan"}]},
               "size":1234,"tags":["windows"]}
    assert providers.vt_fields(details,"files")["Category"] == "trojan"
    assert "Family" not in providers.vt_fields(details,"files")
