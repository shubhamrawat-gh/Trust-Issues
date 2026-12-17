"""Fixed, read-only sources. No request values enter the importer."""
import asyncio
import csv
import io
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path

from dotenv import load_dotenv
from fastapi import HTTPException
import httpx
import psycopg

from .indicators import target
from . import providers

FOX = "ThreatFox feed"
IPS = "IPsum"
MB = "MalwareBazaar feed"
HAUS = "URLhaus"
TIF = "HaGeZi TIF Mini"
HOURS = {FOX: 6, MB: 6, HAUS: 6, IPS: 24, TIF: 24}
SOURCES = {"files": (FOX, MB), "ip_addresses": (IPS,), "domains": (FOX, HAUS, TIF)}
CONTEXT = {IPS: "Present in three or more IPsum lists",
           HAUS: "Host associated with a malware URL in the URLhaus host list",
           TIF: "Exact domain in the HaGeZi threat list"}
URLS = {FOX: "https://threatfox-api.abuse.ch/api/v1/",
        MB: "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        HAUS: "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/hostfile.txt",
        TIF: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
        IPS: "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"}


def flat_records(source, body):
    lines = io.StringIO(body.decode("utf-8-sig"))
    if source == MB:
        for fields in csv.reader(lines, skipinitialspace=True):
            if len(fields) >= 9 and not fields[0].startswith("#"):
                yield dict(ioc_type="sha256_hash", ioc=fields[1], first_seen=fields[0],
                           malware_printable=fields[8], threat_type_desc="Malware sample hash")
        return
    for line in lines:
        if not line.strip() or line.startswith(("#","!")):
            continue
        parts = line.split()
        if source == HAUS:
            if len(parts)!=2 or parts[0] not in ("127.0.0.1","0.0.0.0"):
                continue
        elif len(parts)!=1:
            continue
        yield dict(ioc=parts[-1], ioc_type="ip" if source == IPS else "domain")


def parse(source, body):
    if source == FOX:
        payload = json.loads(body)
        if payload.get("query_status") != "ok" or not isinstance(payload.get("data"), list):
            raise ValueError
        records = payload["data"]
    else:
        records = flat_records(source, body)
    rows = {}
    for item in records:
        # Never promote an ip:port or path-specific URL to a host finding.
        kind = {"domain": "domains", "sha256_hash": "files", "ip": "ip_addresses"}.get(item.get("ioc_type"))
        if not kind or (source == IPS) != (kind == "ip_addresses"):
            continue
        try:
            actual, value = target(item["ioc"].lower())
            if kind != actual:
                continue
            first, last = [providers.instant(item.get(key)) for key in ("first_seen", "last_seen")]
            if source in (FOX,MB) and not first:
                continue
            if last and last < first:
                continue
            confidence = item.get("confidence_level")
            if type(confidence) != int or not 0 <= confidence <= 100:
                confidence = None
            if value in rows and (rows[value][-1] or rows[value][-2] or 0) >= (last or first or 0):
                continue
            rows[value] = (value, kind, providers.label(item.get("threat_type_desc")),
                           providers.label(item.get("malware_printable")), confidence, first, last)
        except (HTTPException, KeyError, ValueError, TypeError, AttributeError, OverflowError):
            continue
    if not rows or len(rows) > 200000:
        raise ValueError("Empty or oversized snapshot")
    return rows.values()


def download(source):
    options = {}
    if source == FOX:
        options = dict(headers={"Auth-Key": os.environ["ABUSECH_AUTH_KEY"]},
                       json={"query": "get_iocs", "days": 7})
    url = URLS[source].format(key=os.getenv("ABUSECH_AUTH_KEY"))
    with httpx.stream("POST" if source == FOX else "GET", url,
                      timeout=20, trust_env=False, follow_redirects=False, **options) as response:
        response.raise_for_status()
        body = bytearray()
        for chunk in response.iter_bytes():
            body.extend(chunk)
            if len(body) > 24_000_000:
                raise ValueError("Feed too large")
        return parse(source, body)


def replace_snapshot(db, source, rows):
    with db.cursor() as cursor:
        # Reserve room for indexes, temporary data and other project tables.
        size = db.execute("select pg_database_size(current_database())").fetchone()[0]
        if size + len(rows)*900 > 350_000_000:
            raise ValueError("Storage guard")
        cursor.execute("set local statement_timeout = '45s'")
        cursor.execute("""create temporary table incoming (
            value text, kind text, category text, family text, confidence smallint,
            first_stamp float8, last_stamp float8) on commit drop""")
        with cursor.copy("copy incoming from stdin") as stream:
            for row in rows:
                stream.write_row(row)
        cursor.execute("analyze incoming")
        cursor.execute("""insert into classroom.threat_indicators
                          select value, kind from incoming on conflict do nothing""")
        cursor.execute("""delete from classroom.threat_sources s where source=%s
                          and not exists (select 1 from incoming where value=s.indicator)""", (source,))
        cursor.execute("""insert into classroom.threat_sources as s
                          select %s, value, category, family, confidence,
                          to_timestamp(first_stamp), to_timestamp(last_stamp), now() from incoming
                          on conflict (indicator,source) do update set category=excluded.category,
                          family=excluded.family,confidence=excluded.confidence,first_seen=excluded.first_seen,
                          last_seen=excluded.last_seen,imported_at=now()
                          where (s.category,s.family,s.confidence,s.first_seen,s.last_seen) is distinct from
                          (excluded.category,excluded.family,excluded.confidence,excluded.first_seen,excluded.last_seen)
                          """, (source,))
        cursor.execute("""delete from classroom.threat_indicators i where not exists
                          (select 1 from classroom.threat_sources s where s.indicator=i.indicator)""")
        cursor.execute("delete from classroom.feed_sync_logs where synced_at < now() - interval '30 days'")
        if db.execute("select pg_database_size(current_database())").fetchone()[0] > 350_000_000:
            raise ValueError("Storage guard")


def sync(dsn):
    for source, hours in HOURS.items():
        if source in (FOX,MB,HAUS) and not os.getenv("ABUSECH_AUTH_KEY"):
            continue
        with psycopg.connect(dsn, connect_timeout=6, prepare_threshold=None) as db:
            if not db.execute("select pg_try_advisory_xact_lock(681027)").fetchone()[0]:
                continue
            previous = db.execute("""select now()-synced_at,success from classroom.feed_sync_logs
                where source=%s order by synced_at desc limit 1""", (source,)).fetchone()
            if previous and previous[0] < timedelta(hours=hours if previous[1] else 1):
                continue
            try:
                rows = download(source)
                prior = db.execute("""select total from classroom.feed_sync_logs where source=%s
                                      and success order by synced_at desc limit 1""", (source,)).fetchone()
                if prior and len(rows) < prior[0] * 0.25:
                    raise ValueError("Unexpected feed shrinkage")
                with db.transaction():
                    replace_snapshot(db, source, rows)
                success, total = True, len(rows)
            except Exception as error:
                print(source, "refresh failed", type(error).__name__, flush=True)
                success, total = False, 0
            db.execute("insert into classroom.feed_sync_logs(source,success,total) values (%s,%s,%s)",
                       (source, success, total))
            print(source, "imported", total, flush=True)


async def scheduler(dsn):
    while True:
        try:
            await asyncio.to_thread(sync, dsn)
        except psycopg.Error:
            print("Feed database unavailable. Check feeds.sql and connection.", flush=True)
        await asyncio.sleep(900)


# Only transfer exact matches and one health timestamp per source.
QUERY = """
    with snapshots as (
        select source, max(synced_at) as updated from classroom.feed_sync_logs
        where success group by source
    )
    select l.source, updated, s.indicator, s.category, s.family, s.confidence, s.first_seen, s.last_seen
    from snapshots l left join classroom.threat_sources s
    on s.source=l.source and s.indicator=any(%s)
"""


def lookup(pool, values):
    snapshots, matches = {}, {}
    with pool.connection(timeout=3) as db:
        with db.pipeline():
            db.execute("set local statement_timeout = '3s'")
            result = db.execute(QUERY, (values,))
            db.commit()
        for source, updated, value, *facts in result:
            snapshots[source] = updated
            if value:
                matches[source,value] = facts
    now = datetime.now(timezone.utc)
    return {value: [evidence(source, now, snapshots.get(source), matches.get((source,value)))
                    for source in SOURCES[target(value)[0]]] for value in values}


def evidence(source, now, updated, match):
    if not updated or not timedelta() <= now-updated < timedelta(hours=HOURS[source]*2):
        row = providers.missing(source, "Unavailable")
    elif not match:
        row = providers.missing(source)
        row["fact"] = "No match in this feed snapshot"
    else:
        category, family, confidence, first, last = match
        if source in CONTEXT:
            row = providers.record(source, CONTEXT[source] + ". Context only.", status="Context")
        else:
            row = providers.dated(source, "Exact malware-associated feed match", "strong", (last or first).timestamp())
            row["classification"] = providers.clean_fields({"Threat": category, "Family": family,
                "Feed confidence": f"{confidence}%" if confidence is not None else None})
            row["events"] = {k: v.timestamp() for k,v in (("First seen",first),("Last seen",last)) if v}
        row["match"] = True
    if updated:
        row["snapshot"] = updated.timestamp()
    row["feed"] = True
    return row


if __name__ == "__main__":
    load_dotenv(Path(__file__).resolve().parents[1]/".env", interpolate=False)
    sync(os.environ["DATABASE_URL"])
