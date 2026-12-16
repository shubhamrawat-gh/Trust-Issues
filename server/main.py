import os, asyncio, ipaddress, re, time
from threading import Lock
from dotenv import load_dotenv
from . import providers
from math import ceil
from datetime import datetime, timezone, timedelta
from pathlib import Path
import httpx
import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ConfigDict

load_dotenv(Path(__file__).resolve().parents[1]/".env",interpolate=False)
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
DB = os.getenv("DATABASE_URL")
DAILY_LIMIT = int(os.getenv("DAILY_CHECK_LIMIT") or "40")
if not 1 <= DAILY_LIMIT <= 200:
    raise ValueError("DAILY_CHECK_LIMIT must be between 1 and 200")
MODE=os.getenv("ENABLE_LIVE","off")
LIVE=MODE=="local" or (MODE=="yes" and bool(DB))
RATINGS = [
    ("Critical","Very strong evidence of risk. Avoid interaction and contact your security team."),
    ("High","A significant warning was reported. Avoid interaction and verify through a trusted channel."),
    ("Moderate","A source raised a concern. Pause and verify the request independently."),
    ("Low","Limited evidence suggests lower risk. Verify sensitive requests independently."),
    ("Unknown","Insufficient current evidence. Use a trusted alternative or check again later.")
]

def priority(row):
    """Policy 0.2. Rank current warnings without treating engines as independent."""
    if row["status"] != "Report" or row["stale"]:
        return None
    if row["name"] == providers.VT:
        counts = row.get("counts")
        if not counts:
            return None
        weight = counts["malicious"] + 0.5 * counts["suspicious"]
        if not weight:
            return 10 if counts["harmless"] >= 5 else None
        # Diminishing returns on volume, plus a smaller, smoothed verdict share.
        volume = 55 * weight / (weight + 6)
        share = 20 * weight / (weight + counts["harmless"] + 5)
        return round(25 + volume + share)
    if row["name"] == providers.ABUSE:
        confidence = row.get("confidence")
        return round(25 + 0.65 * confidence) if confidence else None
    if row["name"] in (providers.FOX, providers.BAZAAR, providers.GOOGLE) and row["signal"] == "strong":
        return 80
    return None

def rating(score):
    if score is None: return 5
    if score >= 85: return 1
    if score >= 60: return 2
    if score >= 25: return 3
    return 4

@app.middleware("http")
async def protect(request, call_next):
    if request.method == "POST":
        size = request.headers.get("content-length", "")
        if not size.isdecimal() or len(size)>5 or int(size)>4096:
            from starlette.responses import Response
            return Response(status_code=413)
    response = await call_next(request)
    response.headers.update({"Cache-Control":"no-store","Referrer-Policy":"no-referrer",
                             "X-Content-Type-Options":"nosniff","Content-Security-Policy":
                             "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'"})
    return response

def assess(subject,scope,sources,now):
    rows=[]
    for i,item in enumerate(sources,1):
        date=item["date"]
        observed=datetime.fromisoformat(date+"T12:00:00+00:00") if date else None
        if "timestamp" in item:
            observed=datetime.fromtimestamp(item["timestamp"],timezone.utc)
        current=observed and timedelta() <= now-observed <= timedelta(days=30)
        rows.append(dict(item,ref=f"E{i}",answered=item["status"] in ("Report","No record","Context"),
                         stale=item["status"]=="Report" and not current))
    answered=sum(r["answered"] for r in rows)
    for row in rows:
        row["priority"] = priority(row)
    # Providers can share feeds. Take the strongest result once.
    score = max((row["priority"] for row in rows if row["priority"] is not None), default=None)
    if score == 10 and (any(not r["answered"] and r["name"]!=providers.OTX for r in rows) or any(
        row["stale"] and row["signal"] in ("strong","caution") for row in rows)):
        score = None
    rule = rating(score)
    band,action = RATINGS[rule-1]
    drivers = [row["ref"] for row in rows if score is not None and row["priority"] == score]
    reasons=[f'{r["name"]} [{r["ref"]}] â€” {r["fact"]}' + (" (outside the freshness window)" if r["stale"] else "") for r in rows]
    if any(row["priority"] == 10 for row in rows) and rule<=3: reasons.append("The reports disagree. A negative finding cannot cancel a warning")
    return dict(subject=subject,scope=scope,rows=rows,answered=answered,rule=rule,band=band,
                score=score,action=action,at=now.isoformat(),policy="0.2",drivers=drivers,
                explanation=". ".join(reasons)+".")

@app.get("/api/config")
def config():
    return dict(live=LIVE,routes=providers.routes(),ai=bool(os.getenv("GEMINI_API_KEY")),history=False)

def target(value):
    if re.fullmatch("[a-fA-F0-9]{64}",value): return "files",value.lower()
    try:
        ip=ipaddress.ip_address(value)
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",value):
            raise HTTPException(400)
        if value.split(".")[-1] in {"example","invalid","internal","test","lan","local","localhost","home","corp","onion","arpa"}:
            raise HTTPException(400)
        return "domains",value
    if not ip.is_global or ip.is_multicast or ip.is_reserved or "%" in value or str(ip)!=value:
        raise HTTPException(400)
    return "ip_addresses",str(ip)

class Lookup(BaseModel):
    model_config=ConfigDict(extra="forbid")
    value:str=Field(min_length=1,max_length=253)

    ai:bool=False
    recipients:list[str]=Field(max_length=4)

lock=Lock()
last_call=0
used=0
day=None

def check_budget(calls, elapsed, interval):
    if calls >= DAILY_LIMIT:
        raise HTTPException(429, "Daily allowance exhausted")
    if elapsed < interval:
        wait = max(1, ceil(interval - elapsed))
        raise HTTPException(429, "Checks too close together", headers={"Retry-After": str(wait)})

def reserve(names):
    global last_call, used, day
    if DB:
        with psycopg.connect(DB, connect_timeout=5, prepare_threshold=None) as db:
            db.execute("set local statement_timeout = '2s'")
            return reserve_in_db(db, names)
    with lock:
        today = datetime.now(timezone.utc).date()
        if day != today:
            used, day = 0, today
        check_budget(used, time.time() - last_call, 16)
        used += 1
        last_call = time.time()
        return True

def reserve_in_db(db, names):
    # Serialize the quota decision, then release the lock before contacting any provider.
    row = db.execute("""
        select date_utc, calls, last_call, last_vt
        from classroom.usage where id = 1 for update
    """).fetchone()
    if row is None:
        raise HTTPException(503, "Quota unavailable")
    day_used, count, previous, vt = row
    now = db.execute("select clock_timestamp()").fetchone()[0].astimezone(timezone.utc)
    if day_used != now.date():
        count = 0
    available = vt is None or (now - vt).total_seconds() >= 16
    # When another reputation provider can answer, allow a partial report.
    alternatives = set(names) - {providers.VT, providers.INFO, providers.OTX}
    check_budget(count, (now - previous).total_seconds() if previous else 16, 3)
    if providers.VT in names and not available and not alternatives:
        check_budget(count, (now - vt).total_seconds(), 16)
    use_vt = providers.VT in names and available
    updated = db.execute("""
        update classroom.usage set date_utc = %s, calls = %s, last_call = %s, last_vt = %s
        where id = 1 returning calls
    """, (now.date(), count + 1, now, now if use_vt else vt)).fetchone()
    if not updated:
        raise HTTPException(503, "Quota unavailable")
    return use_vt

@app.post("/api/check")
async def live(data:Lookup,request:Request):
    if not LIVE:raise HTTPException(403)
    if MODE=="local" and (request.client.host not in ("127.0.0.1","::1") or
        request.url.hostname not in ("127.0.0.1","localhost","::1")): raise HTTPException(403)
    if request.headers.get("sec-fetch-site","same-origin")!="same-origin":raise HTTPException(403)
    kind,value=target(data.value)
    names=providers.routes()[kind]
    if not names or names!=data.recipients: raise HTTPException(400)
    try:
        use_vt = await asyncio.wait_for(asyncio.to_thread(reserve, names), 8)
    except (psycopg.Error,TimeoutError):
        raise HTTPException(503) from None
    async with httpx.AsyncClient(timeout=4,trust_env=False,headers={"Accept-Encoding":"identity","Accept":"application/json"}) as client:
        async def lookup(name):
            if name == providers.VT and not use_vt:
                return dict(providers.missing(name, "Limited"), fact="Skipped during the 16-second VirusTotal cooldown")
            return await providers.lookup(client, name, kind, value)
        checks = [lookup(name) for name in names]
        if kind == "domains":
            checks.append(providers.favicon(client, value))
        items = await asyncio.gather(*checks)
        icon = items.pop() if kind == "domains" else None
        rows=[item for name,item in zip(names,items) if name!=providers.INFO]
        result=assess(value,{"domains":"Domain","files":"File hash","ip_addresses":"IP address"}[kind],
                      rows,datetime.now(timezone.utc))
        if providers.INFO in names:
            context=items[names.index(providers.INFO)]
            result["network"]=context if isinstance(context,str) and context else "Network details unavailable"
        if data.ai and result["answered"] and os.getenv("GEMINI_API_KEY"):
            try:
                result["ai"]=await asyncio.wait_for(providers.explain(client,result),14)
            except (httpx.HTTPError,KeyError,IndexError,ValueError,TypeError,AttributeError,TimeoutError):
                result["ai"]=None
    if icon:
        result["favicon"] = icon
    return result

app.mount("/",StaticFiles(directory=Path(__file__).resolve().parents[1]/"out",html=True,check_dir=False))
