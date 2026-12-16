import os, asyncio, ipaddress, re, time
from threading import Lock
from dotenv import load_dotenv
from . import providers
from datetime import datetime, timezone, timedelta
from pathlib import Path
import httpx
import psycopg
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ConfigDict

load_dotenv(Path(__file__).resolve().parents[1]/".env",interpolate=False)
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
DB = os.getenv("DATABASE_URL")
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
    reasons=[f'{r["name"]} [{r["ref"]}] — {r["fact"]}' + (" (outside the freshness window)" if r["stale"] else "") for r in rows]
    if any(row["priority"] == 10 for row in rows) and rule<=3: reasons.append("The reports disagree. A negative finding cannot cancel a warning")
    return dict(subject=subject,scope=scope,rows=rows,answered=answered,rule=rule,band=band,
                score=score,action=action,at=now.isoformat(),policy="0.2",drivers=drivers,
                explanation=". ".join(reasons)+".")

@app.get("/api/config")
def config():
    return dict(live=LIVE,routes=providers.routes(),ai=bool(os.getenv("GEMINI_API_KEY")))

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

def reserve():
    global last_call,used,day
    if DB:
        with psycopg.connect(DB,connect_timeout=2,prepare_threshold=None) as db:
            db.execute("set local statement_timeout='1s'")
            return db.execute("""update classroom.usage set
                calls=case when date_utc=(now() at time zone 'UTC')::date then calls+1 else 1 end,
                date_utc=(now() at time zone 'UTC')::date,last_call=now()
                where id=1 and last_call < now()-interval '16 seconds'
                and (calls<40 or date_utc<>(now() at time zone 'UTC')::date) returning calls""").fetchone() is not None
    with lock:
        today=datetime.now(timezone.utc).date()
        if day!=today: used,day=0,today
        if used>=40 or time.time()-last_call<16:return False
        used+=1
        last_call=time.time()
        return True

from fastapi import Request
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
        permitted=await asyncio.wait_for(asyncio.to_thread(reserve),3)
    except (psycopg.Error,TimeoutError):
        raise HTTPException(503) from None
    if not permitted: raise HTTPException(429)
    async with httpx.AsyncClient(timeout=4,trust_env=False,headers={"Accept-Encoding":"identity","Accept":"application/json"}) as client:
        items=await asyncio.gather(*(providers.lookup(client,name,kind,value) for name in names))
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
        return result

app.mount("/",StaticFiles(directory=Path(__file__).resolve().parents[1]/"out",html=True,check_dir=False))
