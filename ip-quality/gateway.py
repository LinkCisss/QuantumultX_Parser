"""Private shared reputation cache. Python 3.10+, standard library only."""
import os, json, time, sqlite3, ipaddress, hmac, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.parse import urlencode
from datetime import datetime, timezone

TTL=8*3600
LOCK=threading.Lock()
DB=os.getenv("IPQ_DB","ip-quality.sqlite3")
def env(name): return os.environ.get(name,"")
def connect():
    db=sqlite3.connect(DB,timeout=30)
    db.execute("CREATE TABLE IF NOT EXISTS cache (ip TEXT PRIMARY KEY, value TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS quota (name TEXT, period TEXT, count INTEGER, PRIMARY KEY(name,period))")
    return db
def api(url,headers=None):
    with urlopen(Request(url,headers=headers or {}),timeout=8) as r:
        return json.load(r)
def spend(db,name,period,limit):
    row=db.execute("SELECT count FROM quota WHERE name=? AND period=?",(name,period)).fetchone()
    if row and row[0]>=limit: raise RuntimeError("quota")
    db.execute("INSERT INTO quota VALUES(?,?,1) ON CONFLICT(name,period) DO UPDATE SET count=count+1",(name,period))
    db.commit()
def evaluate(geo,abuse,scam,expires):
    country=geo.get("country_code")
    data=abuse["data"]
    risk=int(scam["score"])
    history=int(data["abuseConfidenceScore"])
    if not country or not (0<=risk<=100 and 0<=history<=100): raise ValueError("invalid evidence")
    agree=country==data.get("countryCode")
    proxy=scam.get("external_datasources",{})
    # 35 risk +25 abuse +20 region agreement +10 network context; QX adds up to 10 for observed dual stack.
    # Unknown network properties receive no positive evidence.
    network=10 if data.get("usageType") in ("Fixed Line ISP","Mobile ISP") else 5 if data.get("usageType") else 0
    score=round(35*(1-risk/100)+25*(1-history/100)+(20 if agree else 0)+network)
    return {"score":score,"country":country,"blocked":not agree or risk>=80 or history>=80 or data.get("isTor") is True,"expires":expires,"fraud":risk,"abuse":history}
def lookup(db,ip):
    ip_obj=ipaddress.ip_address(ip)
    if not ip_obj.is_global: raise ValueError("not public")
    now=int(time.time()*1000)
    row=db.execute("SELECT value FROM cache WHERE ip=?",(ip,)).fetchone()
    old=json.loads(row[0]) if row else {}
    if old.get("expires",0)>now:return old
    if not all(env(k) for k in ("IPINFO_TOKEN","ABUSEIPDB_KEY","SCAMALYTICS_USER","SCAMALYTICS_KEY")):raise RuntimeError("provider keys missing")
    today=datetime.now(timezone.utc).strftime("%Y-%m-%d")
    month=today[:7]
    # Reuse fraud scores for 48 hours. Limit shared reputation API use even when IPs churn.
    scam=old.get("_scam")
    scam_at=old.get("_scam_at",0)
    geo=api("https://api.ipinfo.io/lite/"+ip+"?"+urlencode({"token":env("IPINFO_TOKEN")}))
    spend(db,"abuse",today,int(os.getenv("ABUSE_DAILY_LIMIT","900")))
    abuse=api("https://api.abuseipdb.com/api/v2/check?"+urlencode({"ipAddress":ip,"maxAgeInDays":90}),{"Key":env("ABUSEIPDB_KEY"),"Accept":"application/json"})
    if not scam or now-scam_at>=48*3600*1000:
        spend(db,"scam",month,int(os.getenv("SCAM_MONTHLY_LIMIT","4500")))
        scam=api("https://api11.scamalytics.com/v3/"+env("SCAMALYTICS_USER")+"/?"+urlencode({"key":env("SCAMALYTICS_KEY"),"ip":ip}))
        scam_at=now
    result=evaluate(geo,abuse,scam,min(now+TTL*1000,scam_at+48*3600*1000))
    result.update(_scam=scam,_scam_at=scam_at)
    db.execute("INSERT OR REPLACE INTO cache VALUES(?,?)",(ip,json.dumps(result)))
    db.commit()
    return result
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_POST(self):
        if self.path!="/v1/reputation":return self.send_error(404)
        token=env("IPQ_TOKEN")
        if not token or not hmac.compare_digest(self.headers.get("Authorization",""),"Bearer "+token):return self.send_error(401)
        try:
            size=int(self.headers.get("Content-Length","0"))
            if not 0<size<=8192:raise ValueError()
            ips=json.loads(self.rfile.read(size))["ips"]
            if not isinstance(ips,list) or len(ips)>16:raise ValueError()
            ips=list(dict.fromkeys(ips))
        except (ValueError,KeyError,TypeError):return self.send_error(400)
        records={}
        with LOCK:
            with connect() as db:
                for ip in ips:
                    try:
                        result=lookup(db,ip)
                        records[ip]={k:v for k,v in result.items() if not k.startswith("_")}
                    except Exception:
                        # No credentials, provider outage, invalid address, quota exhaustion: unknown.
                        continue
        body=json.dumps({"records":records}).encode()
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
if __name__=="__main__":
    if not env("IPQ_TOKEN"):raise SystemExit("Set IPQ_TOKEN first")
    ThreadingHTTPServer((os.getenv("IPQ_BIND","127.0.0.1"),int(os.getenv("IPQ_PORT","8765"))),Handler).serve_forever()
