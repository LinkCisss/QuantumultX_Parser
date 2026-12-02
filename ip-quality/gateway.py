"""Private shared reputation cache. Python 3.9+, standard library only."""

import hmac
import ipaddress
import json
import os
import re
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

TTL = 8 * 3600 * 1000
SCAM_TTL = 48 * 3600 * 1000
CACHE_VERSION = 2
DB = os.getenv("IPQ_DB", "ip-quality.sqlite3")
PROVIDER_KEYS = ("IPINFO_TOKEN", "ABUSEIPDB_KEY", "SCAMALYTICS_USER", "SCAMALYTICS_KEY")
LOOKUPS = ThreadPoolExecutor(max_workers=8)
UPSTREAM = ThreadPoolExecutor(max_workers=24)
PENDING = {}
PENDING_LOCK = threading.Lock()


class LookupError(Exception):
    """A fixed error code safe to return to the authenticated client."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = build_opener(NoRedirect())


def connect():
    db = sqlite3.connect(DB, timeout=4)
    db.execute("CREATE TABLE IF NOT EXISTS cache (ip TEXT PRIMARY KEY, value TEXT)")
    db.execute(
        "CREATE TABLE IF NOT EXISTS quota (name TEXT, period TEXT, count INTEGER,"
        " PRIMARY KEY(name,period))"
    )
    return db


def api(provider, url, headers=None):
    request = Request(url, headers={"Accept": "application/json", **(headers or {})})
    try:
        with OPENER.open(request, timeout=4) as response:
            return json.load(response)
    except HTTPError as error:
        error.close()
        raise LookupError(f"{provider}_http_{error.code}") from None
    except (URLError, OSError):
        raise LookupError(f"{provider}_unreachable") from None
    except ValueError:
        raise LookupError(f"{provider}_invalid_response") from None


def spend(db, name, period, limit):
    if limit <= 0:
        raise LookupError(f"{name}_quota")
    change = db.execute(
        "INSERT INTO quota VALUES(?,?,1) ON CONFLICT(name,period)"
        " DO UPDATE SET count=count+1 WHERE count < ?",
        (name, period, limit),
    )
    if change.rowcount != 1:
        raise LookupError(f"{name}_quota")


def public_ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("invalid IP address")
    ip = ipaddress.ip_address(value)
    address = getattr(ip, "ipv4_mapped", None) or ip
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError("invalid IP address")
    return str(address)


def country_code(value):
    if isinstance(value, str) and re.fullmatch(r"[A-Z]{2}", value):
        return value
    raise ValueError("invalid country code")


def risk_score(value, allow_string=False):
    if allow_string and isinstance(value, str) and re.fullmatch(r"[0-9]{1,3}", value):
        value = int(value)
    if type(value) is not int or not 0 <= value <= 100:
        raise ValueError("invalid score")
    return value


def ipinfo(ip):
    payload = api(
        "ipinfo", "https://api.ipinfo.io/lite/" + quote(ip, safe=":"),
        {"Authorization": "Bearer " + os.environ["IPINFO_TOKEN"]},
    )
    try:
        if public_ip(payload["ip"]) != ip or payload.get("bogon") is True:
            raise ValueError()
        return country_code(payload["country_code"])
    except (KeyError, TypeError, ValueError):
        raise LookupError("ipinfo_invalid_response") from None


def abuseipdb(ip):
    query = urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    payload = api(
        "abuseipdb", "https://api.abuseipdb.com/api/v2/check?" + query,
        {"Key": os.environ["ABUSEIPDB_KEY"]},
    )
    try:
        data = payload["data"]
        if public_ip(data["ipAddress"]) != ip or data.get("isPublic") is not True:
            raise ValueError()
        risk_score(data["abuseConfidenceScore"])
        return data
    except (KeyError, TypeError, ValueError):
        raise LookupError("abuseipdb_invalid_response") from None


def scamalytics(ip):
    user = quote(os.environ["SCAMALYTICS_USER"], safe="")
    query = urlencode({"key": os.environ["SCAMALYTICS_KEY"], "ip": ip})
    # The vendor requires a query-string key. Send it only to this HTTPS host.
    payload = api("scamalytics", f"https://api11.scamalytics.com/v3/{user}/?{query}")
    try:
        data = payload["scamalytics"]
        if data["status"] != "ok" or data.get("mode", "live") != "live":
            raise ValueError()
        if public_ip(data["ip"]) != ip:
            raise ValueError()
        return {"risk": risk_score(data["scamalytics_score"], allow_string=True)}
    except (KeyError, TypeError, ValueError):
        raise LookupError("scamalytics_invalid_response") from None


def evaluate(country, abuse, scam, expires):
    risk = scam["risk"]
    history = abuse["abuseConfidenceScore"]
    agree = country == abuse.get("countryCode")
    usage = abuse.get("usageType")
    # QX adds up to 10 points for observed dual stack.
    network = 10 if usage in ("Fixed Line ISP", "Mobile ISP") else 5 if usage else 0
    score = round(35 * (1 - risk / 100) + 25 * (1 - history / 100) + (20 if agree else 0) + network)
    blocked = not agree or risk >= 80 or history >= 80 or abuse.get("isTor") is True
    return {
        "score": score, "country": country, "blocked": blocked,
        "expires": expires, "fraud": risk, "abuse": history,
    }


def lookup(db, ip):
    now = int(time.time() * 1000)
    row = db.execute("SELECT value FROM cache WHERE ip=?", (ip,)).fetchone()
    old = json.loads(row[0]) if row else {}
    if old.get("_version") != CACHE_VERSION:
        old = {}
    if old.get("expires", 0) > now:
        return old
    if not all(os.getenv(key) for key in PROVIDER_KEYS):
        raise LookupError("provider_keys_missing")

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    scam = old.get("_scam")
    scam_at = old.get("_scam_at", 0)
    needs_scam = not scam or now - scam_at >= SCAM_TTL
    country = ipinfo(ip)
    with db:
        spend(db, "abuse", today, int(os.getenv("ABUSE_DAILY_LIMIT", "900")))
        if needs_scam:
            spend(db, "scam", today[:7], int(os.getenv("SCAM_MONTHLY_LIMIT", "4500")))
    abuse_future = UPSTREAM.submit(abuseipdb, ip)
    if needs_scam:
        scam_future = UPSTREAM.submit(scamalytics, ip)
        wait((abuse_future, scam_future))
        scam = scam_future.result()
        scam_at = int(time.time() * 1000)
        if abuse_future.exception():
            save_cache(db, ip, dict(old, _version=CACHE_VERSION, _scam=scam, _scam_at=scam_at))
    result = evaluate(country, abuse_future.result(), scam, min(now + TTL, scam_at + SCAM_TTL))
    result.update(_version=CACHE_VERSION, _scam=scam, _scam_at=scam_at)
    save_cache(db, ip, result)
    return result


def save_cache(db, ip, result):
    with db:
        db.execute("INSERT OR REPLACE INTO cache VALUES(?,?)", (ip, json.dumps(result)))


def lookup_ip(ip):
    with closing(connect()) as db:
        return lookup(db, ip)


def clear_pending(ip, future):
    with PENDING_LOCK:
        if PENDING.get(ip) is future:
            del PENDING[ip]


def submit_lookup(ip):
    with PENDING_LOCK:
        future = PENDING.get(ip)
        if future is not None:
            return future
        future = LOOKUPS.submit(lookup_ip, ip)
        PENDING[ip] = future
    future.add_done_callback(lambda completed: clear_pending(ip, completed))
    return future


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != "/v1/reputation":
            return self.send_error(404)
        token = os.getenv("IPQ_TOKEN", "")
        header = self.headers.get("Authorization", "")
        if not token or not hmac.compare_digest(header.encode(), ("Bearer " + token).encode()):
            return self.send_error(401)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 8192:
                raise ValueError()
            ips = json.loads(self.rfile.read(size))["ips"]
            if not isinstance(ips, list) or len(ips) > 16 or any(not isinstance(ip, str) for ip in ips):
                raise ValueError()
        except (ValueError, KeyError, TypeError):
            return self.send_error(400)
        except TimeoutError:
            return self.send_error(408)

        futures = {}
        errors = {}
        for ip in dict.fromkeys(ips):
            try:
                canonical = public_ip(ip)
            except ValueError:
                errors[ip] = "invalid_ip"
                continue
            futures[ip] = canonical

        jobs = {ip: submit_lookup(ip) for ip in set(futures.values())}
        done, _ = wait(jobs.values(), timeout=9)
        records = {}
        for ip, canonical in futures.items():
            future = jobs[canonical]
            if future not in done:
                errors[ip] = "lookup_pending"
                continue
            try:
                result = future.result()
            except LookupError as error:
                errors[ip] = str(error)
            except (sqlite3.Error, ValueError):
                errors[ip] = "cache_or_configuration_error"
            else:
                records[ip] = {key: value for key, value in result.items() if not key.startswith("_")}

        body = json.dumps({"records": records, "errors": errors}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    if not os.getenv("IPQ_TOKEN"):
        raise SystemExit("Set IPQ_TOKEN first")
    os.umask(0o077)
    with ThreadingHTTPServer((os.getenv("IPQ_BIND", "127.0.0.1"), int(os.getenv("IPQ_PORT", "8765"))), Handler) as server:
        server.serve_forever()
