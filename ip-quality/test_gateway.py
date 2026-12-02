import http.client
import json
import os
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import gateway


IP4 = "8.8.8.8"
IP6 = "2001:4860:4860::8888"
IP6_FULL = "2001:4860:4860:0:0:0:0:8888"


class GatewayTest(unittest.TestCase):
    def setUp(self):
        directory = self.enter(tempfile.TemporaryDirectory())
        self.enter(patch.object(gateway, "DB", str(Path(directory) / "reputation.sqlite3")))
        self.enter(patch.dict(os.environ, {
            "IPINFO_TOKEN": "test-info", "ABUSEIPDB_KEY": "test-abuse",
            "SCAMALYTICS_USER": "test-user", "SCAMALYTICS_KEY": "test-scam",
            "IPQ_TOKEN": "test-gateway", "ABUSE_DAILY_LIMIT": "900", "SCAM_MONTHLY_LIMIT": "4500",
        }))

    def enter(self, manager):
        result = manager.__enter__()
        self.addCleanup(manager.__exit__, None, None, None)
        return result

    def fixture(self, provider, url, headers=None):
        endpoint = urlsplit(url)
        query = parse_qs(endpoint.query)
        if provider == "ipinfo":
            self.assertEqual(endpoint.netloc, "api.ipinfo.io")
            self.assertEqual(headers["Authorization"], "Bearer test-info")
            self.assertEqual(query, {})
            return {
                "ip": endpoint.path.split("/")[-1], "asn": "AS15169", "as_name": "Google LLC",
                "as_domain": "google.com", "country": "United States", "country_code": "US",
            }
        if provider == "abuseipdb":
            self.assertEqual(endpoint.netloc, "api.abuseipdb.com")
            self.assertEqual(headers["Key"], "test-abuse")
            self.assertEqual(query["maxAgeInDays"], ["90"])
            self.assertNotIn("key", query)
            return {"data": {
                "ipAddress": query["ipAddress"][0], "isPublic": True, "countryCode": "US",
                "abuseConfidenceScore": 0, "usageType": "Fixed Line ISP", "isTor": False,
            }}
        self.assertEqual(endpoint.netloc, "api11.scamalytics.com")
        self.assertEqual(endpoint.path, "/v3/test-user/")
        self.assertEqual(query["key"], ["test-scam"])
        return {"scamalytics": {
            "status": "ok", "mode": "live", "ip": query["ip"][0],
            "scamalytics_score": 0, "scamalytics_risk": "low",
            "scamalytics_proxy": {"is_vpn": False}, "credits": {"remaining": 4999},
        }, "external_datasources": {}}

    def test_uses_live_v3_shape_and_refreshes_legacy_rows(self):
        with closing(gateway.connect()) as db, patch.object(gateway, "api", side_effect=self.fixture) as api:
            db.execute("INSERT INTO cache VALUES(?,?)", (IP4, json.dumps({"score": 99, "expires": 2**50})))
            db.commit()
            result = gateway.lookup(db, IP4)
            self.assertEqual((result["score"], result["country"], result["blocked"]), (90, "US", False))
            self.assertEqual(result["_scam"], {"risk": 0})
            self.assertEqual(gateway.lookup(db, IP4), result)
            self.assertEqual(api.call_count, 3)
            with patch.object(gateway.time, "time", return_value=result["expires"] / 1000 + 1):
                gateway.lookup(db, IP4)
            self.assertEqual(api.call_count, 5)

    def test_rejects_bad_scamalytics_evidence(self):
        valid = {"status": "ok", "mode": "live", "ip": IP4, "scamalytics_score": "0"}
        for changes in ({"status": "error"}, {"mode": "test"}, {"ip": "1.1.1.1"},
                        {"scamalytics_score": -1}, {"scamalytics_score": True},
                        {"scamalytics_score": "unavailable"}):
            with self.subTest(changes=changes), patch.object(
                gateway, "api", return_value={"scamalytics": {**valid, **changes}}
            ):
                with self.assertRaisesRegex(gateway.LookupError, "^scamalytics_invalid_response$"):
                    gateway.scamalytics(IP4)
        with patch.object(gateway, "api", return_value={"scamalytics": valid}):
            self.assertEqual(gateway.scamalytics(IP4), {"risk": 0})

    def test_mismatched_country_and_tor_block(self):
        data = {"abuseConfidenceScore": 0, "countryCode": "SG", "isTor": False}
        self.assertTrue(gateway.evaluate("US", data, {"risk": 0}, 1)["blocked"])
        self.assertTrue(gateway.evaluate("SG", {**data, "isTor": True}, {"risk": 0}, 1)["blocked"])

    def test_quota_skips_metered_requests_and_preserves_cache(self):
        with closing(gateway.connect()) as db, patch.object(gateway, "api", side_effect=self.fixture) as api:
            with patch.dict(os.environ, {"ABUSE_DAILY_LIMIT": "1"}):
                first = gateway.lookup(db, IP4)
                self.assertEqual(gateway.lookup(db, IP4), first)
                with self.assertRaisesRegex(gateway.LookupError, "^abuse_quota$"):
                    gateway.lookup(db, IP6)
                self.assertEqual([call.args[0] for call in api.call_args_list].count("abuseipdb"), 1)
                self.assertEqual([call.args[0] for call in api.call_args_list].count("scamalytics"), 1)

    def test_ipinfo_failure_and_scam_quota_do_not_spend_abuse_quota(self):
        with closing(gateway.connect()) as db, patch.object(gateway, "api", side_effect=self.fixture) as api:
            api.side_effect = gateway.LookupError("ipinfo_http_403")
            with self.assertRaisesRegex(gateway.LookupError, "^ipinfo_http_403$"):
                gateway.lookup(db, IP4)
            self.assertEqual(api.call_count, 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM quota").fetchone()[0], 0)
            api.side_effect = self.fixture
            with patch.dict(os.environ, {"SCAM_MONTHLY_LIMIT": "0"}):
                with self.assertRaisesRegex(gateway.LookupError, "^scam_quota$"):
                    gateway.lookup(db, IP4)
            self.assertEqual(api.call_count, 2)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM quota").fetchone()[0], 0)

    def test_http_auth_invalid_inputs_and_canonical_cache_keys(self):
        server = self.enter(gateway.ThreadingHTTPServer(("127.0.0.1", 0), gateway.Handler))
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)

        def post(ips, token=None):
            with closing(http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)) as conn:
                headers = {"Authorization": "Bearer " + token} if token else {}
                conn.request("POST", "/v1/reputation", json.dumps({"ips": ips}), headers)
                response = conn.getresponse()
                body = response.read()
                return response.status, json.loads(body) if response.status == 200 else None

        with patch.object(gateway, "api", side_effect=self.fixture) as api:
            self.assertEqual(post([IP4])[0], 401)
            self.assertEqual(post([{"ip": IP4}], "test-gateway")[0], 400)
            status, data = post([IP6, IP6_FULL, IP6, "127.0.0.1", "224.0.0.1"], "test-gateway")
            self.assertEqual(status, 200)
            self.assertEqual(data["records"][IP6], data["records"][IP6_FULL])
            self.assertEqual(set(data["records"][IP6]), {"score", "country", "blocked", "expires", "fraud", "abuse"})
            self.assertEqual(data["errors"], {"127.0.0.1": "invalid_ip", "224.0.0.1": "invalid_ip"})
            self.assertEqual(post([IP6], "test-gateway")[0], 200)
            self.assertEqual(api.call_count, 3)


if __name__ == "__main__":
    unittest.main()
