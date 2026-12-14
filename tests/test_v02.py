import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, "..", "examples"))

import lab_server  # noqa: E402
from noisediff import ui  # noqa: E402
from noisediff.cli import main  # noqa: E402
from noisediff.har import load_har  # noqa: E402
from noisediff.requests_io import Req, apply_identity  # noqa: E402
from noisediff.retest import build_retest  # noqa: E402
from noisediff.scope import Scope  # noqa: E402

PORT = 8192
EX = os.path.join(HERE, "..", "examples")
IDS = os.path.join(EX, "identities.json")


def write(text, name="f.txt"):
    p = os.path.join(tempfile.mkdtemp(), name)
    with open(p, "w") as f:
        f.write(text)
    return p


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = lab_server.serve(PORT)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        lab_server.STATE["fixed"] = False

    def har(self):
        with open(os.path.join(EX, "sample.har")) as f:
            text = f.read().replace("8099", str(PORT))
        return write(text, "s.har")

    def req(self, name):
        with open(os.path.join(EX, "requests", name)) as f:
            return write(f.read().replace("8099", str(PORT)), name)

    def cli(self, cmd, *extra):
        out = os.path.join(tempfile.mkdtemp(), "o.json")
        code = main([cmd, "--identities", IDS, "--allow", "127.0.0.1", "--scheme", "http", "--delay", "0", "--quiet",
                     "--no-color", "--json", out, *extra])
        with open(out) as f:
            return code, json.load(f), out


class HarTests(Base):
    def test_har_filters_and_strips_credentials(self):
        reqs, skipped = load_har(self.har(), scope=Scope(["127.0.0.1"]))
        self.assertEqual([r.label() for r in reqs], ["GET /api/orders/1042", "POST /graphql [GetOrderVuln]"])
        self.assertEqual(skipped["out_of_scope"], 1)
        self.assertEqual(skipped["static"], 1)
        self.assertEqual(skipped["unsafe_method"], 2)  # DELETE and GraphQL mutation
        self.assertEqual(skipped["duplicate"], 1)
        unsafe, _ = load_har(self.har(), scope=Scope(["127.0.0.1"]), include_unsafe=True)
        self.assertEqual(len(unsafe), 4)

    def test_credentials_never_leak_between_identities(self):
        req = Req("GET", "http://x.test/a", [("Authorization", "Bearer SAVED"), ("Cookie", "s=SAVED"), ("Accept", "a")])
        sent = dict(apply_identity(req, {"headers": {"Authorization": "Bearer OTHER"}}).headers)
        self.assertEqual(sent["Authorization"], "Bearer OTHER")
        self.assertNotIn("Cookie", sent)
        self.assertEqual(sent["Accept"], "a")

    def test_cache_headers_are_not_replayed(self):
        req = Req("GET", "http://x.test/a", [("If-None-Match", 'W/"abc"'), ("If-Modified-Since", "x"), ("Accept", "a")])
        sent = dict(apply_identity(req, {"headers": {"Authorization": "Bearer T"}}).headers)
        self.assertNotIn("If-None-Match", sent)
        self.assertNotIn("If-Modified-Since", sent)
        self.assertEqual(sent["Accept"], "a")

    def test_304_owner_gets_a_helpful_invalid(self):
        from noisediff.classify import classify, INVALID
        verdict, why = classify(304, 304, None)
        self.assertEqual(verdict, INVALID)
        self.assertIn("Disable cache", why)

    def test_har_run(self):
        code, data, _ = self.cli("compare", "--har", self.har())
        self.assertEqual([r["verdict"] for r in data["results"]], ["LIKELY_BOLA", "LIKELY_BOLA"])
        self.assertEqual(code, 3)


class TextAndGraphQL(Base):
    def test_html_and_graphql(self):
        code, data, _ = self.cli("compare", "--check-anonymous", "--req", self.req("05_orders_html.req"),
                                 "--req", self.req("06_graphql_secure.curl"), "--req", self.req("07_graphql_vulnerable.curl"))
        v = [r["verdict"] for r in data["results"]]
        self.assertEqual(v, ["LIKELY_BOLA", "BLOCKED", "LIKELY_BOLA"], v)
        html_res = data["results"][0]
        self.assertEqual(html_res["kind"], "text")
        blob = json.dumps(html_res["matched"])
        self.assertNotIn("alice@example.test", blob)
        self.assertNotIn("Alice Sample", blob)  # text lines are masked by default
        self.assertTrue(data["results"][2]["graphql"])
        self.assertIn("$.extensions.requestId", {n["path"] for n in data["results"][2]["noise"]})


class Retest(Base):
    def test_fixed_still_regressed(self):
        har = self.har()
        c0, before, p0 = self.cli("compare", "--har", har)
        lab_server.STATE["fixed"] = True
        html = os.path.join(tempfile.mkdtemp(), "rt.html")
        c1, after, p1 = self.cli("retest", "--har", har, "--previous", p0, "--retest-html", html)
        rows = {r["endpoint"]: r["status"] for r in build_retest(before, after["results"])["rows"]}
        self.assertEqual(rows["GET /api/orders/1042"], "FIXED")
        self.assertEqual(rows["POST /graphql [GetOrderVuln]"], "STILL_VULNERABLE")
        self.assertEqual(c1, 3)  # one is still open
        with open(html) as f:
            page = f.read()
        self.assertIn("FIXED", page)
        lab_server.STATE["fixed"] = False
        _, _, _ = self.cli("retest", "--har", har, "--previous", p1)
        rows2 = {r["endpoint"]: r["status"] for r in build_retest(after, json.load(open(p1))["results"])["rows"]}
        self.assertTrue(rows2)

    def test_regression_detected(self):
        har = self.har()
        lab_server.STATE["fixed"] = True
        _, fixed, p = self.cli("compare", "--har", har)
        lab_server.STATE["fixed"] = False
        _, now, _ = self.cli("retest", "--har", har, "--previous", p)
        rt = build_retest(fixed, now["results"])
        self.assertEqual({r["endpoint"]: r["status"] for r in rt["rows"]}["GET /api/orders/1042"], "REGRESSED")

    def test_bad_previous_file(self):
        bad = write("{}")
        code = main(["retest", "--identities", IDS, "--allow", "127.0.0.1", "--scheme", "http", "--req", self.req("01_orders_vulnerable.req"),
                     "--previous", bad, "--quiet"])
        self.assertEqual(code, 2)


class UITests(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.ui, cls.state = ui.make_server(0)
        threading.Thread(target=cls.ui.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.state.port}"

    @classmethod
    def tearDownClass(cls):
        cls.ui.shutdown()
        cls.ui.server_close()
        super().tearDownClass()

    def call(self, path, data=None, token=None, host=None, origin=None):
        h = {"Content-Type": "application/json"}
        if token is not None:
            h["X-NoiseDiff-Token"] = token
        if host:
            h["Host"] = host
        if origin:
            h["Origin"] = origin
        req = urllib.request.Request(self.base + path, data=json.dumps(data).encode() if data is not None else None, headers=h)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            body = e.read().decode()
            e.close()
            return e.code, body

    def form(self, **kw):
        with open(os.path.join(EX, "requests", "01_orders_vulnerable.req")) as f:
            raw = f.read().replace("8099", str(PORT))
        d = dict(requests=raw,
                 owner="Authorization: Bearer tokenA", other="Authorization: Bearer tokenB", allow="127.0.0.1", scheme="http",
                 baseline=3, delay=0, check_anonymous=True, show_values=False)
        d.update(kw)
        return d

    def test_binds_loopback_only(self):
        self.assertEqual(self.ui.server_address[0], "127.0.0.1")

    def test_requires_token_host_and_origin(self):
        self.assertEqual(self.call("/api/run", self.form())[0], 403)  # no token
        self.assertEqual(self.call("/api/run", self.form(), token="wrong")[0], 403)
        self.assertEqual(self.call("/api/run", self.form(), token=self.state.token, host="evil.test")[0], 403)  # DNS rebinding
        self.assertEqual(self.call("/api/run", self.form(), token=self.state.token, origin="http://evil.test")[0], 403)  # CSRF
        self.assertEqual(self.call("/")[0], 403)
        self.assertEqual(self.call("/report")[0], 403)

    def test_page_and_run(self):
        code, page = self.call("/?t=" + self.state.token)
        self.assertEqual(code, 200)
        self.assertIn("Noise", page)
        code, body = self.call("/api/run", self.form(), token=self.state.token)
        self.assertEqual(code, 200, body)
        self.assertIn("LIKELY BROKEN ACCESS CONTROL", json.loads(body)["summary"])
        code, rep = self.call("/report?t=" + self.state.token)
        self.assertEqual(code, 200)
        self.assertIn("LIKELY BROKEN ACCESS CONTROL", rep)
        self.assertNotIn("alice@example.test", rep)  # masked

    def har_text(self):
        with open(os.path.join(EX, "sample.har")) as f:
            return f.read().replace("8099", str(PORT))

    def test_ui_har_retest_and_downloads(self):
        tok = self.state.token
        code, body = self.call("/api/run", self.form(source="har", har=self.har_text(), requests=""), token=tok)
        self.assertEqual(code, 200, body)
        summary = json.loads(body)["summary"]
        self.assertIn("HAR: 2 request(s) imported", summary)
        self.assertIn("2 x LIKELY BROKEN ACCESS CONTROL", summary)
        code, js = self.call("/download/results.json?t=" + tok)
        self.assertEqual(code, 200)
        before = json.loads(js)
        self.assertEqual(len(before["results"]), 2)
        lab_server.STATE["fixed"] = True
        code, body = self.call("/api/run", self.form(mode="retest", previous_from_session=True, source="har", har=self.har_text()), token=tok)
        self.assertEqual(code, 200, body)
        self.assertIn("1 x fixed", json.loads(body)["summary"])
        code, rep = self.call("/download/report.html?t=" + tok)
        self.assertIn("retest report", rep)
        self.assertIn("FIXED", rep)
        # retest from an uploaded results.json
        lab_server.STATE["fixed"] = False
        code, body = self.call("/api/run", self.form(mode="retest", previous=before, source="har", har=self.har_text()), token=tok)
        self.assertEqual(code, 200, body)
        self.assertIn("still vulnerable", json.loads(body)["summary"])

    def test_ui_errors_are_clear(self):
        tok = self.state.token
        code, body = self.call("/api/run", self.form(source="har", har=None), token=tok)
        self.assertEqual(code, 400)
        code, body = self.call("/api/run", self.form(source="har", har="not json"), token=tok)
        self.assertEqual(code, 400)
        code, body = self.call("/api/run", self.form(mode="retest", previous={"x": 1}), token=tok)
        self.assertEqual(code, 400)
        self.assertIn("results.json", body)

    def test_branding_embedded_and_no_external_loads(self):
        code, page = self.call("/?t=" + self.state.token)
        self.assertIn("data:image/png;base64,", page)
        self.assertIn("data:font/woff2;base64,", page)
        self.assertNotIn("googleapis", page)
        self.assertNotIn("http://", page.replace("http://127.0.0.1", ""))

    def test_scope_enforced_in_ui(self):
        code, body = self.call("/api/run", self.form(allow="other.test"), token=self.state.token)
        self.assertEqual(code, 400)
        self.assertIn("not in the allowed list", body)
        code, body = self.call("/api/run", self.form(allow=""), token=self.state.token)
        self.assertEqual(code, 400)


if __name__ == "__main__":
    unittest.main()


class TestCredentialsAndHosts(unittest.TestCase):
    def test_bare_token(self):
        from noisediff.requests_io import parse_credentials
        h, n = parse_credentials("eyJabc.def.ghi")
        self.assertEqual(h, {"Authorization": "Bearer eyJabc.def.ghi"})
        self.assertTrue(n)

    def test_bearer_and_full_line_and_split(self):
        from noisediff.requests_io import parse_credentials
        self.assertEqual(parse_credentials("Bearer abc")[0], {"Authorization": "Bearer abc"})
        self.assertEqual(parse_credentials("Authorization: Bearer abc")[0], {"Authorization": "Bearer abc"})
        self.assertEqual(parse_credentials("Authorization:\nBearer\nabc")[0], {"Authorization": "Bearer abc"})
        self.assertEqual(parse_credentials("Cookie: a=b")[0], {"Cookie": "a=b"})

    def test_bad_input_raises(self):
        from noisediff.requests_io import parse_credentials
        with self.assertRaises(ValueError):
            parse_credentials("Authorization:")
        with self.assertRaises(ValueError):
            parse_credentials("hello world nonsense")

    def test_har_reports_skipped_hosts(self):
        import json, tempfile, os
        from noisediff.har import load_har
        har = {"log": {"entries": [{"request": {"method": "GET", "url": "http://localhost:3000/rest/x", "headers": []}}] * 3}}
        p = os.path.join(tempfile.mkdtemp(), "a.har")
        open(p, "w").write(json.dumps(har))
        reqs, skipped = load_har(p, scope=Scope(["127.0.0.1"]))
        self.assertEqual(reqs, [])
        self.assertEqual(skipped.hosts, {"localhost:3000": 3})
