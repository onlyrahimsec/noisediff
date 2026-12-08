import json
import os
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, "..", "examples"))

import lab_server  # noqa: E402
from noisediff.classify import mask  # noqa: E402
from noisediff.normalize import flatten, wildcard  # noqa: E402
from noisediff.noise import learn_json  # noqa: E402
from noisediff.requests_io import parse_curl, parse_raw  # noqa: E402
from noisediff.scope import Scope, ScopeError  # noqa: E402
from noisediff.cli import main  # noqa: E402

PORT = 8191
EX = os.path.join(HERE, "..", "examples")


class Unit(unittest.TestCase):
    def test_scope_blocks_and_allows(self):
        s = Scope(["lab.example.test", "*.corp.test"])
        s.check("https://lab.example.test/x")
        s.check("https://api.corp.test/x")
        with self.assertRaises(ScopeError):
            s.check("https://evil.test/x")
        with self.assertRaises(ScopeError):
            s.check("https://corp.test/x")  # wildcard does not match the bare domain
        with self.assertRaises(ScopeError):
            Scope([])

    def test_flatten_ignores_list_order(self):
        a = flatten({"items": [{"sku": "A", "q": 1}, {"sku": "B", "q": 2}]})
        b = flatten({"items": [{"sku": "B", "q": 2}, {"sku": "A", "q": 1}]})
        self.assertEqual(a, b)
        self.assertEqual(wildcard("$.items[sku=A].q"), "$.items[*].q")

    def test_noise_learning(self):
        base = [flatten({"t": i, "name": "x", "request_id": "same"}) for i in range(3)]
        v = learn_json(base)
        self.assertIn("$.t", v)
        self.assertIn("$.request_id", v)  # builtin name pattern
        self.assertNotIn("$.name", v)

    def test_parsers(self):
        r = parse_raw("GET /a?b=1 HTTP/1.1\r\nHost: x.test\r\nX-A: 1\r\n\r\n")
        self.assertEqual(r.url, "https://x.test/a?b=1")
        c = parse_curl("curl -X POST 'https://x.test/g' -H 'A: b' --data-raw '{\"query\":\"query GetOrder{a}\"}'")
        self.assertEqual(c.method, "POST")
        self.assertIn("GetOrder", c.label())

    def test_mask(self):
        self.assertEqual(mask("alice@example.test"), "a***@example.test")
        self.assertEqual(mask("alice@example.test", show=True), "alice@example.test")


class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = lab_server.serve(PORT)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def run_cli(self, *extra):
        out = os.path.join(tempfile.mkdtemp(), "out.json")
        args = ["compare", "--identities", os.path.join(EX, "identities.json"), "--allow", "127.0.0.1",
                "--scheme", "http", "--delay", "0", "--quiet", "--no-color", "--json", out] + list(extra)
        code = main(args)
        with open(out) as f:
            return code, json.load(f)

    def req(self, name):
        with open(os.path.join(EX, "requests", name)) as f:
            text = f.read().replace("8099", str(PORT))
        p = os.path.join(tempfile.mkdtemp(), name)
        with open(p, "w") as f:
            f.write(text)
        return p

    def test_verdicts(self):
        paths = [self.req(n) for n in ("01_orders_vulnerable.req", "02_orders_secure.req", "03_invoice_partial.req", "04_public_product.req")]
        args = []
        for p in paths:
            args += ["--req", p]
        code, data = self.run_cli("--check-anonymous", *args)
        v = {r["endpoint"].split("/")[-2] + "/" + r["endpoint"].split("/")[-1]: r["verdict"] for r in data["results"]}
        got = [r["verdict"] for r in data["results"]]
        self.assertEqual(got, ["LIKELY_BOLA", "BLOCKED", "REVIEW", "PUBLIC"], got)
        self.assertEqual(code, 3)
        first = data["results"][0]
        self.assertGreaterEqual(first["noise_hidden"], 3)
        noisy = {n["path"] for n in first["noise"]}
        self.assertIn("$.meta.timestamp", noisy)
        self.assertIn("$.csrf_token", noisy)
        self.assertIn("$.order.items[*].updated_at", noisy)
        self.assertEqual(len(first["meaningful"]), 0)
        emails = [m for m in first["matched"] if m["path"].endswith("email")]
        self.assertTrue(emails and emails[0]["sensitive"] and "***" in emails[0]["value"])

    def test_scope_blocks_before_sending(self):
        p = self.req("01_orders_vulnerable.req")
        code = main(["compare", "--identities", os.path.join(EX, "identities.json"), "--allow", "other.test", "--scheme", "http",
                     "--req", p, "--quiet"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
