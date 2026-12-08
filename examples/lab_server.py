"""A tiny, intentionally vulnerable API for practising NoiseDiff on your own machine.

Run:  python examples/lab_server.py      (listens on 127.0.0.1:8099 only)
Users: tokenA = alice (owns order 1042), tokenB = bob (owns order 1043)

Endpoints (all made-up data):
  GET  /api/orders/<id>          VULNERABLE: any logged-in user can read any order
  GET  /api/secure/orders/<id>   correct: owner only (403 otherwise)
  GET  /api/invoices/<id>        partial leak: non-owners see some fields
  GET  /api/public/products/1    public data, no login needed
  GET  /__lab/fix, /__lab/unfix   toggle a simulated fix for /api/orders (retest demo)
  GET  /orders/<id>.html         VULNERABLE HTML page
  POST /graphql                  operationName GetOrder = correct, GetOrderVuln = vulnerable
Every response carries noise: timestamps, request ids, csrf tokens, shuffled item order.
"""
import json
import random
import string
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKENS = {"tokenA": "alice", "tokenB": "bob"}
ORDERS = {
    1042: {"owner": "alice", "customer": {"name": "Alice Sample", "email": "alice@example.test", "phone": "+1-555-0100"},
           "shipping": {"address": "12 Sample Street", "city": "Testville"}, "total": 129.5, "status": "paid",
           "items": [{"sku": "A-1", "qty": 1, "price": 49.5}, {"sku": "B-7", "qty": 2, "price": 40.0}]},
    1043: {"owner": "bob", "customer": {"name": "Bob Sample", "email": "bob@example.test", "phone": "+1-555-0111"},
           "shipping": {"address": "99 Other Road", "city": "Testville"}, "total": 20.0, "status": "pending",
           "items": [{"sku": "C-3", "qty": 1, "price": 20.0}]},
}


def rid(n=12):
    return "".join(random.choices(string.hexdigits.lower(), k=n))


def noise():
    return {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{random.randint(0, 999):03d}Z", "request_id": rid()}


def order_body(oid):
    o = ORDERS[oid]
    items = [dict(i, updated_at=f"2026-12-0{random.randint(1, 7)}T0{random.randint(0, 9)}:00:00Z") for i in o["items"]]
    random.shuffle(items)
    return {"meta": noise(), "csrf_token": rid(24), "order": {"id": oid, "status": o["status"], "total": o["total"],
            "customer": o["customer"], "shipping": o["shipping"], "items": items}}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def user(self):
        auth = self.headers.get("Authorization", "")
        return TOKENS.get(auth.replace("Bearer ", "").strip())

    def send_json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p in ("/__lab/fix", "/__lab/unfix"):  # lab only: simulate a fix / a regression for retest demos
            STATE["fixed"] = p.endswith("/fix")
            return self.send_json(200, {"fixed": STATE["fixed"]})
        u = self.user()
        if p.startswith("/api/public/products/"):
            return self.send_json(200, {"meta": noise(), "product": {"id": 1, "name": "Sample Mug", "price": 9.0}})
        if p.endswith(".html") and p.startswith("/orders/"):
            if not u:
                return self.send_json(401, {"error": "login"})
            oid = int(p.split("/")[-1].split(".")[0]); o = ORDERS.get(oid)
            if not o:
                return self.send_json(404, {"error": "none"})
            html = (f"<html><body><h1>Order {oid}</h1><p>Customer: {o['customer']['name']}</p><p>Email: {o['customer']['email']}</p>"
                    f"<p>Address: {o['shipping']['address']}</p><p>Generated {noise()['timestamp']}</p>"
                    f"<input type='hidden' name='csrf_token' value='{rid(24)}'></body></html>").encode()
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(html)))
            self.end_headers(); self.wfile.write(html); return
        if not u:
            return self.send_json(401, {"error": "login required"})
        parts = p.strip("/").split("/")
        try:
            oid = int(parts[-1])
        except ValueError:
            return self.send_json(404, {"error": "not found"})
        if p.startswith("/api/orders/") and STATE["fixed"]:
            p = p.replace("/api/orders/", "/api/secure/orders/")  # simulate the developer's fix
        if p.startswith("/api/orders/"):
            return self.send_json(200, order_body(oid)) if oid in ORDERS else self.send_json(404, {"error": "none"})
        if p.startswith("/api/secure/orders/"):
            if oid not in ORDERS:
                return self.send_json(404, {"error": "none"})
            return self.send_json(200, order_body(oid)) if ORDERS[oid]["owner"] == u else self.send_json(403, {"error": "forbidden"})
        if p.startswith("/api/invoices/"):
            if oid not in ORDERS:
                return self.send_json(404, {"error": "none"})
            o = ORDERS[oid]
            inv = {"id": oid, "status": o["status"], "total": o["total"], "currency": "USD", "terms": "net30"}
            if o["owner"] == u:
                inv.update(customer=o["customer"]["name"], email=o["customer"]["email"])
            else:
                inv.update(customer="(hidden)", email=None)
            return self.send_json(200, {"meta": noise(), "invoice": inv})
        return self.send_json(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); body = json.loads(self.rfile.read(n) or b"{}")
        if self.path != "/graphql":
            return self.send_json(404, {"error": "not found"})
        u = self.user(); op = body.get("operationName", ""); oid = int((body.get("variables") or {}).get("id", 0))
        if not u:
            return self.send_json(200, {"errors": [{"message": "unauthenticated"}], "data": None})
        o = ORDERS.get(oid)
        if not o:
            return self.send_json(200, {"errors": [{"message": "not found"}], "data": {"order": None}})
        if op == "GetOrder" and o["owner"] != u:
            return self.send_json(200, {"errors": [{"message": "forbidden"}], "data": {"order": None}})
        ob = order_body(oid)["order"]
        return self.send_json(200, {"data": {"order": {"id": oid, "status": ob["status"], "customer": ob["customer"]}},
                                    "extensions": {"requestId": rid(), "ts": noise()["timestamp"]}})


STATE = {"fixed": False}


def serve(port=8099):
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    return srv


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    print(f"Lab server on http://127.0.0.1:{port}  (Ctrl+C to stop)")
    serve(port).serve_forever()
