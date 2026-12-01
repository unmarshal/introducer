"""Black-box coordinator/crash tests. Fixture state never leaves test-results."""
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "app/coordinator/target/debug/introducer-local"
BASE = ROOT / "app/test-results"
BASE.mkdir(exist_ok=True)
checks = 0
ORIGIN_VARY = "Origin"
PREFLIGHT_VARY = "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"
CSP = ("default-src 'self'; script-src 'self'; worker-src 'self'; style-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")


def call(state, *args, fail=None):
    env = {**os.environ, "INTRODUCER_STATE": str(state)}
    env.pop("INTRODUCER_FAILPOINT", None)
    if fail:
        env["INTRODUCER_FAILPOINT"] = fail
    p = subprocess.run([str(BIN), *map(str, args)], env=env, capture_output=True, text=True)
    if fail:
        assert p.returncode == 86, (args, p.returncode, p.stderr)
        return None
    assert p.returncode == 0, (args, p.stderr)
    return json.loads(p.stdout)


def expect(value, expected):
    global checks
    assert value == expected, (value, expected)
    checks += 1


def rejected(state, *args):
    p = subprocess.run([str(BIN), *map(str, args)],
                       env={**os.environ, "INTRODUCER_STATE": str(state)},
                       capture_output=True, text=True)
    assert p.returncode != 0, args
    return p.stderr


def verify_snapshot(state):
    snapshot = call(state, "snapshot")
    p = subprocess.run(["node", str(ROOT / "app/tests/verify_snapshot.mjs")],
                       input=json.dumps(snapshot), text=True, capture_output=True)
    assert p.returncode == 0, p.stderr
    return snapshot


def counts(state):
    with sqlite3.connect(state / "coordinator.sqlite") as db:
        return tuple(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                     for table in ["invitations", "pending", "members", "log"])


def request(port, method, path, headers=(), body=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        # Use the low-level API to preserve repeated header fields.
        connection.putrequest(method, path)
        for name, value in headers:
            connection.putheader(name, value)
        if body is not None:
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        with connection.getresponse() as response:
            return response.status, response.headers, response.read()
    finally:
        connection.close()


def expect_cors(headers, vary, origin=None, method=None, allow_headers=None):
    expected = {}
    for name, value in [("access-control-allow-origin", origin),
                        ("access-control-allow-methods", method),
                        ("access-control-allow-headers", allow_headers)]:
        if value is not None:
            expected[name] = value
    expect(sorted((name.lower(), value) for name, value in headers.items()
                  if name.lower().startswith("access-control-allow-")),
           sorted(expected.items()))
    expect(headers.get_all("Vary"), [vary] if vary else None)


def expect_security_headers(headers):
    expect(headers["Cache-Control"], "no-store")
    expect(headers["X-Content-Type-Options"], "nosniff")
    expect(headers["Referrer-Policy"], "no-referrer")
    expect(headers["Content-Security-Policy"], CSP)


def test_split_origin(base, port):
    state = base / "split-origin"
    state.mkdir()
    dist = base / "dist"
    dist.mkdir()
    manifest = b'{"name":"Introducer"}'
    (dist / "manifest.webmanifest").write_bytes(manifest)
    env = {**os.environ, "INTRODUCER_STATE": str(state), "INTRODUCER_DIST": str(dist)}
    env.pop("INTRODUCER_FAILPOINT", None)
    command = [str(BIN), "serve", str(port)]
    origin = "https://client.example.org"
    for invalid in [origin + "/", origin + "/app", origin + "?", origin + "?a=b",
                    origin + "#fragment", "https://user@" + origin.removeprefix("https://"),
                    origin + " ", origin + "\t", origin + "\x7f", "null", "ftp://x",
                    "HTTPS://client.example.org", "https://", "https://:443",
                    origin + ":wrong", origin + ":65536"]:
        result = subprocess.run(command, env={**env, "INTRODUCER_CLIENT_ORIGIN": invalid},
                                capture_output=True, text=True, timeout=5)
        expect(result.returncode != 0, True)
        assert "invalid INTRODUCER_CLIENT_ORIGIN" in result.stderr, (invalid, result.stderr)
        expect(result.stdout, "")

    env["INTRODUCER_CLIENT_ORIGIN"] = origin
    with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True) as server:
        try:
            assert "Local demo:" in server.stdout.readline()
            origin_header = ("Origin", origin)
            post_method = ("Access-Control-Request-Method", "POST")
            get_method = ("Access-Control-Request-Method", "GET")
            request_headers = "Access-Control-Request-Headers"
            mixed_headers = [(request_headers, " Content-TYPE ,\tcontent-type "),
                             (request_headers, "CONTENT-TYPE")]
            for route, requested_method, extra, allowed in [
                ("redeem", post_method, mixed_headers, "Content-Type"),
                ("cancel", post_method, [(request_headers, "content-type")], "Content-Type"),
                ("cancel", post_method, [], "Content-Type"),
                ("history", get_method, [], None),
            ]:
                status, headers, body = request(port, "OPTIONS", f"/api/{route}",
                                                [origin_header, requested_method, *extra])
                expect((status, body), (204, b""))
                expect_cors(headers, PREFLIGHT_VARY, origin, requested_method[1], allowed)
                expect_security_headers(headers)

            for route, invalid_headers in [
                ("redeem", [post_method]),
                ("redeem", [("Origin", "https://wrong.example.org"), post_method]),
                ("redeem", [origin_header, origin_header, post_method]),
                ("redeem", [("Origin", f"{origin}, {origin}"), post_method]),
                ("redeem", [origin_header]),
                ("redeem", [origin_header, get_method]),
                ("redeem", [origin_header, post_method, post_method]),
                ("redeem", [origin_header, ("Access-Control-Request-Method", "post")]),
                ("redeem", [origin_header, post_method, (request_headers, "X-Evil")]),
                ("redeem", [origin_header, post_method, *mixed_headers, (request_headers, "X-Evil")]),
                ("cancel", [origin_header, post_method, (request_headers, "content-type,")]),
                ("cancel", [origin_header, post_method, (request_headers, "content-type,,content-type")]),
                ("cancel", [origin_header, post_method, (request_headers, "")]),
                ("history", [origin_header, get_method, (request_headers, "content-type")]),
                ("history", [origin_header, get_method, (request_headers, "")]),
            ]:
                status, headers, _ = request(port, "OPTIONS", f"/api/{route}", invalid_headers)
                expect(status, 403)
                expect_cors(headers, ORIGIN_VARY)
            expect(list(state.iterdir()), [])  # No preflight opened SQLite.

            call(state, "init")
            code, cancel_code = call(state, "mint", "split", 2)["codes"]
            snapshot = call(state, "snapshot")
            for origins, allowed in [
                ([origin_header], origin),
                ([], None),
                ([("Origin", origin + ".wrong")], None),
                ([origin_header, origin_header], None),
            ]:
                status, headers, body = request(port, "GET", "/api/history", origins)
                expect((status, json.loads(body)), (200, snapshot))
                expect_cors(headers, ORIGIN_VARY, allowed)

            payload = json.dumps({"code": code, "commitment": "1"}).encode()
            json_header = ("Content-Type", "application/json")
            for extra in [
                [],
                [("Origin", f"http://127.0.0.1:{port}")],
                [("Origin", origin + ":8443")],
                [origin_header, origin_header],
            ]:
                status, headers, _ = request(port, "POST", "/api/redeem", [json_header, *extra], payload)
                expect(status, 400)
                expect_cors(headers, ORIGIN_VARY)
            for content_type in [[], [("Content-Type", "text/plain")]]:
                status, headers, _ = request(port, "POST", "/api/redeem",
                                             [origin_header, *content_type], payload)
                expect(status, 400)
                expect_cors(headers, ORIGIN_VARY, origin)
            expect(counts(state), (2, 0, 0, 1))

            status, headers, body = request(port, "POST", "/api/redeem",
                                            [origin_header, json_header], payload)
            expect((status, json.loads(body)), (200, {"result": "accepted"}))
            expect_cors(headers, ORIGIN_VARY, origin)
            cancel_payload = json.dumps({"code": cancel_code}).encode()
            status, headers, body = request(port, "POST", "/api/cancel",
                                            [origin_header, json_header], cancel_payload)
            expect((status, json.loads(body)), (200, {"result": "ok"}))
            expect_cors(headers, ORIGIN_VARY, origin)

            status, headers, _ = request(port, "GET", "/api/not-found", [origin_header])
            expect(status, 404)
            expect_cors(headers, ORIGIN_VARY, origin)
            status, headers, body = request(port, "GET", "/manifest.webmanifest", [origin_header])
            expect((status, headers["Content-Type"], body), (200, "application/manifest+json", manifest))
            expect_cors(headers, None)
            expect_security_headers(headers)
        finally:
            server.terminate()
            server.wait(timeout=5)


with tempfile.TemporaryDirectory(prefix="coordinator-", dir=BASE) as temp:
    base = Path(temp)
    configured = base / "configured"
    deadline = int(time.time()) + 3600
    created = subprocess.run([str(BIN), "init", str(deadline)],
        env={**os.environ, "INTRODUCER_STATE": str(configured),
             "INTRODUCER_SEAL_DEADLINE": str(deadline + 10),
             "INTRODUCER_RETRY_UNTIL": str(deadline + 20),
             "INTRODUCER_ISSUANCE_BUDGET": "10"}, capture_output=True, text=True)
    assert created.returncode == 0, created.stderr
    settings = json.loads(created.stdout)
    expect((settings["sealDeadline"], settings["retryUntil"], settings["issuanceBudget"]),
           (deadline + 10, deadline + 20, 10))
    call(configured, "mint", "budget-ten", 10)
    rejected(configured, "mint", "budget-eleven", 1)
    state = base / "main"
    call(state, "init")
    verify_snapshot(state)
    card = call(state, "mint", "batch", 6)
    codes = card["codes"]
    verify_snapshot(state)
    expect(call(state, "mint", "batch", 6), card)
    expect(counts(state), (6, 0, 0, 1))
    expect(call(state, "redeem", codes[0], "1")["result"], "accepted")
    expect(call(state, "redeem", codes[0], "1")["result"], "accepted")
    expect(call(state, "redeem", codes[1], "1")["result"], "already-enrolled")
    expect(call(state, "redeem", "0" * 32, "1")["result"], "already-enrolled")
    expect(call(state, "redeem", codes[0], "2")["result"], "used")
    expect(call(state, "cancel", codes[0]), {"result": "ok"})
    expect(call(state, "redeem", codes[0], "2")["result"], "used")
    expect(call(state, "cancel", codes[2]), {"result": "ok"})
    expect(call(state, "redeem", codes[2], "2")["result"], "invalid")
    expect(call(state, "redeem", codes[1], "2")["result"], "accepted")
    expect(call(state, "seal"), {"sealed": 2})
    expect(call(state, "seal"), {"sealed": 0})
    expect(counts(state), (6, 0, 2, 2))
    expect(call(state, "redeem", codes[0], "1")["result"], "already-enrolled")
    snapshot = verify_snapshot(state)
    expect(set(snapshot["members"]), {"1", "2"})
    expect(call(state, "snapshot"), snapshot)  # deterministic re-signing after restart
    for code in codes:
        assert code.encode() not in (state / "coordinator.sqlite").read_bytes()
    with sqlite3.connect(state / "coordinator.sqlite") as db:
        rows = db.execute("SELECT digest FROM invitations").fetchall()
        assert all(len(row[0]) == 64 and row[0] not in codes for row in rows)
        expect(db.execute("SELECT count(*) FROM pending").fetchone()[0], 0)
    # Cross-process operator retries are serialized; no duplicate issuance.
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        cards = list(pool.map(lambda _: call(state, "mint", "concurrent", 1), range(6)))
    assert all(c == cards[0] for c in cards)
    expect(counts(state)[0], 7)
    # Two processes contest one code: exactly one fresh commitment wins.
    concurrent_code = cards[0]["codes"][0]
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(lambda c: call(state, "redeem", concurrent_code, c)["result"], ["10", "11"]))
    expect(sorted(replies), ["accepted", "used"])
    # Concurrent redemptions and seals preserve every accepted member exactly once.
    race = call(state, "mint", "seal-race", 12)["codes"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(call, state, "redeem", code, str(100+i)) for i, code in enumerate(race)]
        futures += [pool.submit(call, state, "seal") for _ in range(3)]
        for future in futures:
            future.result()
    call(state, "seal")
    raced = verify_snapshot(state)
    expect(len(raced["members"]), len(set(raced["members"])))
    assert set(map(str, range(100,112))).issubset(raced["members"])
    expect(counts(state)[1], 0)
    rejected(state, "mint", "batch", 5)
    missing = state / "operator/concurrent.json"
    missing.unlink()
    assert "missing" in rejected(state, "mint", "concurrent", 1)
    (state / "operator/stale.tmp").write_text("interrupted partial file")
    expect(call(state, "mint", "stale", 1)["issuance"], "committed")
    assert "different expiry" in rejected(state, "init", 1)
    # Budget counts cancelled stock; no invitation recycling.
    budget = base / "budget"
    call(budget, "init")
    stock = call(budget, "mint", "all-stock", 5000)
    call(budget, "cancel", stock["codes"][0])
    rejected(budget, "mint", "too-many", 1)
    expect(counts(budget), (5000, 0, 0, 1))

    for point in ["mint-after-file", "mint-before-commit", "mint-after-commit"]:
        s = base / point
        call(s, "init")
        call(s, "mint", "retry", 2, fail=point)
        persisted = json.loads((s / "operator/retry.json").read_text())
        expect(counts(s), (2, 0, 0, 1) if point == "mint-after-commit" else (0, 0, 0, 0))
        expect(call(s, "mint", "retry", 2), {**persisted, "issuance": "committed"})
        expect(counts(s), (2, 0, 0, 1))
    for point in ["redeem-before-commit", "redeem-after-commit"]:
        s = base / point
        call(s, "init")
        code = call(s, "mint", "retry", 1)["codes"][0]
        call(s, "redeem", code, "12", fail=point)
        expect(counts(s)[1], 1 if point == "redeem-after-commit" else 0)
        expect(call(s, "redeem", code, "12")["result"], "accepted")
        expect(counts(s)[1], 1)
    for point in ["seal-before-commit", "seal-after-commit"]:
        s = base / point
        call(s, "init")
        batch = call(s, "mint", "retry", 2)
        for c, value in zip(batch["codes"], ["20", "21"]):
            call(s, "redeem", c, value)
        call(s, "seal", fail=point)
        expect(counts(s), (2, 0, 2, 2) if point == "seal-after-commit" else (2, 2, 0, 1))
        call(s, "seal")
        expect(counts(s), (2, 0, 2, 2))
        expect(set(call(s, "snapshot")["members"]), {"20", "21"})
    # Actual wall-clock expiry, followed by mandatory final sealing/recovery.
    s = base / "expiry"
    expiry = int(time.time()) + 2
    call(s, "init", expiry)
    batch = call(s, "mint", "expiry", 2)["codes"]
    call(s, "redeem", batch[0], "30")
    time.sleep(max(0, expiry - time.time() + 0.05))
    expect(call(s, "redeem", batch[0], "30")["result"], "accepted")
    expect(call(s, "redeem", batch[1], "31")["result"], "invalid")
    expect(call(s, "redeem", batch[0], "31")["result"], "used")
    expect(call(s, "seal"), {"sealed": 1})
    expect(call(s, "redeem", batch[1], "30")["result"], "already-enrolled")
    expect(call(s, "mint", "expiry", 2)["codes"], batch)
    rejected(s, "mint", "after-expiry", 1)
    # Monotonic expiry latch survives a backward clock step (simulated by moving
    # stored expiry forward while state.expired stays latched).
    future = int(time.time()) + 3600
    with sqlite3.connect(s / "coordinator.sqlite") as db:
        expect(db.execute("SELECT expired FROM state WHERE id=1").fetchone()[0], 1)
        cfg = json.loads(db.execute("SELECT value FROM config WHERE id=1").fetchone()[0])
        cfg["expiry"] = future
        db.execute("UPDATE config SET value=? WHERE id=1", (json.dumps(cfg),))
        db.execute("UPDATE invitations SET expiry=?", (future,))
    expect(call(s, "redeem", batch[1], "31")["result"], "invalid")
    expect(call(s, "redeem", batch[0], "31")["result"], "used")
    rejected(s, "mint", "after-clock-step", 1)
    expect(call(s, "mint", "expiry", 2)["codes"], batch)
    # Empty post-expiry seal also latches expiry durably.
    empty_exp = base / "empty-expiry-seal"
    end_empty = int(time.time()) + 1
    call(empty_exp, "init", end_empty)
    empty_codes = call(empty_exp, "mint", "empty-exp", 1)["codes"]
    time.sleep(max(0, end_empty - time.time() + 0.05))
    expect(call(empty_exp, "seal"), {"sealed": 0})
    with sqlite3.connect(empty_exp / "coordinator.sqlite") as db:
        expect(db.execute("SELECT expired FROM state WHERE id=1").fetchone()[0], 1)
        cfg = json.loads(db.execute("SELECT value FROM config WHERE id=1").fetchone()[0])
        cfg["expiry"] = future
        db.execute("UPDATE config SET value=? WHERE id=1", (json.dumps(cfg),))
        db.execute("UPDATE invitations SET expiry=?", (future,))
    expect(call(empty_exp, "redeem", empty_codes[0], "32")["result"], "invalid")
    rejected(empty_exp, "mint", "after-empty-seal", 1)
    # A prepared operator file can survive a crash but is not issuance evidence.
    orphan = base / "expired-preparation"
    end = int(time.time()) + 2
    call(orphan, "init", end)
    call(orphan, "mint", "orphan", 1, fail="mint-after-file")
    prepared = json.loads((orphan / "operator/orphan.json").read_text())
    expect(prepared["issuance"], "prepared-not-proof-of-issuance")
    time.sleep(max(0, end - time.time() + 0.05))
    rejected(orphan, "mint", "orphan", 1)
    expect(counts(orphan), (0, 0, 0, 0))
    with sqlite3.connect(orphan / "coordinator.sqlite") as db:
        expect(db.execute("SELECT expired FROM state WHERE id=1").fetchone()[0], 1)
    # Commit followed by process death before an HTTP reply.
    s = base / "http-loss"
    call(s, "init")
    code = call(s, "mint", "http", 1)["codes"][0]
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {**os.environ, "INTRODUCER_STATE": str(s), "INTRODUCER_FAILPOINT": "redeem-after-commit"}
    env.pop("INTRODUCER_CLIENT_ORIGIN", None)
    server = subprocess.Popen([str(BIN), "serve", str(port)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert "Local demo:" in server.stdout.readline()
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("POST", "/api/redeem", json.dumps({"code": code, "commitment": "40"}),
                     {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"})
        try:
            connection.getresponse()
            raise AssertionError("expected connection loss")
        except http.client.RemoteDisconnected:
            pass
        expect(server.wait(timeout=5), 86)
    finally:
        if server.poll() is None:
            server.kill()
            server.wait()
    expect(call(s, "redeem", code, "40")["result"], "accepted")
    call(s, "seal")
    expect(call(s, "redeem", code, "40")["result"], "already-enrolled")
    # Concurrent HTTP handling: stalled client must not block other requests;
    # duplicate Origin headers must be rejected; snapshot cache refreshes on seal
    # and does not mask operational DB failure.
    extra_code = call(s, "mint", "http-extra", 1)["codes"][0]
    env.pop("INTRODUCER_FAILPOINT")
    env["INTRODUCER_HTTP_TIMEOUT_MS"] = "400"
    env["INTRODUCER_CLIENT_ORIGIN"] = ""
    server = subprocess.Popen([str(BIN), "serve", str(port)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    stalled = None
    stalled_hdr = None
    try:
        assert "Local demo:" in server.stdout.readline()
        # Warm snapshot cache and confirm identical repeat read.
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", "/api/history")
        r1 = connection.getresponse()
        expect(r1.status, 200)
        snap1 = json.loads(r1.read())
        connection.close()
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", "/api/history")
        r2 = connection.getresponse()
        expect(r2.status, 200)
        expect(json.loads(r2.read()), snap1)
        connection.close()
        # Hold stalled mid-body and partial-header sockets open while servicing concurrent requests.
        stalled = socket.create_connection(("127.0.0.1", port), timeout=3)
        stalled.sendall(
            f"POST /api/redeem HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            f"Origin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n"
            "Content-Length: 100\r\n\r\n{".encode()
        )
        stalled_hdr = socket.create_connection(("127.0.0.1", port), timeout=3)
        stalled_hdr.sendall(b"POST /api/redeem HTTP/1.1\r\nHost: 127.0.0.1")
        # Duplicate Origin headers (valid first, untrusted second) must fail closed.
        dup = socket.create_connection(("127.0.0.1", port), timeout=5)
        payload = json.dumps({"code": extra_code, "commitment": "41"}).encode()
        dup.sendall(
            f"POST /api/redeem HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            f"Origin: http://127.0.0.1:{port}\r\nOrigin: https://untrusted.invalid\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
            + payload
        )
        dup_status = dup.recv(4096).split(b"\r\n", 1)[0]
        dup.close()
        assert b" 400 " in dup_status, dup_status
        checks += 1
        # Valid concurrent redeem + external seal still work while stalled clients sit idle.
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("POST", "/api/redeem", json.dumps({"code": extra_code, "commitment": "41"}),
                           {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"})
        resp = connection.getresponse()
        expect(resp.status, 200)
        expect_cors(resp.headers, ORIGIN_VARY, f"http://127.0.0.1:{port}")
        expect(json.loads(resp.read())["result"], "accepted")
        connection.close()
        expect(call(s, "seal"), {"sealed": 1})
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", "/api/history")
        r3 = connection.getresponse()
        expect(r3.status, 200)
        snap3 = json.loads(r3.read())
        expect(set(snap3["members"]), {"40", "41"})
        connection.close()
        # Both stalled clients must time out promptly (408 for body, close for headers).
        with http.client.HTTPResponse(stalled) as stalled_reply:
            stalled_reply.begin()
            expect(stalled_reply.status, 408)
            expect_cors(stalled_reply.headers, ORIGIN_VARY, f"http://127.0.0.1:{port}")
        assert stalled_hdr.recv(4096) == b""
        checks += 1
        # An actual operational DB failure must not serve stale cache or masquerade as 400.
        with sqlite3.connect(s / "coordinator.sqlite") as db:
            db.execute("DROP TABLE config")
            db.execute("DROP TABLE invitations")
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", "/api/history")
        resp = connection.getresponse()
        expect(resp.status, 503)
        expect_cors(resp.headers, ORIGIN_VARY)
        connection.close()
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("POST", "/api/redeem", json.dumps({"code": code, "commitment": "42"}),
                           {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"})
        resp = connection.getresponse()
        expect(resp.status, 503)
        expect_cors(resp.headers, ORIGIN_VARY, f"http://127.0.0.1:{port}")
        connection.close()
    finally:
        if stalled is not None:
            stalled.close()
        if stalled_hdr is not None:
            stalled_hdr.close()
        server.terminate()
        server.wait(timeout=5)
    test_split_origin(base, port)
print(f"PASS coordinator: {checks} assertions; precedence, concurrent retries, expiry, issuance recovery, process-death transactions, HTTP lost reply and split-origin CORS")
