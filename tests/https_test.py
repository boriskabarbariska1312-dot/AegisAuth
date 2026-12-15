"""Интеграционная проверка процесса сервера на loopback с временным центром доверия."""
import concurrent.futures
import hashlib
import http.client
import json
import os
from pathlib import Path
import pty
import secrets
import select
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest

SERVER = Path(sys.argv.pop(1)).absolute()
ROOT = Path(__file__).resolve().parents[1]
PASSWORD = secrets.token_hex(16)
IP = "127.0.0.1"


def owner(env):
    master, slave = pty.openpty()
    try:
        with subprocess.Popen([SERVER, "--init-owner", "Owner"], env=env,
                              stdin=slave, stderr=slave) as proc:
            try:
                for _ in range(2):
                    prompt = b""
                    while not prompt.endswith(b": "):
                        if not select.select([master], [], [], 4)[0]:
                            raise RuntimeError("Нет приглашения для ввода пароля")
                        prompt += os.read(master, 1024)
                    if termios.tcgetattr(slave)[3] & termios.ECHO:
                        raise RuntimeError("Не выключено эхо")
                    os.write(master, PASSWORD.encode() + b"\n")
                if proc.wait(5) or not termios.tcgetattr(slave)[3] & termios.ECHO:
                    raise RuntimeError("Не удалось создать владельца или восстановить эхо")
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        os.close(master)
        os.close(slave)


class Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(dir=Path.cwd())
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        cls.env = dict(os.environ, XDG_CONFIG_HOME=str(root / "config"), XDG_DATA_HOME=str(root / "data"))
        cls.tls = root / "config/AegisAuthServer/tls"
        cls.db = root / "data/AegisAuthServer/server.sqlite3"
        subprocess.run([ROOT / "scripts/certificates.sh", IP], env=cls.env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        cls.context = ssl.create_default_context(cafile=str(cls.tls / "ca.crt"))
        with socket.socket() as sock:
            sock.bind((IP, 0))
            cls.port = sock.getsockname()[1]
        cls.host = f"{IP}:{cls.port}"
        cls.command = [SERVER, "--port", str(cls.port)]

    def setUp(self):
        for path in (self.db, self.db.with_name("server.sqlite3-journal")):
            path.unlink(missing_ok=True)
        owner(self.env)
        self.start()
        self.addCleanup(self.stop)

    def start(self):
        self.proc = subprocess.Popen(self.command, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if not select.select([self.proc.stdout], [], [], 5)[0] or not self.proc.stdout.readline().startswith(b"https://"):
            self.proc.kill()
            self.fail(self.proc.communicate()[1].decode())

    def stop(self):
        self.proc.terminate()
        _, err = self.proc.communicate(timeout=6)
        self.assertEqual(self.proc.returncode, 0, err.decode())
        self.assertFalse(PASSWORD.encode() in err)
        self.assertNotIn(b"runtime error:", err)

    def call(self, route, fields=None, cookie="", status=200, headers=None, context=None):
        client = http.client.HTTPSConnection(IP, self.port, context=context or self.context, timeout=6)
        try:
            h = {"Cookie": cookie, "Origin": "https://" + self.host,
                 "X-AegisAuth": "1", "Content-Type": "application/json"}
            h.update(headers or {})
            body = json.dumps(fields).encode() if fields is not None else None
            path = route if route.startswith("/") else "/api/" + route
            client.request("POST" if body else "GET", path, body, h)
            response = client.getresponse()
            raw = response.read()
            if status:
                self.assertEqual(response.status, status, route)
            for value in (PASSWORD.encode(), b"password_hash", b"session_stamp", b"$argon2id", b"pepper.key"):
                self.assertFalse(value in raw)
            content = json.loads(raw) if "application/json" in response.getheader("Content-Type", "") else raw
            return content, response.headers, response.status
        finally:
            client.close()

    def login(self, name="Owner", password=PASSWORD, cookie=""):
        data, headers, _ = self.call("login", {"username": name, "password": password}, cookie)
        value = headers["Set-Cookie"]
        self.assertTrue(all(flag in value for flag in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/")))
        self.assertFalse("Domain" in value)
        self.assertEqual(data, {"ok": True})
        return value.split(";")[0]

    def register(self, name):
        self.call("register", {"username": name, "password": PASSWORD}, status=202)
        return self.login(name)

    def invite(self, root, name):
        return self.call("invitations/create", {"username": name, "password": PASSWORD}, root, 201)[0]["key"]

    def test_tls(self):
        for protocol in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            ctx = ssl.create_default_context(cafile=str(self.tls / "ca.crt"))
            ctx.minimum_version = ctx.maximum_version = protocol
            data, h, _ = self.call("health", context=ctx)
            self.assertTrue(data["ok"])
            self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"])
            self.assertNotIn("Access-Control-Allow-Origin", h)
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.call("health", context=ssl.create_default_context())
        self.call("health", headers={"Host": "other.test"}, status=403)

    def test_sessions(self):
        a = self.register("Alice")
        b = self.login("alice")
        self.assertFalse(a == b)
        self.assertEqual(self.call("me", cookie=a)[0]["role"], "user")
        self.call("logout", {}, a)
        self.call("me", cookie=a, status=401)
        self.stop()
        self.start()
        self.call("me", cookie=b)
        c = self.login("Alice", cookie=b)
        self.call("me", cookie=b, status=401)
        d = self.login("Alice")
        self.call("password", {"password": PASSWORD, "newPassword": PASSWORD+"!"}, c)
        for token in (c, d):
            self.call("me", cookie=token, status=401)
        self.login("Alice", PASSWORD+"!")

    def test_roles(self):
        root = self.login()
        a = self.register("Alice")
        b = self.register("Bob")
        self.call("users", cookie=a, status=403)
        denied = self.call("invitations/create", {"username": "Bob", "password": PASSWORD}, a, 403)
        self.assertEqual(denied[0]["code"], "permission")
        wrong = self.call("invitations/create", {"username": "Bob", "password": "bad"}, root, 403)
        self.assertEqual(wrong[0]["code"], "confirmation")
        key = self.invite(root, "Alice")
        self.call("invitations/activate", {"key": key}, b, 400)
        self.call("invitations/revoke", {"username": "Alice"}, root)
        self.call("invitations/activate", {"key": key}, a, 400)
        key = self.invite(root, "Alice")
        with sqlite3.connect(self.db) as db:
            digest = db.execute("SELECT digest FROM admin_invitations WHERE state='pending'").fetchone()[0]
            self.assertTrue(digest == hashlib.blake2b(key.encode(), digest_size=32).digest())
            token = root.split("=")[1].encode()
            self.assertEqual(len(token), 64)
            self.assertTrue(db.execute("SELECT 1 FROM sessions WHERE digest=?",
                                       (hashlib.blake2b(token, digest_size=32).digest(),)).fetchone())
        a2 = self.login("Alice")
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda cookie: self.call("invitations/activate", {"key": key}, cookie, None)[2],
                                    [a, a2]))
        self.assertEqual(sorted(results), [200, 401])
        self.call("me", cookie=a, status=401)
        admin = self.login("Alice")
        self.assertEqual(self.call("me", cookie=admin)[0]["role"], "admin")
        self.call("overview", cookie=admin)
        for token in (root, admin):
            for action in ("delete", "disable", "demote"):
                self.call("users/"+action, {"username": "Owner"}, token, 403)
        self.call("users/disable", {"username": "Alice"}, admin, 403)
        self.call("invitations", cookie=admin, status=403)
        self.call("users/disable", {"username": "Bob"}, admin)
        self.call("me", cookie=b, status=401)
        self.call("users/enable", {"username": "Bob"}, admin)
        self.call("users/demote", {"username": "Alice"}, root)
        self.call("me", cookie=admin, status=401)
        self.call("invitations/activate", {"key": key}, self.login("Alice"), 400)
        self.call("users/delete", {"username": "Alice"}, root)
        self.assertFalse(key.encode() in self.db.read_bytes())
        self.assertFalse(root.split("=")[1].encode() in self.db.read_bytes())

    def test_policy(self):
        data = {"username": "NewUser", "password": PASSWORD}
        for route in ("owner", "init-owner", "setup", "users/promote"):
            self.call(route, data, status=404)
        self.call("register", dict(data, role="owner"), status=400)
        self.call("register", dict(data, role="admin"), status=400)
        self.call("register", dict(data, password="123"), status=400)
        self.call("register", dict(data, username="<script>alert(1)</script>"), status=400)
        self.call("register", dict(data, username="o' OR 1=1"), status=400)
        for header in ({"Origin": "https://other.test"}, {"Origin": ""}, {"X-AegisAuth": ""}):
            self.call("register", data, status=403, headers=header)
        self.call("register", data, status=415, headers={"Content-Type": "text/plain"})
        self.call("register", dict(data, password="x"*8192), status=413)
        self.call("users/delete", status=405)
        self.call("register", data, status=202)
        self.call("register", dict(data, password=PASSWORD+"!"), status=202)
        cookie = self.login("NewUser")
        self.call("logout", {}, cookie, 403, {"Origin": "null"})
        self.call("me", cookie=cookie)
        self.call("me?token=invalid", cookie=cookie, status=400)
        self.call("history?sort=at%3BDELETE%20FROM%20users", cookie=cookie, status=400)
        self.assertEqual(self.call("history?q=%27%20OR%201=1", cookie=cookie)[0]["rows"], [])
        for path in ("/server.sqlite3", "/pepper.key", "/server.key", "/src/server/main.cpp",
                     "/icons/../server.key", "/%2e%2e/CMakeLists.txt", "/.env", "/tls/ca.crt"):
            self.call(path, status=404)
        html, headers, _ = self.call("/")
        self.assertIn(b"AegisAuth", html)
        self.assertNotIn(b"https://", html)
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["Referrer-Policy"], "same-origin")
        script = self.call("/js/app.js")[0]
        for key in (b"innerHTML", b"localStorage", b"sessionStorage", b"document.cookie"):
            self.assertFalse(key in script)

    def test_public_forms(self):
        for operation in ("login", "register"):
            for field, value in (("username", "абв"), ("username", "Aa"),
                                 ("username", "A"*33), ("password", "🔑"*14), ("password", "🔑"*129)):
                data = {"username": "Test", "password": PASSWORD, field: value}
                self.assertEqual(self.call(operation, data, status=400)[0]["code"], field)
        for length in (15, 128):
            data = {"username": "User" + str(length), "password": "🔑"*length}
            first = self.call("register", data, status=202)
            duplicate = self.call("register", dict(data, password=PASSWORD), status=202)
            self.assertEqual(first[0], duplicate[0])
            self.assertIsNone(duplicate[1].get("Set-Cookie"))
            self.login(data["username"], data["password"])
        root = self.login()
        self.call("users/disable", {"username":"User128"}, root)
        results = []
        for name in ("User15", "NoUser", "User128"):
            started = time.monotonic()
            data, headers, _ = self.call("login", {"username":name, "password":PASSWORD}, status=401)
            self.assertGreaterEqual(time.monotonic() - started, .19)
            self.assertEqual(data["code"], "credentials")
            self.assertIsNone(headers.get("Set-Cookie"))
            results.append(data)
        self.assertEqual(results, [results[0]]*3)

    def test_owner_reserve(self):
        self.register("Reader")
        with sqlite3.connect(self.db) as db:
            db.execute("DELETE FROM rate_limits")
            db.executemany("INSERT INTO rate_limits VALUES(?,?,?,?)",
                           [(int(time.time()), "register", "other", str(i)) for i in range(110)])
        ordinary = self.call("login", {"username": "Reader", "password": PASSWORD}, status=429)
        for name in ("Nobody", "Owner"):
            denied = self.call("login", {"username": name, "password": PASSWORD+"!"}, status=429)
            self.assertEqual(ordinary[0], denied[0])
            self.assertEqual(denied[1]["Retry-After"], "60")
        self.login("owner")
        with sqlite3.connect(self.db) as db:
            db.executemany("INSERT INTO rate_limits VALUES(?,?,?,?)",
                           [(int(time.time()), "login", "other", "Owner") for i in range(8)])
        self.call("login", {"username": "Owner", "password": PASSWORD}, status=429)

    def test_lockout(self):
        self.register("Alice")
        unknown = self.call("login", {"username": "Unknown", "password": PASSWORD}, status=401)[0]
        for i in range(5):
            self.assertEqual(self.call("login", {"username": "aLice", "password": PASSWORD+"!"},
                                       status=401)[0], unknown)
        self.stop()
        self.start()
        self.call("login", {"username": "Alice", "password": PASSWORD}, status=401)
        with sqlite3.connect(self.db) as db:
            lock, count = db.execute("SELECT locked_until,failures FROM users WHERE username='Alice'").fetchone()
            self.assertEqual(count, 5)
            self.assertTrue(45 < lock-time.time() <= 60)
            db.execute("UPDATE users SET locked_until=1 WHERE username='Alice'")
        self.login("Alice")
        self.login()

    def test_limits(self):
        cookie = self.register("Alice")
        for i in range(5):
            self.call("invitations/activate", {"key": secrets.token_hex(32)}, cookie, 400)
        self.call("invitations/activate", {"key": secrets.token_hex(32)}, cookie, 429)
        for i in range(5):
            self.call("password", {"password": "wrong", "newPassword": PASSWORD}, cookie, 403)
        self.call("password", {"password": PASSWORD, "newPassword": PASSWORD}, cookie, 429)
        for i in range(3):
            self.call("register", {"username": "Alice", "password": PASSWORD}, status=202)
        self.call("register", {"username": "Alice", "password": PASSWORD}, status=429)
        with sqlite3.connect(self.db) as db:
            db.executemany("INSERT INTO rate_limits VALUES(?,?,?,?)",
                           [(int(time.time()), "login", IP, str(i)) for i in range(30)])
        self.call("login", {"username": "Owner", "password": PASSWORD}, status=429,
                  headers={"X-Forwarded-For": "192.168.1.99"})
        self.call("me", cookie=cookie)

    def test_expiration_and_rollback(self):
        root = self.login()
        user = self.register("NewUser")
        key = self.invite(root, "NewUser")
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE admin_invitations SET created=1,expires=901")
        self.call("invitations/activate", {"key": key}, user, 400)
        records = self.call("invitations", cookie=root)[0]["rows"]
        self.assertEqual(records[0]["state"], "expired")
        self.assertFalse(key in str(records))
        key = self.invite(root, "NewUser")
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TRIGGER fail BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'test'); END")
        self.call("invitations/activate", {"key": key}, user, 500)
        with sqlite3.connect(self.db) as db:
            db.execute("DROP TRIGGER fail")
        self.assertEqual(self.call("me", cookie=user)[0]["role"], "user")
        self.call("invitations/activate", {"key": key}, user)
        self.assertEqual(self.call("me", cookie=self.login("NewUser"))[0]["role"], "admin")

    def test_export(self):
        root = self.login()
        user = self.register("-Test")
        self.call("export/users", {"format": "csv"}, user, 403)
        self.call("export/audit", {"format": "json"}, user, 403)
        self.call("export/users", {"format": "csv"}, status=401)
        history = self.call("export/history", {"format": "json"}, user)[0]
        self.assertEqual(len(history), 1)
        self.assertEqual(set(history[0]), {"at", "result"})
        csv, h, _ = self.call("export/users", {"format": "csv"}, root)
        self.assertIn(b'"\'-Test"', csv)
        self.assertIn("attachment", h["Content-Disposition"])
        self.assertIn(b"\r\n", csv)
        self.assertTrue(any("Экспорт" in row["event"] for row in self.call("audit", cookie=root)[0]["rows"]))
        with sqlite3.connect(self.db) as db:
            db.executemany("INSERT INTO audit_log(at,event) VALUES(?,?)", [(i, "Проверка") for i in range(30)])
        a = self.call("audit?page=1&sort=at&order=asc", cookie=root)[0]
        self.assertTrue(a["more"])
        self.assertEqual(len(a["rows"]), 25)
        self.assertEqual(self.call("audit?page=2&sort=at&order=asc", cookie=root)[0]["rows"][0]["at"], 25)
        result = self.call("export/audit", {"format": "json", "filter": "Проверка"}, root)[0]
        self.assertEqual(len(result), 30)
        mixed = self.call("export/audit", {"format": "json", "q": "пРОвЕрКа"}, root)[0]
        self.assertEqual(mixed, result)
        import urllib.parse
        query = urllib.parse.urlencode({"q": "проверка", "page": "2"})
        self.assertEqual(len(self.call("audit?" + query, cookie=root)[0]["rows"]), 5)
        self.assertEqual(set(result[0]), {"at", "actor", "target", "event"})

    def test_concurrency(self):
        gate = threading.Barrier(3)

        def register():
            gate.wait(5)
            self.call("register", {"username": "Same", "password": PASSWORD}, status=202)

        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            with sqlite3.connect(self.db) as db:
                db.execute("BEGIN IMMEDIATE")
                jobs = [pool.submit(register) for _ in range(2)]
                gate.wait(5)
                time.sleep(.15)
                self.call("health")
                self.assertFalse(any(job.done() for job in jobs))
            for job in jobs:
                job.result(5)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM users WHERE username='Same'").fetchone()[0], 1)
        self.login("Same")

    def test_fail_closed(self):
        self.doCleanups()

        def fails(*args):
            result = subprocess.run(self.command+list(args), env=self.env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertTrue(result.stderr)
            self.assertFalse(result.stdout)

        fails("--init-owner", "Another")
        fails("--address", "0.0.0.0")
        fails("--address", "8.8.8.8")
        cert = self.tls / "server.crt"
        pem = cert.read_bytes()
        cert.write_bytes(b"broken")
        fails()
        cert.write_bytes(pem)
        key = self.tls / "server.key"
        key.chmod(0o640)
        fails()
        key.chmod(0o600)
        original = key.read_bytes()
        alternate = subprocess.run(["openssl", "genrsa", "2048"], capture_output=True, check=True)
        key.write_bytes(alternate.stdout)
        fails()
        key.write_bytes(b"broken")
        fails()
        key.unlink()
        fails()
        key.write_bytes(original)
        key.chmod(0o600)
        with sqlite3.connect(self.db) as db:
            self.assertFalse(db.execute("PRAGMA foreign_key_check").fetchall())
            db.execute("PRAGMA application_id=0")
            db.execute("PRAGMA user_version=4")
        prior = self.db.read_bytes()
        fails()
        self.assertTrue(prior == self.db.read_bytes())


if __name__ == "__main__":
    unittest.main()
