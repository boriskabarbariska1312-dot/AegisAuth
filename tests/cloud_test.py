"""Проверки Drogon на loopback и с реальным Docker-томом. Внешних запросов нет."""
import concurrent.futures
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
IMAGE = __name__ == "__main__" and sys.argv[1] == "--image"
if IMAGE:
    sys.argv.pop(1)
TARGET = sys.argv.pop(1) if __name__ == "__main__" else ROOT / "build/AegisAuthCloud"
DOMAIN = "demo.example.test"
DIAGNOSTIC_PATH = "/__proxy/health"
HOST = "127.0.0.1"
PASSWORD = secrets.token_hex(22)
REPLACEMENT = secrets.token_hex(22)


def docker(*args, env=None):
    result = subprocess.run(["docker", *args], env=env, capture_output=True, timeout=30)
    if result.returncode:
        raise RuntimeError("Ошибка Docker при операции " + args[0])
    return result.stdout.decode().strip()


def request(port, path, body=None, headers=None, context=None, source=HOST):
    if context:
        client = http.client.HTTPSConnection(HOST, port, context=context, timeout=7)
    else:
        client = http.client.HTTPConnection(HOST, port, timeout=7, source_address=(source, 0))
    try:
        client.request("GET" if body is None else "POST", path, body, headers or {})
        response = client.getresponse()
        return response.status, response.headers, response.read()
    finally:
        client.close()


class Ingress(http.server.BaseHTTPRequestHandler):
    # Модель доверенного прокси. Всегда заменяет схему, реальный адрес и Host.
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        h = dict(self.headers)
        h.update({"Host": DOMAIN, "X-Forwarded-Proto": "https", "X-Real-IP": self.client_address[0]})
        code, headers, payload = request(self.server.backend, self.path, body, h)
        self.send_response(code)
        for name in ("Content-Type", "Set-Cookie", "Strict-Transport-Security"):
            if name in headers:
                self.send_header(name, headers[name])
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class Cloud(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(dir=Path.cwd())
        cls.addClassCleanup(cls.directory.cleanup)
        cls.base = Path(cls.directory.name)
        cls.environment = dict(os.environ, TMPDIR=str(cls.base), XDG_CONFIG_HOME=str(cls.base/"config"),
                               XDG_DATA_HOME=str(cls.base/"state"), AEGIS_HOST=DOMAIN,
                               AEGIS_PROXY_CIDRS="127.0.0.1/32", AEGIS_CONTAINER="0", AEGIS_REAL_IP="0")
        cls.environment.pop("AEGIS_INIT_OWNER", None)
        cls.environment.pop("AEGIS_INIT_PASSWORD", None)
        cls.environment.pop("AEGIS_PROXY_DIAGNOSTICS", None)
        cls.environment.pop("AEGIS_RECOVER_EMPTY", None)
        if IMAGE:
            cls.volume = docker("volume", "create", "aa-test-" + secrets.token_hex(8))
            cls.addClassCleanup(docker, "volume", "rm", cls.volume)
            gateway = docker("network", "inspect", "bridge", "-f", "{{(index .IPAM.Config 0).Gateway}}")
            cls.environment["AEGIS_PROXY_CIDRS"] = gateway + "/32"
        cls.db = cls.base/"state/AegisAuthCloud/server.sqlite3"
        cls.pepper = cls.base/"config/AegisAuthCloud/pepper.key"

    def start(self, password=None, real=False, diagnostics=False):
        env = dict(self.environment, AEGIS_REAL_IP="1" if real else "0")
        if diagnostics:
            env.pop("AEGIS_PROXY_CIDRS")
            env.update(AEGIS_PROXY_DIAGNOSTICS="1", XDG_DATA_HOME=str(self.base/"diag-data"),
                       XDG_CONFIG_HOME=str(self.base/"diag-config"))
        if password:
            env.update(AEGIS_INIT_OWNER="Teacher", AEGIS_INIT_PASSWORD=password)
        self.log = self.base/"process.log"
        if IMAGE:
            args = ["run", "-d", "-p", "127.0.0.1::8080"]
            if diagnostics:
                args += ["--read-only", "--tmpfs", "/tmp"]
            else:
                args += ["-v", self.volume + ":/data"]
            for name in ("AEGIS_HOST", "AEGIS_PROXY_CIDRS", "AEGIS_PROXY_DIAGNOSTICS",
                         "AEGIS_REAL_IP", "AEGIS_INIT_OWNER", "AEGIS_INIT_PASSWORD"):
                if name in env:
                    args += ["-e", name]
            self.container = docker(*args, TARGET, env=env)
            self.port = int(docker("port", self.container, "8080/tcp").split(":")[-1])
        else:
            with socket.socket() as s:
                s.bind((HOST, 0))
                self.port = s.getsockname()[1]
            env["AEGIS_PORT"] = str(self.port)
            with self.log.open("wb") as log:
                self.proc = subprocess.Popen([TARGET], env=env, stdout=log, stderr=log)
        self.running = True
        self.addCleanup(self.stop)
        for _ in range(90):
            try:
                if self.call("health")[0] == (404 if diagnostics else 200):
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(.08)
        self.fail("Не получен ответ health")

    def stop(self):
        if not self.running:
            return
        self.running = False
        if IMAGE:
            docker("stop", "-t", "8", self.container)
            status = int(docker("inspect", "-f", "{{.State.ExitCode}}", self.container))
            log = subprocess.run(["docker", "logs", self.container], stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, check=True).stdout
            docker("rm", self.container)
        else:
            self.proc.terminate()
            status = self.proc.wait(timeout=8)
            log = self.log.read_bytes()
        for value in (PASSWORD, REPLACEMENT, *self.cookies):
            self.assertFalse(value.encode() in log, "Секрет присутствует в журнале")
        self.assertEqual(status, 0, log.decode(errors="replace"))
        self.assertFalse(b"runtime error:" in log or b"QSqlDatabase:" in log)
        return log.decode(errors="replace")

    def call(self, action, fields=None, cookie="", extra=None, context=None, source=HOST):
        headers = {"Host": DOMAIN, "Origin": "https://" + DOMAIN, "Cookie": cookie,
                   "Content-Type": "application/json", "X-AegisAuth": "1", "X-Forwarded-Proto": "https",
                   "X-Real-IP": "192.0.2.1"}
        headers.update(extra or {})
        body = None if fields is None else json.dumps(fields).encode()
        path = action if action.startswith("/") else "/api/" + action
        return request(self.port, path, body, headers, context, source)

    def cookie(self, result):
        status, h, _ = result
        self.assertEqual(status, 200)
        value = h["Set-Cookie"]
        self.assertTrue(value and all(flag in value for flag in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/")))
        self.assertFalse("Domain" in value)
        pair = value.split(";")[0]
        self.cookies.append(pair.split("=")[1])
        return pair

    def fingerprints(self):
        if IMAGE:
            attrs = docker("exec", self.container, "stat", "-c", "%u:%a",
                           "/data/state/AegisAuthCloud/server.sqlite3", "/data/config/AegisAuthCloud/pepper.key")
            self.assertEqual(attrs.splitlines(), ["10001:600", "10001:600"])
            uid = docker("exec", self.container, "grep", "^Uid:", "/proc/1/status")
            self.assertEqual(uid.split()[1], "10001")
            return docker("exec", self.container, "sha256sum", "/data/config/AegisAuthCloud/pepper.key")
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.pepper.stat().st_mode & 0o777, 0o600)
        return self.pepper.read_bytes()

    def tls_login(self, client):
        subprocess.run([ROOT/"scripts/certificates.sh", HOST], env=self.environment, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        tls = self.base/"config/AegisAuthServer/tls"
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(tls/"server.crt", tls/"server.key")
        ctx = ssl.create_default_context(cafile=str(tls/"ca.crt"))
        with http.server.HTTPServer((HOST, 0), Ingress) as ingress:
            ingress.socket = server_context.wrap_socket(ingress.socket, server_side=True)
            ingress.backend, self.port = self.port, ingress.server_port
            thread = threading.Thread(target=ingress.serve_forever)
            thread.start()
            try:
                result = self.call("login", self.login, client, {"X-Forwarded-Proto": "http"}, ctx)
                self.assertTrue(result[1]["Strict-Transport-Security"])
                return self.cookie(result)
            finally:
                ingress.shutdown()
                thread.join()
                self.port = ingress.backend

    def expect_start_failure(self, **variables):
        result = subprocess.run([TARGET], env=dict(self.environment, **variables),
                                timeout=5, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(PASSWORD.encode() in result.stdout + result.stderr)

    def test_empty_recovery(self):
        self.cookies = []
        self.environment = dict(self.environment, XDG_DATA_HOME=str(self.base/"recovery-state"),
                                XDG_CONFIG_HOME=str(self.base/"recovery-config"))
        self.db = self.base/"recovery-state/AegisAuthCloud/server.sqlite3"
        self.pepper = self.base/"recovery-config/AegisAuthCloud/pepper.key"
        if IMAGE:
            self.volume = docker("volume", "create", "aa-recovery-" + secrets.token_hex(8))
            self.addCleanup(docker, "volume", "rm", self.volume)
            mount = ["run", "--rm", "--network", "none", "-v", self.volume + ":/data"]

        def once(recover, expected, **extra):
            env = dict(self.environment, AEGIS_INIT_OWNER="Teacher", AEGIS_INIT_PASSWORD=PASSWORD,
                       AEGIS_RECOVER_EMPTY=str(int(recover)), **extra)
            cmd = [TARGET]
            if IMAGE:
                cmd = ["docker", *mount]
                for key in ("AEGIS_HOST", "AEGIS_PROXY_CIDRS", "AEGIS_INIT_OWNER",
                            "AEGIS_INIT_PASSWORD", "AEGIS_RECOVER_EMPTY"):
                    cmd += ["-e", key]
                cmd += [TARGET]
            result = subprocess.run(cmd, env=env, timeout=15, capture_output=True)
            log = result.stdout + result.stderr
            self.assertFalse(PASSWORD.encode() in log)
            self.assertEqual(result.returncode, expected, log.decode(errors="replace"))
            self.assertNotIn(b"QSqlDatabase:", log)
            return log.decode()

        # Временная ссылка в тестовом каталоге прерывает запуск после создания схемы.
        if IMAGE:
            docker(*mount, "--entrypoint", "/bin/sh", TARGET, "-ec",
                   "install -d -m 0700 -o 10001 -g 10001 /data/config && ln -s /tmp /data/config/AegisAuthCloud")
        else:
            self.pepper.parent.parent.mkdir()
            self.pepper.parent.symlink_to(self.base)
        once(False, 1)
        if IMAGE:
            docker(*mount, "--entrypoint", "/bin/sh", TARGET, "-ec",
                   "test -L /data/config/AegisAuthCloud && unlink /data/config/AegisAuthCloud")
        else:
            self.pepper.parent.unlink()
        self.assertIn("Неполное хранилище", once(False, 1))
        if not IMAGE:
            original = self.db.read_bytes()
            backup = self.db.parent/"first-init-backup/server.sqlite3"
            once(True, 1, AEGIS_PROXY_DIAGNOSTICS="1")
            for sql in ("INSERT INTO audit_log(at,event) VALUES(1,'test')",
                        "INSERT INTO users(username,password_hash,created) VALUES('Demo','fixture',1)",
                        "INSERT INTO rate_limits VALUES(1,'demo','client','Demo')",
                        "INSERT INTO sqlite_sequence VALUES('users',1)",
                        "CREATE TABLE unknown(value TEXT)", "PRAGMA application_id=123"):
                with sqlite3.connect(self.db) as db:
                    db.execute(sql)
                db.close()
                before = self.db.read_bytes()
                once(True, 1)
                self.assertTrue(before == self.db.read_bytes())
                self.assertFalse(self.pepper.exists() or backup.exists())
                self.db.write_bytes(original)
            backup.parent.mkdir()
            backup.write_bytes(b"preserve")
            backup.chmod(0o600)
            once(True, 1)
            self.assertEqual(backup.read_bytes(), b"preserve")
            self.assertFalse(self.pepper.exists())
            backup.write_bytes(original)

        self.assertIn("Восстановление завершено", once(True, 0))
        self.assertIn("есть данные", once(True, 1))
        self.start()
        client = self.cookie(self.call("/"))
        self.cookie(self.call("login", {"username": "Teacher", "password": PASSWORD}, client))
        fingerprint = self.fingerprints()
        if IMAGE:
            attrs = docker("exec", self.container, "stat", "-c", "%u:%a",
                           "/data/state/AegisAuthCloud/first-init-backup/server.sqlite3")
            self.assertEqual(attrs, "10001:600")
        self.stop()
        if not IMAGE:
            self.assertTrue(backup.read_bytes() == original)
            # Потеря ключа с существующими записями не разрешает повторную настройку.
            self.pepper.rename(self.pepper.with_suffix(".saved"))
            once(True, 1)
            self.assertFalse(self.pepper.exists())
            self.pepper.with_suffix(".saved").rename(self.pepper)
            # Сбой после сохранения ключа, до транзакции владельца.
            self.db.write_bytes(original)
            once(False, 1)
            once(True, 0)
            self.assertTrue(fingerprint == self.pepper.read_bytes())
            self.assertTrue(fingerprint == (self.pepper.parent/"first-init-backup/pepper.key").read_bytes())

    def test_diagnostics(self):
        self.cookies = [secrets.token_hex(24)]
        self.start(PASSWORD, diagnostics=True)
        if IMAGE:
            self.assertEqual(docker("exec", self.container, "ls", "-A", "/data"), "")
            self.assertEqual(docker("exec", self.container, "grep", "^Uid:", "/proc/1/status").split()[1], "10001")
        for path in ("/", "/js/app.js", "/api/me", "/api/health", DIAGNOSTIC_PATH + "?token=" + PASSWORD):
            self.assertEqual(self.call(path)[0], 404)
        for path in ("/api/login", "/api/register", DIAGNOSTIC_PATH):
            self.assertEqual(self.call(path, {"password": PASSWORD})[0], 404)
        self.assertEqual(self.call(DIAGNOSTIC_PATH, extra={"Host": REPLACEMENT})[0], 404)

        code, headers, body = self.call(DIAGNOSTIC_PATH, cookie="__Host-AA=" + self.cookies[0],
                                        extra={"Authorization": "Bearer " + REPLACEMENT,
                                               "X-Forwarded-For": "192.0.2.222"})
        self.assertEqual((code, body), (200, b'{"ok":true}'))
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("Set-Cookie", headers)
        self.assertEqual(request(self.port, DIAGNOSTIC_PATH, headers={"Host": DOMAIN})[0], 200)
        self.assertEqual(self.call(DIAGNOSTIC_PATH, extra={"X-Forwarded-Proto": "http",
                                                         "X-Real-IP": "2001:db8::1"})[0], 200)
        self.assertEqual(self.call(DIAGNOSTIC_PATH, extra={"X-Forwarded-Proto": REPLACEMENT,
                                                         "X-Real-IP": PASSWORD})[0], 200)
        for n in range(8):
            self.assertEqual(self.call(DIAGNOSTIC_PATH, extra={"X-Real-IP": f"192.0.2.{n}"})[0], 200)
        code, headers, _ = self.call(DIAGNOSTIC_PATH, extra={"X-Real-IP": "192.0.2.99"})
        self.assertEqual(code, 429)
        self.assertEqual(headers["Retry-After"], "60")
        log = self.stop()
        self.assertEqual(log.count("proxy-diagnostics peer="), 12)
        peer = self.environment["AEGIS_PROXY_CIDRS"].split("/")[0]
        self.assertIn(f"peer={peer} Host={DOMAIN} X-Forwarded-Proto=https X-Real-IP=192.0.2.1", log)
        self.assertIn("X-Forwarded-Proto=missing X-Real-IP=missing", log)
        self.assertIn("X-Forwarded-Proto=http X-Real-IP=2001:db8::1", log)
        self.assertIn("X-Forwarded-Proto=invalid X-Real-IP=invalid", log)
        self.assertNotIn("192.0.2.222", log)
        self.assertNotIn("192.0.2.99", log)
        self.assertFalse((self.base/"diag-data").exists() or (self.base/"diag-config").exists())

    @unittest.skipIf(IMAGE, "Управление блокировкой SQLite доступно на хосте")
    def test_busy_and_storage_errors(self):
        self.cookies = []
        self.environment = dict(self.environment, XDG_DATA_HOME=str(self.base/"busy-data"),
                                XDG_CONFIG_HOME=str(self.base/"busy-config"))
        self.db = self.base/"busy-data/AegisAuthCloud/server.sqlite3"
        self.start(PASSWORD)
        browser = self.cookie(self.call("/"))
        fields = {"username": "BusyUser", "password": PASSWORD}
        db = sqlite3.connect(self.db)
        self.addCleanup(db.close)
        # Держим транзакцию в изолированной базе. Пока заняты четыре места
        # этого клиента, пятый запрос отклоняется транспортом до проверки пароля.
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            db.execute("BEGIN IMMEDIATE")
            try:
                jobs = [pool.submit(self.call, "register", fields, browser) for _ in range(5)]
                first = next(concurrent.futures.as_completed(jobs, timeout=3))
                status, _, body = first.result()
                self.assertEqual((status, json.loads(body)["code"]), (503, "busy"))
            finally:
                db.rollback()
            self.assertEqual(sorted(job.result()[0] for job in jobs), [202]*4 + [503])
        db.execute("""CREATE TRIGGER reject_test BEFORE INSERT ON users
                      BEGIN SELECT RAISE(ABORT,'temporary-test-failure'); END""")
        status, _, body = self.call("register", dict(fields, username="StorageError"), browser)
        self.assertEqual((status, json.loads(body)["code"]), (500, "internal"))
        self.assertNotIn(b"temporary-test-failure", body)
        self.assertEqual(db.execute("SELECT count(*) FROM users WHERE username='StorageError'").fetchone()[0], 0)
        log = self.stop()
        self.assertIn("operation=register status=503 reason=queue", log)
        self.assertIn("operation=register status=500 reason=internal", log)
        self.assertNotIn("temporary-test-failure", log)

    def test_deployment(self):
        self.cookies = []
        self.login = {"username": "Teacher", "password": PASSWORD}
        if not IMAGE:
            self.expect_start_failure()
            self.expect_start_failure(AEGIS_HOST="bad/path")
            self.expect_start_failure(AEGIS_PROXY_CIDRS="", AEGIS_INIT_OWNER="Teacher", AEGIS_INIT_PASSWORD=PASSWORD)
            self.expect_start_failure(AEGIS_PROXY_DIAGNOSTICS="yes", AEGIS_INIT_OWNER="Teacher",
                                      AEGIS_INIT_PASSWORD=PASSWORD)
            self.expect_start_failure(AEGIS_PROXY_DIAGNOSTICS="1", AEGIS_HOST="bad/path")
            self.expect_start_failure(AEGIS_PROXY_CIDRS="0.0.0.0/0")
            self.assertFalse(self.db.exists() or self.pepper.exists())
        self.start(PASSWORD)
        self.assertEqual(self.call(DIAGNOSTIC_PATH)[0], 404)
        initial = self.fingerprints()
        if IMAGE:
            history = docker("history", "--no-trunc", TARGET) + docker("image", "inspect", TARGET)
            self.assertFalse(any(s in history for s in [PASSWORD, REPLACEMENT, "AEGIS_INIT_PASSWORD="]))
            self.assertEqual(docker("exec", self.container, "ls", "-A", "/app").splitlines(),
                             ["AegisAuthCloud", "empty", "start-cloud.sh"])
        else:
            try:
                status = self.call("health", source="127.0.0.2")[0]
            except (OSError, http.client.HTTPException):
                pass  # Прокси отклонён ещё при установке соединения.
            else:
                self.assertEqual(status, 403)

        code, headers, _ = self.call("/", extra={"X-Forwarded-Proto": "http"})
        self.assertEqual(code, 308)
        self.assertEqual(headers["Location"], "https://" + DOMAIN + "/")
        for scheme in ("http", "http,https", ""):
            self.assertEqual(self.call("login", {}, extra={"X-Forwarded-Proto": scheme})[0], 403)
        for h in ({"Host": "elsewhere.invalid", "X-Forwarded-Host": DOMAIN},
                  {"Origin": "https://other.test"}, {"Origin": "null"}, {"X-AegisAuth": ""}):
            self.assertEqual(self.call("login", {}, extra=h)[0], 403)
        self.assertEqual(self.call("login", {"padding": "a"*8200})[0], 413)
        self.assertEqual(self.call("/data/config/AegisAuthCloud/pepper.key")[0], 404)
        first, second = self.cookie(self.call("/")), self.cookie(self.call("/"))
        self.assertFalse(first == second)
        self.assertEqual(self.call("login", {}, first+"x")[0], 403)
        student = {"username": "AfterFailures", "password": PASSWORD}
        for headers in ({"Host": "foreign.test"}, {"Origin": "null"}, {"Origin": ""},
                        {"X-Forwarded-Proto": "http"}, {"X-AegisAuth": ""}):
            self.assertEqual(self.call("register", student, first, headers)[0], 403)
        for client in ("", first + "x"):
            code, _, body = self.call("register", student, client)
            self.assertEqual((code, json.loads(body)["code"]), (403, "browser"))
        # Даже при серии отказов журнал ограничен, а каждый запрос всё равно отклонён.
        for _ in range(12):
            self.assertEqual(self.call("register", student, first, {"Origin": "null"})[0], 403)
        session = self.tls_login(first)
        self.assertTrue(session.startswith("__Host-AA="))
        combined = first + "; " + session
        self.assertEqual(self.call("me", cookie=combined)[0], 200)
        self.assertEqual(self.call("logout", {}, combined, {"Origin": "https://other.test"})[0], 403)
        self.assertEqual(self.call("me", cookie=combined)[0], 200)
        # Неудачи входа не должны блокировать регистрацию в том же браузере.
        browser = self.cookie(self.call("/"))
        self.assertEqual(self.call("register", student, browser)[0], 202)
        wrong = dict(student, password=REPLACEMENT)
        unknown = self.call("login", dict(wrong, username="NotRegistered"), browser)
        self.assertEqual(unknown[0], 401)
        for attempt in range(5):
            result = self.call("login", wrong, browser)
            self.assertEqual((result[0], result[2]), (401, unknown[2]))
        locked = self.call("login", student, browser)
        self.assertEqual((locked[0], locked[2]), (401, unknown[2]))
        self.assertIsNone(locked[1].get("Set-Cookie"))
        other = dict(student, username="AnotherStudent")
        self.assertEqual(self.call("register", other, browser)[0], 202)
        self.cookie(self.call("login", other, browser))
        self.cookie(self.call("login", other, second))
        for n in range(12):
            self.assertEqual(self.call("register", {"username": f"Demo{n}", "password": PASSWORD}, first)[0], 202)
        user = {"username": "Final", "password": PASSWORD}
        spoof = {"X-Real-IP": "192.0.2.200", "X-Forwarded-For": "192.0.2.200", "Forwarded": "for=192.0.2.200"}
        self.assertEqual(self.call("register", user, first, spoof)[0], 429)
        self.assertEqual(self.call("register", user, second)[0], 202)
        log = self.stop()
        for reason in ("host", "scheme", "origin", "csrf", "client_missing",
                       "client_invalid", "rate_limit", "credentials"):
            self.assertIn("reason=" + reason, log)
        if not IMAGE:
            self.assertIn("reason=proxy_peer", log)
        self.assertEqual(log.count("reason=origin"), 10)
        self.assertNotIn("AfterFailures", log)
        self.assertNotIn("foreign.test", log)

        self.start(REPLACEMENT)
        self.assertEqual(self.call("register", student, browser)[0], 403)
        self.assertTrue(initial == self.fingerprints())
        client = self.cookie(self.call("/"))
        self.cookie(self.call("login", self.login, client))
        self.cookie(self.call("login", user, client))
        self.assertEqual(self.call("login", dict(self.login, password=REPLACEMENT), client)[0], 401)
        self.stop()
        self.start(real=True)
        self.assertTrue(initial == self.fingerprints())
        self.cookie(self.call("login", self.login))
        self.assertEqual(self.call("health", extra={"X-Real-IP": "192.0.2.1, 192.0.2.2"})[0], 403)
        if not IMAGE:
            with sqlite3.connect(self.db) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM users WHERE role='owner'").fetchone()[0], 1)
                self.assertEqual(db.execute("SELECT count(*) FROM audit_log WHERE event='Создан владелец'").fetchone()[0], 1)
                self.assertFalse(db.execute("SELECT 1 FROM rate_limits WHERE ip='192.0.2.200'").fetchone())
                self.assertTrue(db.execute("SELECT 1 FROM rate_limits WHERE ip='192.0.2.1'").fetchone())
        self.stop()
        if not IMAGE:
            self.db.rename(self.db.with_suffix(".saved"))
            self.expect_start_failure(AEGIS_INIT_OWNER="Teacher", AEGIS_INIT_PASSWORD=PASSWORD)
            self.assertFalse(self.db.exists())


if __name__ == "__main__":
    unittest.main()
