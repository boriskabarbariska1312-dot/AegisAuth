"""Необязательная проверка веб-форм через локальный HTTPS-прокси и временный профиль."""
import argparse
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import select
import shutil
import socket
import ssl
import subprocess
import threading
import time

import cloud_test as cloud


class Proxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def handle_request(self):
        server = self.server
        assert self.headers["Host"] == server.host
        headers = {"Host": cloud.DOMAIN, "X-Forwarded-Proto": "https", "X-Real-IP": cloud.HOST}
        for name in ("Content-Type", "X-AegisAuth", "Cookie", "Origin"):
            if name in self.headers:
                headers[name] = self.headers[name]
        # Только точный Origin тестового браузера можно перенести на домен стенда.
        same_origin = headers.get("Origin") == "https://" + server.host
        if same_origin:
            headers["Origin"] = "https://" + cloud.DOMAIN
        post = self.command == "POST"
        if post:
            server.origins.append(same_origin)
        body = self.rfile.read(int(self.headers["Content-Length"])) if post else None
        if post and server.failures:
            code = server.failures.pop()
            if not code:
                return  # Обрыв соединения без HTTP-ответа.
            data, response = b"<html>proxy</html>", {"Content-Type": "text/html"}
        else:
            code, response, data = cloud.request(server.backend, self.path, body, headers)
        self.send_response(code)
        for key in ("Content-Type", "Content-Security-Policy", "Referrer-Policy", "Cache-Control",
                    "Set-Cookie", "X-Content-Type-Options", "X-Frame-Options"):
            if key in response:
                self.send_header(key, response[key])
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = handle_request


def stop(proc):
    proc.terminate()
    proc.wait(6)


def firefox(stack, env, url, profile):
    with socket.socket() as sock:
        sock.bind((cloud.HOST, 0))
        port = sock.getsockname()[1]

    def request(method, path, body=None):
        with contextlib.closing(http.client.HTTPConnection(cloud.HOST, port, timeout=25)) as conn:
            conn.request(method, path, None if body is None else json.dumps(body),
                         {"Content-Type": "application/json"})
            response = conn.getresponse()
            if response.status >= 400:
                raise RuntimeError("Ошибка WebDriver", response.status)
            return json.loads(response.read())["value"]

    directory = Path("/snap/firefox/current/usr/lib/firefox")
    driver = directory / "geckodriver" if directory.exists() else "geckodriver"
    binary = directory / "firefox" if directory.exists() else shutil.which("firefox")
    proc = subprocess.Popen([driver, "--port", str(port), "--host", cloud.HOST], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    stack.callback(stop, proc)
    for _ in range(50):
        try:
            if request("GET", "/status"):
                break
        except OSError:
            time.sleep(.05)
    options = {"binary": str(binary), "args": ["-headless", "-profile", str(profile)],
               "prefs": {"network.dns.disablePrefetch": True, "network.captive-portal-service.enabled": False}}
    caps = {"browserName": "firefox", "acceptInsecureCerts": False, "moz:firefoxOptions": options}
    session = request("POST", "/session", {"capabilities": {"alwaysMatch": caps}})
    api = "/session/" + session["sessionId"]
    stack.callback(request, "DELETE", api)
    request("POST", api + "/window/rect", {"width": 1100, "height": 860})
    request("POST", api + "/url", {"url": url})

    def evaluate(expr):
        return request("POST", api + "/execute/sync", {"script": "return (" + expr + ")", "args": []})

    return evaluate


def chrome(stack, env, url, profile, width):
    # Chrome DevTools Protocol использует дескрипторы 3 и 4 без отладочного порта.
    reader, send_fd = os.pipe()
    recv_fd, writer = os.pipe()
    stack.callback(os.close, send_fd)
    stack.callback(os.close, recv_fd)
    env.pop("TMPDIR", None)
    binary = shutil.which("google-chrome-stable") or "chromium"
    args = ["bash", "-c", f'exec 3<&{reader} 4>&{writer}; exec "$@"', "chrome", binary,
            "--headless", "--remote-debugging-pipe", "--disable-background-networking", "--no-first-run",
            "--no-default-browser-check", "--disable-sync", "--disable-component-update", "--disable-extensions",
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--user-data-dir=" + str(profile)]
    try:
        proc = subprocess.Popen(args, env=env, pass_fds=(reader, writer), stderr=subprocess.DEVNULL)
        stack.callback(stop, proc)
    finally:
        os.close(reader)
        os.close(writer)
    counter, pending, session = 0, b"", None

    def send(method, **params):
        nonlocal counter, pending
        counter += 1
        req = dict(id=counter, method=method, params=params)
        if session:
            req["sessionId"] = session
        os.write(send_fd, json.dumps(req).encode() + b"\0")
        while True:
            while b"\0" not in pending:
                if not select.select([recv_fd], [], [], 8)[0]:
                    raise TimeoutError(method)
                chunk = os.read(recv_fd, 65536)
                if not chunk:
                    raise EOFError(method)
                pending += chunk
            entry, pending = pending.split(b"\0", 1)
            message = json.loads(entry)
            if message.get("id") == counter:
                if "error" in message:
                    raise RuntimeError(method)
                return message["result"]

    def evaluate(expr):
        result = send("Runtime.evaluate", expression=expr, returnByValue=True)
        if "exceptionDetails" in result:
            raise ValueError("Ошибка JavaScript")
        return result["result"].get("value")

    target = send("Target.createTarget", url="about:blank")["targetId"]
    session = send("Target.attachToTarget", targetId=target, flatten=True)["sessionId"]
    send("Emulation.setDeviceMetricsOverride", width=width, height=844, deviceScaleFactor=1, mobile=width < 600)
    if width < 600:
        send("Emulation.setTouchEmulationEnabled", enabled=True)
    send("Page.navigate", url=url)
    return evaluate


def check(js, server):
    def wait(expr):
        for _ in range(120):
            if js(expr):
                return
            time.sleep(.06)
        raise AssertionError(expr)

    def click(selector):
        js(f"document.querySelector({json.dumps(selector)}).click()")

    def fill(name, value, prefix="field"):
        js(f"""(() => {{
            const input = document.getElementById("{prefix}-{name}");
            input.value = {json.dumps(value)};
            input.dispatchEvent(new Event("input", {{bubbles:true}}));
        }})()""")

    wait('document.querySelector("#entry")?.hidden===false && document.querySelector("#loading").hidden')
    assert js('document.title') == 'AegisAuth'
    print('Viewport:', js('[innerWidth,innerHeight]'), flush=True)
    click('#switch')
    fill('username', 'НГТУ')
    fill('password', '🔑' * 14)
    fill('repeat', '🔑' * 15)
    click('#credentials .primary')
    assert js('document.querySelectorAll("#credentials [aria-invalid=true]").length') == 3 and (not server.origins)
    assert js('document.querySelector("#field-password-help .count").textContent') == '14 / 128'
    fill('username', 'MobileTest')
    fill('password', '🔑' * 15)
    assert js('document.querySelector("#field-repeat").ariaInvalid') == 'false'
    fill('password', '🔑' * 129)
    assert js('document.querySelector("#field-password").ariaInvalid') == 'true'
    assert js('document.querySelector("#field-repeat").ariaInvalid') == 'true'
    password = cloud.REPLACEMENT + '🔑'
    fill('password', password)
    fill('repeat', password + 'x')
    click('#credentials .primary')
    assert not server.origins
    assert js('document.documentElement.scrollWidth<=innerWidth')
    fill('repeat', password)
    click('#credentials .primary')
    wait('document.querySelector("#welcome").textContent==="Вход в систему" && document.querySelector("#loading").hidden')
    wait('document.querySelector("#notice").textContent.includes("Если логин")')
    fill('password', cloud.PASSWORD)
    click('#credentials .primary')
    wait('!document.querySelector(".form-error").hidden')
    assert 'минуту' in js('document.querySelector(".form-error").textContent')
    fill('password', password)
    click('#credentials .primary')
    wait('!document.querySelector("#workspace").hidden && document.querySelector("#loading").hidden')
    assert js('document.querySelector("#name").textContent') == 'MobileTest'
    js('document.querySelector("#sections").value="password"')
    js('document.querySelector("#sections").dispatchEvent(new Event("change"))')
    wait('!!document.querySelector("#account-newPassword") && document.querySelector("#loading").hidden')
    assert js('document.querySelectorAll("[id]").length===new Set(Array.from(document.querySelectorAll("[id]"),node=>node.id)).size')
    for field, value in [('password', password), ('newPassword', cloud.PASSWORD), ('repeat', password)]:
        fill(field, value, 'account')
    click('#page .primary')
    assert js('document.querySelector("#account-repeat").ariaInvalid') == 'true'
    assert js('document.documentElement.scrollWidth<=innerWidth')
    click('#logout')
    wait('!document.querySelector("#entry").hidden && document.querySelector("#loading").hidden')
    click('#switch')
    for name in ('username', 'password', 'repeat'):
        fill(name, 'SecondLogin' if name == 'username' else password)
    click('#credentials .primary')
    wait('document.querySelector("#welcome").textContent==="Вход в систему" && document.querySelector("#loading").hidden')
    for code, message in ((403, 'проверить запрос'), (429, 'минуту'), (500, 'Ошибка сервера'), (503, 'Сервер занят'), (0, 'подключение')):
        server.failures.append(code)
        fill('password', password)
        click('#credentials .primary')
        wait('!document.querySelector(".form-error").hidden')
        assert message in js('document.querySelector(".form-error").textContent'), code
    assert not server.failures
    assert len(server.origins) == 10, len(server.origins)
    assert all(server.origins), "Неверный Origin в POST"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("browser", choices=("firefox", "320", "390", "1100"),
                        help="Firefox или ширина экрана Chrome в пикселях")
    browser = parser.parse_args().browser
    if not __debug__:
        raise RuntimeError("Проверке нужен Python без -O")
    os.chdir(cloud.TARGET.parent)
    with contextlib.ExitStack() as stack:
        case = cloud.Cloud()
        case.setUpClass()
        stack.callback(case.doClassCleanups)
        case.cookies = []
        stack.callback(case.stop)
        case.start(cloud.PASSWORD)
        tmp = case.base
        subprocess.run([cloud.ROOT / "scripts/certificates.sh", cloud.HOST], env=case.environment,
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        tls = tmp / "config/AegisAuthServer/tls"
        server = stack.enter_context(http.server.ThreadingHTTPServer((cloud.HOST, 0), Proxy))
        server.host = f"{cloud.HOST}:{server.server_port}"
        server.backend = case.port
        server.origins, server.failures = [], []
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls / "server.crt", tls / "server.key")
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)

        env = dict(os.environ, HOME=str(tmp), XDG_CONFIG_HOME=str(tmp / "browser-config"),
                   XDG_DATA_HOME=str(tmp / ".local/share"), TMPDIR=str(tmp),
                   PATH=str(Path.cwd() / "deps/usr/bin") + ":" + os.environ["PATH"])
        locations = ["profile"] if browser == "firefox" else [".pki/nssdb", ".local/share/pki/nssdb"]
        for location in locations:
            db = tmp / location
            db.mkdir(parents=True, exist_ok=True)
            subprocess.run(["certutil", "-N", "--empty-password", "-d", "sql:" + str(db)], check=True, env=env)
            subprocess.run(["certutil", "-A", "-n", "test CA", "-t", "C,,", "-i", tls / "ca.crt",
                            "-d", "sql:" + str(db)], check=True, env=env)
        args = (stack, env, "https://" + server.host + "/", tmp / "profile")
        evaluate = firefox(*args) if browser == "firefox" else chrome(*args, int(browser))
        check(evaluate, server)
    print(browser, "OK, Origin проверен для 10 POST")


if __name__ == "__main__":
    main()
