# Each line that this prints is "ok" or "FAIL", and a name.
import asyncio
import http.server
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
HELLO = b"hello from api.trial.test"


def check(name, work):
    start = time.time()
    try:
        result = work()
    except Exception as error:  # noqa: BLE001
        result = repr(error)
    print("ok" if result is True else "FAIL", "python", name, f"{time.time() - start:.1f}s",
          "" if result is True else result, flush=True)


def get(url, **more):
    return opener.open(url, **more).read()


def denied(work, number=None):
    try:
        work()
    except OSError as error:
        inner = getattr(error, "reason", error)
        return number is None or getattr(inner, "winerror", None) == number or repr(inner)
    return "it got through"


async def stream(host="api.trial.test", port=80):
    reader, writer = await asyncio.open_connection(host, port)
    writer.write(f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    data = await asyncio.wait_for(reader.read(1000), 15)
    writer.close()
    return data


def in_loop(loop, work):
    with asyncio.Runner(loop_factory=loop) as runner:
        return runner.run(work())


async def many():
    return all(HELLO in data for data in await asyncio.gather(*(stream() for _ in range(100))))


async def loop_denied():
    return await stream("other.trial.test") == b""


def secure():
    context = ssl._create_unverified_context()
    with socket.create_connection(("api.trial.test", 443)) as plain:
        with context.wrap_socket(plain, server_hostname="api.trial.test") as tls:
            tls.sendall(b"GET / HTTP/1.1\r\nHost: api.trial.test\r\n\r\n")
            return HELLO in tls.recv(1000)


def own_server():
    class Answer(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "3")
            self.end_headers()
            self.wfile.write(b"own")

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Answer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return get(f"http://127.0.0.1:{server.server_port}/") == b"own"


if sys.argv[1:] == ["child"]:
    check("child", lambda: get("http://api.trial.test/") == HELLO)
    sys.exit()

check("urllib", lambda: get("http://api.trial.test/") == HELLO)
check("urllib with a limit of time", lambda: get("http://api.trial.test/", timeout=10) == HELLO)
check("tls", secure)
check("gethostbyname", lambda: socket.gethostbyname("api.trial.test").startswith("198.1"))
check("denied, waiting", lambda: denied(lambda: get("http://other.trial.test/"), 10013))
check("denied, with a limit of time", lambda: denied(lambda: get("http://other.trial.test/", timeout=10)))
check("big", lambda: get("http://api.trial.test/big") == bytes(range(256)) * 80_000)
for name, loop in (("proactor", asyncio.ProactorEventLoop), ("selector", asyncio.SelectorEventLoop)):
    check(f"asyncio {name}", lambda: HELLO in in_loop(loop, stream))
    check(f"asyncio {name}, 100 at once", lambda: in_loop(loop, many))
    check(f"asyncio {name}, denied", lambda: denied(lambda: in_loop(loop, loop_denied)) is True
          or in_loop(loop, loop_denied))
check("own server", own_server)
check("listed port of this machine", lambda: get("http://localhost:8123/") == b"hello from localhost:8123")
out = subprocess.run([sys.executable, __file__, "child"], capture_output=True, text=True).stdout
print("ok python starts python" if out.startswith("ok python child") else f"FAIL python starts python {out}")
