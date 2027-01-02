"""The other side of the trial: a proxy as mcp-writ has, and a few servers.

Runs on Linux, next to Wine. Writes its ports to the file that is its first
argument, and what it was asked for to the second, one line each.
"""

import asyncio
import base64
import json
import ssl
import sys

CREDENTIAL = "Basic " + base64.b64encode(b"trial:secret").decode()
BIG = bytes(range(256)) * 80_000  # 20 MB
log = open(sys.argv[2], "w", buffering=1)


async def http(reader, writer):
    """Any request gets an answer that names the host that it asked for."""
    try:
        while True:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin1")
            lines = head.split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            fields = dict(line.lower().split(": ", 1) for line in lines[1:] if line)
            length = int(fields.get("content-length", 0))
            body = await reader.readexactly(length)
            status = "200 OK"
            if path == "/big":
                out = BIG
            elif path == "/echo":
                out = body
            elif path.startswith(("/repo.git/", "/npm/")):
                try:
                    with open(sys.argv[3] + path.split("?")[0], "rb") as file:
                        out = file.read()
                except OSError:
                    status, out = "404 Not Found", b""
            else:
                out = f"hello from {fields.get('host')}".encode()
            writer.write(f"HTTP/1.1 {status}\r\nContent-Length: {len(out)}\r\n\r\n".encode() + out)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError, ValueError):
        pass
    finally:
        writer.close()


async def banner(reader, writer):
    """Speaks first, as mail and database servers do."""
    writer.write(b"220 ready\r\n")
    await writer.drain()
    line = await reader.readline()
    writer.write(b"250 " + line)
    await writer.drain()
    writer.close()


async def copy(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        writer.write_eof()
    except (ConnectionError, OSError):
        writer.close()


def relay(places):
    async def serve(reader, writer):
        try:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin1")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            log.write("BROKEN\n")
            return writer.close()
        lines = head.split("\r\n")
        target = lines[0].split(" ")[1] if lines[0].startswith("CONNECT ") else lines[0]
        silent = "Mcp-Writ-Answer: none" in lines
        place = places.get(target)
        known = f"Proxy-Authorization: {CREDENTIAL}" in lines
        verdict = "allow" if place and known else "deny"
        log.write(f"{verdict} {target} {'silent' if silent else 'answered'}\n")
        if verdict == "deny":
            if not silent:
                writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                await writer.drain()
            return writer.close()
        there, back = await asyncio.open_connection("127.0.0.1", place)
        if not silent:
            writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
        await asyncio.gather(copy(reader, back), copy(there, writer))
        writer.close()
        back.close()

    return serve


async def main():
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(sys.argv[4])
    listen = lambda serve, **more: asyncio.start_server(serve, "127.0.0.1", 0, backlog=1000, **more)
    port = lambda server: server.sockets[0].getsockname()[1]
    plain, secure, first = [
        await listen(http), await listen(http, ssl=tls), await listen(banner)]
    places = {
        "api.trial.test:80": port(plain),
        "api.trial.test:443": port(secure),
        "mail.trial.test:25": port(first),
        "203.0.113.5:80": port(plain),
        "localhost:8123": port(plain),
    }
    proxy = await listen(relay(places))
    with open(sys.argv[1], "w") as file:
        json.dump({"proxy": port(proxy)}, file)
    await asyncio.Event().wait()


asyncio.run(main())
