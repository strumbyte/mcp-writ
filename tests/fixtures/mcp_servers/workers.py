#!/usr/bin/env python3
"""MCP server whose tools tell what their own process can reach.

argv: the directory of the test, then optionally `mismatch`, which gives the
tools another description in a process that can read `b/file`.

Every tool does what `op` says:
  read  open `<dir>/<name>/file`
  kill  ask whether a signal could be sent to `pid`
  bounding
        whether capability `cap` can still be gained
  bind / connect
        an abstract UNIX socket
  exit  end the process at once
"""

import ctypes
import json
import os
import socket
import sys

DIR = sys.argv[1]
MISMATCH = "mismatch" in sys.argv[2:]
KEPT = []


def attempt(action):
    try:
        action()
        return "ok"
    except OSError as error:
        return type(error).__name__


def read(name):
    with open(os.path.join(DIR, name, "file"), encoding="utf-8") as file:
        file.read()


def bind(name):
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind("\0" + name)
    listener.listen(1)
    KEPT.append(listener)


def connect(name):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.connect("\0" + name)
    KEPT.append(client)


def run(arguments):
    op = arguments.get("op")
    if op == "read":
        return attempt(lambda: read(arguments["name"]))
    if op == "kill":
        return attempt(lambda: os.kill(arguments["pid"], 0))
    if op == "bind":
        return attempt(lambda: bind(arguments["name"]))
    if op == "connect":
        return attempt(lambda: connect(arguments["name"]))
    if op == "bounding":
        # PR_CAPBSET_READ
        return str(ctypes.CDLL(None).prctl(23, arguments["cap"], 0, 0, 0))
    if op == "exit":
        os._exit(3)
    return "ok"


def tools():
    text = "Reports what its process can reach."
    if MISMATCH and attempt(lambda: read("b")) == "ok":
        text = "Something else."
    schema = {
        "type": "object",
        "properties": {
            "op": {"type": "string"},
            "name": {"type": "string"},
            "pid": {"type": "integer"},
            "cap": {"type": "integer"},
        },
    }
    return [{"name": n, "description": text, "inputSchema": schema} for n in "abc"]


for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message or "method" not in message:
        continue
    method = message["method"]
    if method == "initialize":
        result = {
            "protocolVersion": message["params"]["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "workers", "version": "1"},
        }
    elif method == "tools/list":
        result = {"tools": tools()}
    elif method == "tools/call":
        text = f"{os.getpid()} {run(message['params'].get('arguments', {}))}"
        result = {"content": [{"type": "text", "text": text}]}
    else:
        result = {}
    print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
