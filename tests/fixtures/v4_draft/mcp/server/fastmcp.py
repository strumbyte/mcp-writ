"""The part of FastMCP that server.py uses, so that the test needs no package."""
import inspect
import json
import sys


class FastMCP:
    def __init__(self, name):
        self.name = name
        self.tools = {}

    def tool(self):
        def register(function):
            self.tools[function.__name__] = function
            return function

        return register

    def describe(self, name, function):
        names = list(inspect.signature(function).parameters)
        return {
            "name": name,
            "description": function.__doc__,
            "inputSchema": {
                "type": "object",
                "properties": {n: {"type": "string"} for n in names},
                "required": names,
            },
        }

    def answer(self, method, params):
        if method == "initialize":
            return {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": self.name, "version": "1"},
            }
        if method == "tools/list":
            return {"tools": [self.describe(n, f) for n, f in self.tools.items()]}
        if method == "tools/call":
            try:
                text, failed = self.tools[params["name"]](**params["arguments"]), False
            except OSError as error:
                text, failed = str(error), True
            return {"content": [{"type": "text", "text": text}], "isError": failed}
        return None

    def run(self):
        for line in sys.stdin:
            request = json.loads(line)
            if "id" not in request:
                continue
            reply = {"jsonrpc": "2.0", "id": request["id"]}
            result = self.answer(request["method"], request.get("params"))
            if result is None:
                reply["error"] = {"code": -32601, "message": "method not found"}
            else:
                reply["result"] = result
            print(json.dumps(reply), flush=True)
