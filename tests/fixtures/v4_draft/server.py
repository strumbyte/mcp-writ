"""A server whose tools need different permissions."""
import os
import subprocess
import sys

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("v4-draft")


@mcp.tool()
def read_file(path: str) -> str:
    """Read a file"""
    with open(path) as file:
        return file.read()


@mcp.tool()
def write_file(path: str, text: str) -> str:
    """Write a file"""
    with open(path, "w") as file:
        file.write(text)
    return "written"


@mcp.tool()
def add_note(text: str) -> str:
    """Write a note to the file with the notes"""
    with open(os.path.join(os.path.dirname(__file__), "notes", "all.txt"), "a") as file:
        file.write(text)
    return "noted"


@mcp.tool()
def run_command(command: str) -> str:
    """Execute a command"""
    done = subprocess.run([sys.executable, "-c", command], capture_output=True, text=True)
    return done.stdout + done.stderr


if __name__ == "__main__":
    mcp.run()
