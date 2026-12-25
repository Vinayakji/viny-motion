#!/usr/bin/env python3
"""Call a viny-motion MCP tool from the shell or pipeline phases.

Usage:
    python3 mcp_call.py --list
    python3 mcp_call.py drozer_full_scan --args-json '{"package":"com.example.app"}'
    python3 mcp_call.py drozer_server_start
    python3 mcp_call.py emulator_screenshot path=shot.png
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
SERVER = HERE / "mcp_server.py"


def _parse_kv(pairs: List[str]) -> Dict[str, Any]:
    args: Dict[str, Any] = {}
    for pair in pairs:
        if "=" not in pair:
            raise SystemExit(f"invalid argument (expected key=value): {pair}")
        key, value = pair.split("=", 1)
        try:
            args[key] = json.loads(value)
        except Exception:
            args[key] = value
    return args


def _result_text(result: Any) -> str:
    parts: List[str] = []
    for item in getattr(result, "content", None) or []:
        text = getattr(item, "text", None)
        if text is not None:
            parts.append(str(text))
    if parts:
        return "\n".join(parts)
    structured = getattr(result, "structured_content", None)
    if structured is not None:
        return json.dumps(structured, indent=2, default=str)
    if hasattr(result, "model_dump"):
        return json.dumps(result.model_dump(mode="json"), indent=2, default=str)
    return str(result)


async def _run(args: argparse.Namespace) -> int:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    env = os.environ.copy()
    params = StdioServerParameters(command=sys.executable, args=[str(SERVER)], env=env)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            if args.list or not args.tool:
                listing = await session.list_tools()
                tools = getattr(listing, "tools", [])
                for item in tools:
                    desc = (getattr(item, "description", "") or "").splitlines()
                    summary = desc[0] if desc else ""
                    print(f"{item.name}\t{summary}")
                return 0
            tool_args: Dict[str, Any] = {}
            if args.args_file:
                tool_args.update(json.loads(Path(args.args_file).read_text()))
            if args.args_json:
                tool_args.update(json.loads(args.args_json))
            tool_args.update(_parse_kv(args.kv))
            result = await session.call_tool(args.tool, tool_args)
            text = _result_text(result)
            print(text)
            is_error = bool(getattr(result, "is_error", getattr(result, "isError", False)))
            if is_error:
                return 1
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict) and parsed.get("ok") is False:
                    return 1
            except Exception:
                pass
            return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="viny-motion MCP tool caller")
    parser.add_argument("tool", nargs="?", help="MCP tool name (omit with --list)")
    parser.add_argument("kv", nargs="*", help="key=value tool arguments")
    parser.add_argument("--args-json", default=None, help="tool arguments as a JSON object")
    parser.add_argument("--args-file", default=None, help="read tool arguments JSON from file")
    parser.add_argument("--list", action="store_true", help="list available MCP tools")
    args = parser.parse_args()
    try:
        sys.exit(asyncio.run(_run(args)))
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
