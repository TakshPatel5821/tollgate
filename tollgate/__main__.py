"""Command line: tollgate pin | run | verify"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import anyio
from mcp.server.stdio import stdio_server

from tollgate.audit import verify
from tollgate.policy import load_config
from tollgate.proxy import Gateway


async def _pin(path: Path) -> None:
    async with Gateway(load_config(path)) as gateway:
        count = await gateway.pin()
        print(f"Pinned {count} tools in {gateway.config.lock_file}")


async def _run(path: Path) -> None:
    async with Gateway(load_config(path)) as gateway, stdio_server() as (read, write):
        await gateway.server.run(read, write, gateway.server.create_initialization_options())


def main() -> int:
    parser = argparse.ArgumentParser(prog="tollgate", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (("pin", "approve the servers' current tool definitions"),
                       ("run", "start the gateway (stdio)"),
                       ("verify", "check that the audit log has not been edited")):
        commands.add_parser(name, help=text).add_argument("config", type=Path)
    args = parser.parse_args()

    if args.command == "verify":
        log = Path(load_config(args.config).audit_log)
        count, broken = verify(log)
        print(f"Broken at line {broken}" if broken else f"OK: {count} entries")
        return 1 if broken else 0
    anyio.run(_pin if args.command == "pin" else _run, args.config)
    return 0


if __name__ == "__main__":
    sys.exit(main())
