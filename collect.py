#!/usr/bin/env python3
"""Collect running-configs from network devices over SSH and save them as .cfg files.

Requires netmiko:  pip install netmiko
Usage:
    python collect.py devices.json -o configs/
    python collect.py devices.json -o configs/ --show "show running-config"
devices.json format:
    [
      {"name": "r1", "device_type": "cisco_ios", "host": "192.0.2.1",
       "username": "netops", "password": "***", "port": 22}
    ]
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

DEFAULT_SHOW = "show running-config"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Back up device configs over SSH via netmiko.")
    parser.add_argument("inventory", help="Path to devices.json")
    parser.add_argument("-o", "--output", default="configs", help="Output directory (default: configs/)")
    parser.add_argument("--show", default=DEFAULT_SHOW, help=f"Command to run (default: '{DEFAULT_SHOW}')")
    args = parser.parse_args(argv)

    try:
        from netmiko import ConnectHandler  # type: ignore
    except ImportError:
        print("error: netmiko is not installed. Run: pip install netmiko", file=sys.stderr)
        return 2

    devices = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)

    ok, failed = 0, []
    for dev in devices:
        name = dev.pop("name", dev.get("host", "unknown"))
        try:
            with ConnectHandler(**dev) as conn:
                if conn.find_prompt().rstrip("#>").strip() != name:
                    pass  # hostname may differ from inventory name; not an error
                output = conn.send_command(args.show, read_timeout=60)
            header = f"! collected={datetime.now().isoformat(timespec='seconds')} host={name} source={args.show}\n"
            (out_dir / f"{name}.cfg").write_text(header + output + "\n", encoding="utf-8")
            print(f"[ok]   {name} -> {out_dir / (name + '.cfg')}")
            ok += 1
        except Exception as exc:  # keep going: one dead device must not abort the backup
            print(f"[fail] {name}: {exc}", file=sys.stderr)
            failed.append(name)

    print(f"done: {ok}/{len(devices)} devices collected")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
