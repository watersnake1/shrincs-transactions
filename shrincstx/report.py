"""Uniform, explorer-friendly output for every command (human text, or JSON with --json)."""
import json
from decimal import Decimal

from .config import BLOCK_SECONDS


def _default(o):
    if isinstance(o, (bytes, bytearray)):
        return o.hex()
    if isinstance(o, Decimal):
        return str(o)
    return str(o)


def emit(result, as_json=False):
    if as_json:
        print(json.dumps(result, indent=2, default=_default))
        return
    title = result.get("title")
    if title:
        print(f"== {title}")
    for key, value in result.items():
        if key in ("title", "warnings", "next", "tx_hex"):
            continue
        _print_field(key, value)
    if result.get("tx_hex") and result.get("show_hex"):
        print(f"  tx_hex: {result['tx_hex']}")
    for w in result.get("warnings", []):
        print(f"  WARNING: {w}")
    for n in result.get("next", []):
        print(f"  next: {n}")


def _print_field(key, value, indent=2):
    pad = " " * indent
    if isinstance(value, dict):
        print(f"{pad}{key}:")
        for k, v in value.items():
            _print_field(k, v, indent + 2)
    elif isinstance(value, list):
        if all(not isinstance(v, (dict, list)) for v in value):
            print(f"{pad}{key}: {', '.join(str(v) for v in value) if value else '-'}")
        else:
            print(f"{pad}{key}:")
            for i, v in enumerate(value):
                if isinstance(v, dict):
                    print(f"{pad}  [{i}]")
                    for k2, v2 in v.items():
                        _print_field(k2, v2, indent + 4)
                else:
                    print(f"{pad}  - {v}")
    elif key != "show_hex":
        print(f"{pad}{key}: {_default(value) if isinstance(value, (bytes, Decimal)) else value}")


def confirmation_hint():
    return f"blocks come about every {BLOCK_SECONDS} s; the explorer shows the tx at once and confirms it in the next block"
