from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import asyncio
import json

from cross_shard.networking.client import websocket_send


def parse_args():
    p = argparse.ArgumentParser(description="Query a running validator node")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9500)
    p.add_argument("--method", choices=["status", "metrics", "genesis", "validators", "chain", "block", "tx"], default="status")
    p.add_argument("--height", type=int)
    p.add_argument("--block-id")
    p.add_argument("--tx-id")
    return p.parse_args()


async def run(args):
    method_map = {
        "status": "GET_STATUS",
        "metrics": "GET_METRICS",
        "genesis": "GET_GENESIS",
        "validators": "GET_VALIDATORS",
        "chain": "GET_CHAIN",
        "block": "GET_BLOCK",
        "tx": "GET_TX",
    }
    payload = {}
    if args.height is not None:
        payload["height"] = args.height
    if args.block_id:
        payload["block_id"] = args.block_id
    if args.tx_id:
        payload["tx_id"] = args.tx_id
    resp = await websocket_send(args.host, args.port, {"msg_type": method_map[args.method], "sender_id": "query", "payload": payload})
    print(json.dumps(resp, indent=2))


def main():
    asyncio.run(run(parse_args()))


if __name__ == "__main__":
    main()
