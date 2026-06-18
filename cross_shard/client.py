import argparse
import asyncio
import os
import time

from cross_shard.core.genesis import DEFAULT_CHAIN_ID
from cross_shard.core.transaction import build_signed_tx
from cross_shard.crypto.keys import load_or_create_private_key
from cross_shard.networking.client import websocket_send


async def run(args):
    key = load_or_create_private_key(args.key_path)
    nonce = args.nonce if args.nonce is not None else time.time_ns()
    tx = build_signed_tx(
        key,
        args.sender,
        args.contract,
        args.method,
        {"amount_in": args.amount},
        nonce,
        time.time(),
        args.sender_shard,
        args.contract_shard,
        chain_id=args.chain_id,
    )
    msg = {"msg_type": "TX_SUBMIT", "sender_id": args.sender, "payload": {"tx": tx.to_dict()}}
    print(await websocket_send(args.node_host, args.node_port, msg))


def parse_args():
    p = argparse.ArgumentParser(description="Submit one signed transaction to a production node")
    p.add_argument("--node-host", default="127.0.0.1")
    p.add_argument("--node-port", type=int, default=9000)
    p.add_argument("--sender", default=f"client-{os.getpid()}")
    p.add_argument("--key-path", default="data/keys/client.pem")
    p.add_argument("--sender-shard", type=int, default=0)
    p.add_argument("--contract-shard", type=int, default=0)
    p.add_argument("--contract", default="amm0")
    p.add_argument("--method", default="swap_x_for_y")
    p.add_argument("--amount", type=int, default=100)
    p.add_argument("--nonce", type=int, default=None)
    p.add_argument("--chain-id", default=DEFAULT_CHAIN_ID)
    return p.parse_args()


def main():
    asyncio.run(run(parse_args()))


if __name__ == "__main__":
    main()
