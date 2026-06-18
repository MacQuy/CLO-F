from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import json
from pathlib import Path

from cross_shard.core.config import load_config
from cross_shard.core.genesis import DEFAULT_CHAIN_ID, ensure_genesis


def parse_args():
    p = argparse.ArgumentParser(description="Initialize validator keys and genesis for the blockchain network")
    p.add_argument("--config", default="configs/local_2shards_4validators.json")
    p.add_argument("--data-dir", default="data_mainnet")
    p.add_argument("--chain-id", default=DEFAULT_CHAIN_ID)
    return p.parse_args()


def main():
    args = parse_args()
    cfg = load_config(args.config)
    genesis = ensure_genesis(cfg, Path(args.data_dir), args.chain_id)
    print(json.dumps({
        "chain_id": genesis["chain_id"],
        "genesis_hash": genesis["genesis_hash"],
        "validators": len(genesis["validators"]),
        "data_dir": args.data_dir,
    }, indent=2))


if __name__ == "__main__":
    main()
