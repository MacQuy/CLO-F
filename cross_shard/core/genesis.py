from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cross_shard.core.config import all_nodes
from cross_shard.crypto.hashing import sha256_json
from cross_shard.crypto.keys import load_or_create_private_key, public_key_to_b64

DEFAULT_CHAIN_ID = "cross-shard-localnet-v1"


@dataclass(frozen=True)
class ValidatorIdentity:
    node_id: str
    shard_id: int
    host: str
    port: int
    public_key: str


def genesis_path(data_dir: str | Path) -> Path:
    return Path(data_dir) / "genesis.json"


def validator_key_path(data_dir: str | Path, node_id: str) -> Path:
    return Path(data_dir) / "keys" / f"{node_id}.pem"


def compute_genesis_hash(genesis_without_hash: dict[str, Any]) -> str:
    return sha256_json(genesis_without_hash)


def build_genesis(cfg: dict[str, Any], data_dir: str | Path, chain_id: str = DEFAULT_CHAIN_ID) -> dict[str, Any]:
    validators = []
    for n in all_nodes(cfg):
        private_key = load_or_create_private_key(validator_key_path(data_dir, n["node_id"]))
        validators.append(
            {
                "node_id": n["node_id"],
                "shard_id": int(n["shard_id"]),
                "host": n.get("host", "127.0.0.1"),
                "port": int(n["port"]),
                "public_key": public_key_to_b64(private_key.public_key()),
            }
        )
    body = {
        "chain_id": chain_id,
        "created_at_unix": int(time.time()),
        "consensus": cfg.get("consensus", {}),
        "validators": validators,
        "contracts": {
            f"amm{s['shard_id']}": {
                "contract_shard": int(s["shard_id"]),
                "type": "constant_product_amm",
                "reserve_x": 1_000_000,
                "reserve_y": 1_000_000,
                "fee_bps": 30,
            }
            for s in cfg.get("shards", [])
        },
    }
    body["genesis_hash"] = compute_genesis_hash(body)
    return body


def ensure_genesis(cfg: dict[str, Any], data_dir: str | Path, chain_id: str = DEFAULT_CHAIN_ID) -> dict[str, Any]:
    path = genesis_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        genesis = json.loads(path.read_text(encoding="utf-8"))
        validate_genesis(genesis, cfg)
        return genesis
    genesis = build_genesis(cfg, data_dir, chain_id)
    path.write_text(json.dumps(genesis, indent=2, sort_keys=True), encoding="utf-8")
    return genesis


def load_genesis(data_dir: str | Path, cfg: dict[str, Any]) -> dict[str, Any]:
    path = genesis_path(data_dir)
    if not path.exists():
        raise FileNotFoundError(f"missing genesis file: {path}; run scripts/init_network.py or launch through production_experiment first")
    genesis = json.loads(path.read_text(encoding="utf-8"))
    validate_genesis(genesis, cfg)
    return genesis


def validate_genesis(genesis: dict[str, Any], cfg: dict[str, Any]) -> None:
    expected_nodes = {n["node_id"]: n for n in all_nodes(cfg)}
    validators = genesis.get("validators", [])
    actual_nodes = {v.get("node_id"): v for v in validators}
    if set(actual_nodes) != set(expected_nodes):
        raise ValueError("genesis validator set does not match config nodes")
    body = dict(genesis)
    stored_hash = body.pop("genesis_hash", None)
    if stored_hash != compute_genesis_hash(body):
        raise ValueError("genesis hash mismatch")
    for node_id, expected in expected_nodes.items():
        actual = actual_nodes[node_id]
        if int(actual["shard_id"]) != int(expected["shard_id"]):
            raise ValueError(f"genesis shard mismatch for {node_id}")
        if int(actual["port"]) != int(expected["port"]):
            raise ValueError(f"genesis port mismatch for {node_id}")


def validator_registry(genesis: dict[str, Any]) -> dict[str, ValidatorIdentity]:
    return {
        v["node_id"]: ValidatorIdentity(
            node_id=v["node_id"],
            shard_id=int(v["shard_id"]),
            host=v.get("host", "127.0.0.1"),
            port=int(v["port"]),
            public_key=v["public_key"],
        )
        for v in genesis.get("validators", [])
    }
