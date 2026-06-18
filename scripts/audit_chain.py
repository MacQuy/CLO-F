from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import json
from pathlib import Path

from cross_shard.core.block import block_from_dict, verify_block
from cross_shard.core.config import all_nodes, load_config, shard_nodes
from cross_shard.core.genesis import load_genesis, validator_registry
from cross_shard.protocols.formal import validate_protocol_metadata


def parse_args():
    p = argparse.ArgumentParser(description="Audit persisted validator chains against genesis/config")
    p.add_argument("--config", default="configs/local_2shards_4validators.json")
    p.add_argument("--data-dir", default="data_production")
    return p.parse_args()


def audit_node(cfg: dict, node: dict, genesis: dict, registry: dict, data_dir: Path) -> dict:
    node_id = node["node_id"]
    path = data_dir / node_id / "chain.jsonl"
    latest = genesis["genesis_hash"]
    expected_height = 1
    tx_seen: set[str] = set()
    # A shard may receive zero benchmark transactions. In that case a validator
    # can be perfectly healthy while having no chain.jsonl yet; treat it as an
    # empty chain rooted at genesis instead of a failed audit.
    if not path.exists():
        return {"node_id": node_id, "ok": True, "height": 0, "latest_hash": latest, "txs": 0, "empty_chain": True}
    shard_validators = shard_nodes(cfg, int(node["shard_id"]))
    consensus_cfg = cfg.get("consensus", {})
    configured_quorum = int(consensus_cfg.get("quorum", max(1, (2 * int(consensus_cfg.get("f", 0))) + 1)))
    quorum = max(1, min(configured_quorum, len(shard_validators)))
    protocol = str(cfg.get("protocol", cfg.get("benchmark", {}).get("protocol", "clof"))).lower()
    validator_public_keys = {node_id: v.public_key for node_id, v in registry.items()}
    validator_shards = {node_id: v.shard_id for node_id, v in registry.items()}
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        block = block_from_dict(json.loads(line))
        if block.chain_id != genesis["chain_id"]:
            return {"node_id": node_id, "ok": False, "line": line_no, "error": "wrong chain_id"}
        if block.shard_id != int(node["shard_id"]):
            return {"node_id": node_id, "ok": False, "line": line_no, "error": "wrong shard"}
        if block.height != expected_height:
            return {"node_id": node_id, "ok": False, "line": line_no, "error": "height gap"}
        if block.previous_hash != latest:
            return {"node_id": node_id, "ok": False, "line": line_no, "error": "previous_hash mismatch"}
        expected_proposer = shard_validators[(block.height - 1) % len(shard_validators)]
        if block.proposer_id != expected_proposer["node_id"]:
            return {"node_id": node_id, "ok": False, "line": line_no, "error": "wrong proposer"}
        if block.proposer_public_key != registry[block.proposer_id].public_key:
            return {"node_id": node_id, "ok": False, "line": line_no, "error": "proposer key mismatch"}
        if not verify_block(block, expected_chain_id=genesis["chain_id"]):
            return {"node_id": node_id, "ok": False, "line": line_no, "error": "invalid signature/hash"}
        meta_ok, meta_reason = validate_protocol_metadata(
            protocol=protocol,
            chain_id=genesis["chain_id"],
            shard_id=int(node["shard_id"]),
            height=block.height,
            previous_hash=block.previous_hash,
            tx_ids=block.tx_ids,
            protocol_metadata=block.protocol_metadata,
            quorum=quorum,
            validator_public_keys=validator_public_keys,
            validator_shards=validator_shards,
        )
        if not meta_ok:
            return {"node_id": node_id, "ok": False, "line": line_no, "error": f"invalid protocol metadata: {meta_reason}"}
        for tx_id in block.tx_ids:
            if tx_id in tx_seen:
                return {"node_id": node_id, "ok": False, "line": line_no, "error": "duplicate tx"}
            tx_seen.add(tx_id)
        latest = block.block_id
        expected_height += 1
    return {"node_id": node_id, "ok": True, "height": expected_height - 1, "latest_hash": latest, "txs": len(tx_seen)}


def main():
    args = parse_args()
    cfg = load_config(args.config)
    data_dir = Path(args.data_dir)
    genesis = load_genesis(data_dir, cfg)
    registry = validator_registry(genesis)
    results = [audit_node(cfg, n, genesis, registry, data_dir) for n in all_nodes(cfg)]
    ok = all(r["ok"] for r in results)
    print(json.dumps({"ok": ok, "chain_id": genesis["chain_id"], "genesis_hash": genesis["genesis_hash"], "nodes": results}, indent=2))
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
