from __future__ import annotations

import argparse
import asyncio
import json
import signal
import time
from dataclasses import asdict
from pathlib import Path

from cross_shard.consensus.votes import Vote, vote_from_dict
from cross_shard.contracts.amm import AMMState, swap_x_for_y
from cross_shard.core.block import Block, block_from_dict, make_block, verify_block
from cross_shard.core.config import all_nodes, load_config, shard_nodes
from cross_shard.core.genesis import ensure_genesis, validator_registry
from cross_shard.core.transaction import Transaction, verify_transaction
from cross_shard.crypto.certificates import QuorumCertificate
from cross_shard.crypto.keys import load_or_create_private_key, public_key_to_b64
from cross_shard.crypto.hashing import sha256_json
from cross_shard.mempool.mempool import Mempool
from cross_shard.protocols.ahl import make_ahl_block_proof
from cross_shard.protocols.haechi import beacon_order_crosslinks, crosslink_sort_key_for_tx, make_crosslink_from_receipt
from cross_shard.protocols.formal import (
    PROTECTED_PROTOCOLS,
    FrontierCertificate,
    FrontierStatement,
    TransactionCertificate,
    TxObservation,
    mempool_root_for_tx_ids,
    protocol_spec,
    validate_protocol_metadata,
)
from cross_shard.networking.client import websocket_send
from cross_shard.networking.server import NetworkServer

GENESIS_HASH = "GENESIS"


class ValidatorNode:
    """Independent validator node for the local blockchain network.

    The node is a separate OS process with its own WebSocket port, private key,
    mempool, persistent chain/state files, proposer loop, quorum voting, and
    genesis-bound validator identity.
    """

    def __init__(self, node_id: str, shard_id: int, host: str, port: int, config_path: str, data_dir: str):
        self.node_id = node_id
        self.shard_id = int(shard_id)
        self.host = host
        self.port = int(port)
        self.config_path = config_path
        self.cfg = load_config(config_path)
        self.data_dir = Path(data_dir)
        self.node_dir = self.data_dir / self.node_id
        self.node_dir.mkdir(parents=True, exist_ok=True)

        self.genesis = ensure_genesis(self.cfg, self.data_dir)
        self.chain_id = self.genesis["chain_id"]
        self.genesis_hash = self.genesis["genesis_hash"]
        self.validator_registry = validator_registry(self.genesis)
        self.validator_public_keys = {node_id: v.public_key for node_id, v in self.validator_registry.items()}
        self.validator_shards = {node_id: v.shard_id for node_id, v in self.validator_registry.items()}

        self.private_key = load_or_create_private_key(self.data_dir / "keys" / f"{self.node_id}.pem")
        self.public_key = public_key_to_b64(self.private_key.public_key())
        if self.node_id not in self.validator_registry:
            raise ValueError(f"node {self.node_id} is not in genesis validator set")
        if self.validator_registry[self.node_id].public_key != self.public_key:
            raise ValueError(f"local private key for {self.node_id} does not match genesis public key")

        self.nodes = all_nodes(self.cfg)
        self.node_by_id = {n["node_id"]: n for n in self.nodes}
        self.num_shards = max(1, len(self.cfg.get("shards", [])))
        self.shard_peer_cfgs = list(shard_nodes(self.cfg, self.shard_id))
        self.shard_peer_ids = [n["node_id"] for n in self.shard_peer_cfgs]
        self.consensus_cfg = self.cfg.get("consensus", {})
        self.protocol = str(self.cfg.get("protocol", self.cfg.get("benchmark", {}).get("protocol", "clof"))).lower()
        self.protocol_spec = protocol_spec(self.protocol)
        configured_quorum = int(self.consensus_cfg.get("quorum", max(1, (2 * int(self.consensus_cfg.get("f", 0))) + 1)))
        # Some benchmark topologies intentionally use 16 validators across 12
        # shards, so small shards cannot satisfy a global quorum=3. Cap the
        # local quorum at shard size to keep each shard live while preserving
        # quorum=3 on the 4-validator shards used by the security smoke tests.
        self.quorum = max(1, min(configured_quorum, len(self.shard_peer_cfgs)))
        if self.protocol == "clof":
            self.mempool_policy = "FRONTIER_TARGET_CLOSURE"
        elif self.protocol in PROTECTED_PROTOCOLS:
            self.mempool_policy = "FAIR_TIMESTAMP"
        else:
            self.mempool_policy = "ATTACKER_PRIORITY"
        self.block_max_txs = int(self.consensus_cfg.get("effective_block_max_txs", self.consensus_cfg.get("block_max_txs", 32)))
        self.block_interval = float(self.consensus_cfg.get("block_interval_ms", 500)) / 1000.0
        self.message_timeout = float(self.cfg.get("network", {}).get("message_timeout_ms", 2000)) / 1000.0
        overhead_cfg = self.cfg.get("benchmark", {}).get("protocol_overheads", {})
        # Bias-controlled default: no artificial protocol sleep is added unless
        # a generated config explicitly requests it.  Haechi/CLO-F latency should
        # come from the actual implemented protocol path, not from hidden knobs.
        self.haechi_ordering_cycle_ms = float(overhead_cfg.get("haechi_ordering_cycle_ms", 0.0))
        self.clof_frontier_vote_ms = float(overhead_cfg.get("clof_frontier_vote_ms", 0.0))

        self.mempool = Mempool()
        self.chain: list[Block] = []
        self.height = 0
        self.latest_hash = self.genesis_hash
        self.committed_tx_ids: set[str] = set()
        self.committed_txs: dict[str, dict] = {}
        self.amm_by_contract: dict[str, AMMState] = {}
        self.proposed_blocks: dict[str, Block] = {}
        self.tx_observations: dict[str, TxObservation] = {}
        # Cross-shard transactions first obtain a source-shard routing receipt
        # before the destination shard can execute them.  This is not an
        # artificial latency knob: the additional latency comes from the actual
        # source-shard quorum round trip and destination-shard relay in the
        # localnet protocol path.
        self.cross_route_receipts: dict[str, dict] = {}
        self.routed_tx_ids: set[str] = set()
        # Mixed intra/cross workloads should not let source-route blocks
        # continuously preempt local execution blocks.  The proposer alternates
        # between execution and source-route queues when both are available; if
        # the preferred queue is empty, it falls back to the other queue.  This
        # is a real scheduler policy, not an artificial delay knob.
        self._next_mixed_block_kind = "execution"
        self.logical_clock = 0
        self.lock = asyncio.Lock()
        self.stop_event = asyncio.Event()
        self.server: NetworkServer | None = None
        self.proposer_task: asyncio.Task | None = None
        self.started_at = time.time()
        self._load_chain()

    @property
    def chain_path(self) -> Path:
        return self.node_dir / "chain.jsonl"

    @property
    def state_path(self) -> Path:
        return self.node_dir / "state.json"

    def _save_state(self) -> None:
        state = {
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "node_id": self.node_id,
            "shard_id": self.shard_id,
            "height": self.height,
            "latest_hash": self.latest_hash,
            "committed_txs": len(self.committed_tx_ids),
            "source_routed_txs": len(self.routed_tx_ids),
            "contracts": {
                k: {"reserve_x": v.reserve_x, "reserve_y": v.reserve_y, "fee_bps": v.fee_bps}
                for k, v in sorted(self.amm_by_contract.items())
            },
        }
        self.state_path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")

    def _load_chain(self) -> None:
        if not self.chain_path.exists():
            return
        for line in self.chain_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            block = block_from_dict(json.loads(line))
            ok, reason = self._validate_replay_block(block)
            if not ok:
                raise ValueError(f"invalid persisted chain at height {block.height}: {reason}")
            self.chain.append(block)
            self.height = block.height
            self.latest_hash = block.block_id
            self._execute_block(block, persist=False)
        if self.chain:
            self._save_state()


    def _validate_replay_block(self, block: Block) -> tuple[bool, str]:
        expected_height = self.height + 1
        expected_previous = self.latest_hash
        if block.chain_id != self.chain_id:
            return False, "wrong chain id"
        if block.shard_id != self.shard_id:
            return False, "wrong shard"
        if block.height != expected_height:
            return False, f"unexpected height {block.height}, expected {expected_height}"
        if block.previous_hash != expected_previous:
            return False, "previous hash mismatch"
        leader = self._leader_for_height(self.shard_id, block.height)
        if block.proposer_id != leader["node_id"]:
            return False, "invalid proposer for height"
        if block.proposer_public_key != self.validator_public_keys.get(block.proposer_id):
            return False, "proposer key does not match genesis"
        if not verify_block(block, expected_chain_id=self.chain_id):
            return False, "invalid block signature or transaction signature"
        block_kind = (block.protocol_metadata or {}).get("block_kind", "execution")
        seen = set()
        for tx_dict in block.txs:
            tx = Transaction.from_dict(tx_dict)
            if tx.tx_id in seen:
                return False, "duplicate transaction"
            if block_kind == "cross_route_source":
                if tx.tx_id in self.routed_tx_ids:
                    return False, "duplicate source-routed transaction"
                if int(tx.sender_shard) != self.shard_id or (int(tx.contract_shard) == self.shard_id and self.protocol != "haechi"):
                    return False, "source-route block contains invalid source-processing transaction"
            else:
                if tx.tx_id in self.committed_tx_ids:
                    return False, "duplicate transaction"
                if int(tx.contract_shard) != self.shard_id:
                    return False, "transaction belongs to another contract shard"
            seen.add(tx.tx_id)
        ok, reason = self._validate_block_cross_receipts(block)
        if not ok:
            return False, reason
        ok, reason = self._validate_haechi_execution_prefix(block)
        if not ok:
            return False, reason
        ok, reason = validate_protocol_metadata(
            protocol=self.protocol,
            chain_id=self.chain_id,
            shard_id=self.shard_id,
            height=block.height,
            previous_hash=block.previous_hash,
            tx_ids=block.tx_ids,
            protocol_metadata=block.protocol_metadata,
            txs=block.txs,
            quorum=self.quorum,
            validator_public_keys=self.validator_public_keys,
            validator_shards=self.validator_shards,
        )
        if not ok:
            return False, reason
        return True, "ok"

    def _append_block_to_disk(self, block: Block) -> None:
        with self.chain_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(block), separators=(",", ":")) + "\n")

    def _leader_for_height(self, shard_id: int, height: int) -> dict:
        nodes = shard_nodes(self.cfg, int(shard_id))
        # Height starts at 1, so height 1 is proposed by the first validator.
        return nodes[(height - 1) % len(nodes)]

    def _leader_for_next_height(self, shard_id: int | None = None) -> dict:
        return self._leader_for_height(self.shard_id if shard_id is None else shard_id, self.height + 1)

    def _is_next_leader(self) -> bool:
        return self._leader_for_next_height()["node_id"] == self.node_id

    def _peer_targets(self, include_self: bool = False) -> list[dict]:
        return [n for n in self.shard_peer_cfgs if include_self or n["node_id"] != self.node_id]

    async def _send(self, peer: dict, msg: dict) -> dict:
        return await websocket_send(peer.get("host", "127.0.0.1"), int(peer["port"]), msg, timeout=self.message_timeout)

    async def _send_best_effort(self, peer: dict, msg: dict) -> dict:
        try:
            return await self._send(peer, msg)
        except Exception as exc:
            return {"ok": False, "node_id": peer.get("node_id"), "error": str(exc)}

    async def _fetch_block_from_peer(self, peer: dict, height: int) -> Block | None:
        resp = await self._send_best_effort(
            peer,
            {"msg_type": "GET_BLOCK", "sender_id": self.node_id, "payload": {"height": int(height)}},
        )
        if not isinstance(resp, dict) or not resp.get("ok") or not resp.get("block"):
            return None
        try:
            return block_from_dict(resp["block"])
        except Exception:
            return None

    async def _catch_up_to_height(self, target_height: int, preferred_peer_id: str | None = None) -> bool:
        """Synchronize missed blocks from shard peers.

        The localnet uses best-effort WebSocket COMMIT broadcasts.  Under heavy
        benchmark load on Windows a replica can miss a COMMIT; without a repair
        path it rejects every later proposal due to a previous-hash mismatch and
        the benchmark reports consensus=false.  This method fetches missing
        blocks by height from peers and replays normal block validation before
        appending them locally.
        """
        target_height = int(target_height)
        if target_height <= self.height:
            return True
        peers = self._peer_targets(include_self=False)
        if preferred_peer_id:
            peers.sort(key=lambda n: 0 if n.get("node_id") == preferred_peer_id else 1)
        while self.height < target_height:
            next_height = self.height + 1
            applied = False
            for peer in peers:
                block = await self._fetch_block_from_peer(peer, next_height)
                if block is None:
                    continue
                async with self.lock:
                    if self.height >= next_height:
                        applied = True
                        break
                    if self._commit_block_unlocked(block):
                        applied = True
                        break
            if not applied:
                return False
        return True

    def _shard_quorum(self, shard_id: int) -> int:
        nodes = list(shard_nodes(self.cfg, int(shard_id)))
        configured = int(self.consensus_cfg.get("quorum", max(1, (2 * int(self.consensus_cfg.get("f", 0))) + 1)))
        return max(1, min(configured, len(nodes)))

    def _cross_route_object_id(self, tx: Transaction) -> str:
        return sha256_json({
            "type": "cross_shard_route_receipt",
            "chain_id": self.chain_id,
            "tx_id": tx.tx_id,
            "sender_shard": int(tx.sender_shard),
            "contract_shard": int(tx.contract_shard),
            "contract": tx.contract,
            "method": tx.method,
        })

    def _make_cross_route_vote(self, tx: Transaction) -> Vote:
        return Vote(
            vote_type="ROUTE",
            chain_id=self.chain_id,
            shard_id=int(tx.sender_shard),
            height=0,
            block_id=self._cross_route_object_id(tx),
            voter_id=self.node_id,
            voter_public_key=self.public_key,
            timestamp=time.time(),
        ).sign(self.private_key)

    def _build_cross_route_receipt(self, tx: Transaction, votes: list[Vote]) -> dict | None:
        source_shard = int(tx.sender_shard)
        object_id = self._cross_route_object_id(tx)
        unique = {v.voter_id: v for v in votes}
        receipt_votes = list(unique.values())
        qc = QuorumCertificate(
            "ROUTE",
            self.chain_id,
            source_shard,
            0,
            object_id,
            receipt_votes,
            quorum=self._shard_quorum(source_shard),
            validator_public_keys=self.validator_public_keys,
            validator_shards=self.validator_shards,
        )
        if not qc.valid():
            return None
        return {
            "type": "cross_shard_route_receipt",
            "chain_id": self.chain_id,
            "tx_id": tx.tx_id,
            "source_shard": source_shard,
            "destination_shard": int(tx.contract_shard),
            "object_id": object_id,
            "quorum": self._shard_quorum(source_shard),
            "votes": [asdict(v) for v in receipt_votes],
            "created_unix_ns": time.time_ns(),
        }

    def _build_committed_cross_route_receipt(self, tx: Transaction, source_block: Block, votes: list[Vote]) -> dict | None:
        if int(tx.sender_shard) == int(tx.contract_shard) and self.protocol != "haechi":
            return None
        source_shard = int(tx.sender_shard)
        unique = {v.voter_id: v for v in votes}
        receipt_votes = list(unique.values())
        qc = QuorumCertificate(
            "COMMIT",
            self.chain_id,
            source_shard,
            int(source_block.height),
            source_block.block_id,
            receipt_votes,
            quorum=self._shard_quorum(source_shard),
            validator_public_keys=self.validator_public_keys,
            validator_shards=self.validator_shards,
        )
        if not qc.valid():
            return None
        # Keep the receipt compact.  Earlier versions embedded the full
        # source block in every receipt.  With TX certificates/frontier metadata
        # that made destination execution blocks exceed the default WebSocket
        # frame limit, so cross transactions were routed by the source shard but
        # could not reliably be proposed/committed on the destination shard.
        #
        # A receipt only needs to let the destination verify: (1) the source
        # shard committed a route-source block, (2) the tx id was included in
        # that route-source block, and (3) a source-shard commit quorum signed
        # that block id.  The COMMIT QC below is still the real protocol cost;
        # this just avoids duplicating heavy certificate metadata per tx.
        return {
            "type": "cross_shard_commit_receipt",
            "chain_id": self.chain_id,
            "tx_id": tx.tx_id,
            "source_shard": source_shard,
            "destination_shard": int(tx.contract_shard),
            "source_block_id": source_block.block_id,
            "source_height": int(source_block.height),
            "source_block_kind": (source_block.protocol_metadata or {}).get("block_kind", "execution"),
            "source_block_timestamp_ns": int(float(source_block.timestamp) * 1_000_000_000),
            "source_tx_ids": list(source_block.tx_ids),
            # Destination shards use this to enforce Haechi's safe-prefix
            # execution rule without blocking on unrelated transactions whose
            # contract shard is different.  This keeps the receipt compact while
            # carrying enough information to prevent receipt-arrival order from
            # overtaking the committed source processing order across blocks.
            "source_tx_destinations": [int(Transaction.from_dict(t).contract_shard) for t in source_block.txs],
            "source_tx_index": list(source_block.tx_ids).index(tx.tx_id) if tx.tx_id in set(source_block.tx_ids) else -1,
            "source_tx_count": len(source_block.tx_ids),
            "quorum": self._shard_quorum(source_shard),
            "votes": [asdict(v) for v in receipt_votes],
            "created_unix_ns": time.time_ns(),
        }

    def _validate_cross_route_receipt(self, tx: Transaction, receipt: dict | None) -> tuple[bool, str]:
        if int(tx.sender_shard) == int(tx.contract_shard) and self.protocol != "haechi":
            return True, "intra-shard tx does not require route receipt"
        if not isinstance(receipt, dict):
            return False, "missing cross-shard route receipt"
        if receipt.get("chain_id") != self.chain_id:
            return False, "route receipt chain mismatch"
        if receipt.get("tx_id") != tx.tx_id:
            return False, "route receipt tx mismatch"
        if int(receipt.get("source_shard", -1)) != int(tx.sender_shard):
            return False, "route receipt source mismatch"
        if int(receipt.get("destination_shard", -1)) != int(tx.contract_shard):
            return False, "route receipt destination mismatch"

        # Preferred production-like receipt: the source shard actually committed
        # a route-source block for this transaction, and the destination shard
        # verifies the source block plus its commit QC before accepting execution.
        if receipt.get("type") == "cross_shard_commit_receipt":
            if receipt.get("source_block_kind") != "cross_route_source":
                return False, "source block is not a route-source block"
            source_height = int(receipt.get("source_height", 0))
            source_block_id = receipt.get("source_block_id")
            if not source_block_id:
                return False, "missing source block id"
            source_tx_ids = set(receipt.get("source_tx_ids") or [])
            if tx.tx_id not in source_tx_ids:
                return False, "source route block does not include tx"
            try:
                votes = [vote_from_dict(v) for v in receipt.get("votes", [])]
            except Exception as exc:
                return False, f"bad route receipt vote: {exc}"
            qc = QuorumCertificate(
                "COMMIT",
                self.chain_id,
                int(tx.sender_shard),
                source_height,
                str(source_block_id),
                votes,
                quorum=self._shard_quorum(int(tx.sender_shard)),
                validator_public_keys=self.validator_public_keys,
                validator_shards=self.validator_shards,
            )
            if not qc.valid():
                return False, "invalid source route block commit quorum"
            return True, "ok"

        # Backward-compatible precommit route vote receipt.  Kept only so old
        # debug runs can still be inspected; new source paths create commit
        # receipts after a real source-shard block.
        if receipt.get("type") == "cross_shard_route_receipt":
            object_id = self._cross_route_object_id(tx)
            if receipt.get("object_id") != object_id:
                return False, "route receipt object mismatch"
            try:
                votes = [vote_from_dict(v) for v in receipt.get("votes", [])]
            except Exception as exc:
                return False, f"bad route receipt vote: {exc}"
            qc = QuorumCertificate(
                "ROUTE",
                self.chain_id,
                int(tx.sender_shard),
                0,
                object_id,
                votes,
                quorum=self._shard_quorum(int(tx.sender_shard)),
                validator_public_keys=self.validator_public_keys,
                validator_shards=self.validator_shards,
            )
            if not qc.valid():
                return False, "invalid cross-shard route quorum"
            return True, "ok"
        return False, "wrong route receipt type"

    async def _gossip_tx(self, tx: Transaction, cross_route_receipt: dict | None = None) -> None:
        payload = {"tx": tx.to_dict()}
        if cross_route_receipt is not None:
            payload["cross_shard_receipt"] = cross_route_receipt
        msg = {"msg_type": "TX_GOSSIP", "sender_id": self.node_id, "payload": payload}
        await asyncio.gather(*(self._send_best_effort(peer, msg) for peer in self._peer_targets()), return_exceptions=True)

    async def _route_to_sender_shard(self, tx: Transaction) -> dict:
        source_nodes = shard_nodes(self.cfg, int(tx.sender_shard))
        last_error = None
        for peer in source_nodes:
            try:
                return await self._send(peer, {"msg_type": "TX_SUBMIT", "sender_id": self.node_id, "payload": {"tx": tx.to_dict()}})
            except Exception as exc:
                last_error = str(exc)
        return {"ok": False, "error": last_error or "no source shard peer reachable"}

    async def _gather_cross_route_receipt(self, tx: Transaction) -> dict | None:
        if int(tx.sender_shard) == int(tx.contract_shard):
            return None
        if int(tx.sender_shard) != self.shard_id:
            return None
        votes = [self._make_cross_route_vote(tx)]
        msg = {"msg_type": "SIGN_CROSS_ROUTE", "sender_id": self.node_id, "payload": {"tx": tx.to_dict()}}
        source_peers = [n for n in shard_nodes(self.cfg, int(tx.sender_shard)) if n["node_id"] != self.node_id]
        responses = await asyncio.gather(*(self._send_best_effort(peer, msg) for peer in source_peers), return_exceptions=True)
        for resp in responses:
            if isinstance(resp, dict) and resp.get("ok") and resp.get("vote"):
                try:
                    votes.append(vote_from_dict(resp["vote"]))
                except Exception:
                    pass
        return self._build_cross_route_receipt(tx, votes)

    async def _route_to_contract_shard(self, tx: Transaction, cross_route_receipt: dict | None = None) -> dict:
        target_nodes = shard_nodes(self.cfg, int(tx.contract_shard))
        # Send to the first reachable validator in the destination shard. That
        # validator verifies the source-shard route receipt before gossiping the
        # transaction to the destination shard replicas.
        payload = {"tx": tx.to_dict()}
        if cross_route_receipt is not None:
            payload["cross_shard_receipt"] = cross_route_receipt
        last_error = None
        for peer in target_nodes:
            try:
                return await self._send(peer, {"msg_type": "TX_ROUTE", "sender_id": self.node_id, "payload": payload})
            except Exception as exc:
                last_error = str(exc)
        return {"ok": False, "error": last_error or "no destination shard peer reachable"}

    def _validate_candidate_block(self, block: Block) -> tuple[bool, str]:
        if block.chain_id != self.chain_id:
            return False, "wrong chain id"
        if block.shard_id != self.shard_id:
            return False, "wrong shard"
        if block.height != self.height + 1:
            return False, f"unexpected height {block.height}, local next height is {self.height + 1}"
        if block.previous_hash != self.latest_hash:
            return False, "previous hash mismatch"
        leader = self._leader_for_height(self.shard_id, block.height)
        if block.proposer_id != leader["node_id"]:
            return False, "invalid proposer for height"
        if block.proposer_public_key != self.validator_public_keys.get(block.proposer_id):
            return False, "proposer key does not match genesis"
        if not verify_block(block, expected_chain_id=self.chain_id):
            return False, "invalid block signature or transaction signature"
        block_kind = (block.protocol_metadata or {}).get("block_kind", "execution")
        seen = set()
        for tx_dict in block.txs:
            tx = Transaction.from_dict(tx_dict)
            if tx.tx_id in seen:
                return False, "duplicate transaction"
            if block_kind == "cross_route_source":
                if tx.tx_id in self.routed_tx_ids:
                    return False, "duplicate source-routed transaction"
                if int(tx.sender_shard) != self.shard_id or (int(tx.contract_shard) == self.shard_id and self.protocol != "haechi"):
                    return False, "source-route block contains invalid source-processing transaction"
            else:
                if tx.tx_id in self.committed_tx_ids:
                    return False, "duplicate transaction"
                if int(tx.contract_shard) != self.shard_id:
                    return False, "transaction belongs to another contract shard"
            seen.add(tx.tx_id)
        ok, reason = self._validate_block_cross_receipts(block)
        if not ok:
            return False, reason
        ok, reason = self._validate_haechi_execution_prefix(block)
        if not ok:
            return False, reason
        ok, reason = validate_protocol_metadata(
            protocol=self.protocol,
            chain_id=self.chain_id,
            shard_id=self.shard_id,
            height=block.height,
            previous_hash=block.previous_hash,
            tx_ids=block.tx_ids,
            protocol_metadata=block.protocol_metadata,
            txs=block.txs,
            quorum=self.quorum,
            validator_public_keys=self.validator_public_keys,
            validator_shards=self.validator_shards,
        )
        if not ok:
            return False, reason
        return True, "ok"

    def _validate_block_cross_receipts(self, block: Block) -> tuple[bool, str]:
        meta = block.protocol_metadata or {}
        block_kind = meta.get("block_kind", "execution")
        if block_kind == "cross_route_source":
            for tx_dict in block.txs:
                tx = Transaction.from_dict(tx_dict)
                if int(tx.sender_shard) != self.shard_id or (int(tx.contract_shard) == self.shard_id and self.protocol != "haechi"):
                    return False, f"invalid source processing tx for {tx.tx_id}"
            return True, "ok"
        receipts = meta.get("cross_shard_receipts") or {}
        for tx_dict in block.txs:
            tx = Transaction.from_dict(tx_dict)
            is_cross = int(tx.sender_shard) != int(tx.contract_shard) or self.protocol == "haechi"
            if not is_cross:
                continue
            receipt = receipts.get(tx.tx_id)
            ok, reason = self._validate_cross_route_receipt(tx, receipt)
            if not ok:
                return False, f"invalid cross-shard route receipt for {tx.tx_id}: {reason}"
        return True, "ok"

    def _make_vote(self, block: Block) -> Vote:
        return Vote(
            vote_type="COMMIT",
            chain_id=self.chain_id,
            shard_id=self.shard_id,
            height=block.height,
            block_id=block.block_id,
            voter_id=self.node_id,
            voter_public_key=self.public_key,
            timestamp=time.time(),
        ).sign(self.private_key)

    def _qc_valid(self, block: Block, votes: list[Vote]) -> bool:
        return QuorumCertificate(
            "COMMIT",
            self.chain_id,
            self.shard_id,
            block.height,
            block.block_id,
            votes,
            quorum=self.quorum,
            validator_public_keys=self.validator_public_keys,
            validator_shards=self.validator_shards,
        ).valid()

    def _execute_block(self, block: Block, persist: bool = True) -> None:
        block_kind = (block.protocol_metadata or {}).get("block_kind", "execution")
        if block_kind == "cross_route_source":
            for tx_dict in block.txs:
                tx = Transaction.from_dict(tx_dict)
                self.routed_tx_ids.add(tx.tx_id)
            self.mempool.remove_many(block.tx_ids)
            if persist:
                self._append_block_to_disk(block)
                self._save_state()
            return

        commit_time = time.time()
        for tx_dict in block.txs:
            tx = Transaction.from_dict(tx_dict)
            if tx.tx_id in self.committed_tx_ids:
                continue
            if tx.contract not in self.amm_by_contract:
                self.amm_by_contract[tx.contract] = AMMState()
            output = None
            if tx.method == "swap_x_for_y":
                output = swap_x_for_y(self.amm_by_contract[tx.contract], int(tx.payload.get("amount_in", 0)))
            self.committed_tx_ids.add(tx.tx_id)
            self.committed_txs[tx.tx_id] = {
                "tx_id": tx.tx_id,
                "sender": tx.sender,
                "contract": tx.contract,
                "method": tx.method,
                "sender_shard": tx.sender_shard,
                "contract_shard": tx.contract_shard,
                "submitted_timestamp": tx.timestamp,
                "commit_timestamp": commit_time,
                "latency_seconds": max(0.0, commit_time - float(tx.timestamp)),
                "output": output,
                "block_height": block.height,
                "block_id": block.block_id,
            }
        self.mempool.remove_many(block.tx_ids)
        if persist:
            self._append_block_to_disk(block)
            self._save_state()

    def _commit_block_unlocked(self, block: Block) -> bool:
        if block.height <= self.height and block.block_id == self.latest_hash:
            return True
        ok, _ = self._validate_candidate_block(block)
        if not ok:
            return False
        self.chain.append(block)
        self.height = block.height
        self.latest_hash = block.block_id
        self._execute_block(block, persist=True)
        return True

    async def _proposer_loop(self) -> None:
        await asyncio.sleep(self.block_interval)
        while not self.stop_event.is_set():
            await asyncio.sleep(self.block_interval)
            try:
                await self._try_propose_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                print(f"[{self.node_id}] proposer error: {exc}", flush=True)

    def _make_tx_observation(self, tx: Transaction, source: str = "local") -> TxObservation:
        self.logical_clock += 1
        return TxObservation(
            chain_id=self.chain_id,
            shard_id=self.shard_id,
            tx_id=tx.tx_id,
            observer_id=self.node_id,
            observer_public_key=self.public_key,
            observed_unix_ns=time.time_ns(),
            logical_clock=self.logical_clock,
            source=source,
        ).sign(self.private_key)

    def _ensure_tx_observation_unlocked(self, tx: Transaction, source: str = "local") -> TxObservation:
        obs = self.tx_observations.get(tx.tx_id)
        if obs is not None:
            return obs
        obs = self._make_tx_observation(tx, source=source)
        self.tx_observations[tx.tx_id] = obs
        return obs

    async def _gather_tx_certificate(self, tx: Transaction) -> TransactionCertificate | None:
        observations: list[TxObservation] = []
        async with self.lock:
            observations.append(self._ensure_tx_observation_unlocked(tx, source="proposer"))
        witness_payload = {"tx": tx.to_dict()}
        if int(tx.sender_shard) != int(tx.contract_shard):
            receipt = self.cross_route_receipts.get(tx.tx_id)
            if receipt is not None:
                witness_payload["cross_shard_receipt"] = receipt
        msg = {"msg_type": "GET_TX_WITNESS", "sender_id": self.node_id, "payload": witness_payload}
        responses = await asyncio.gather(*(self._send_best_effort(peer, msg) for peer in self._peer_targets()), return_exceptions=True)
        for resp in responses:
            if isinstance(resp, dict) and resp.get("ok") and resp.get("observation"):
                try:
                    observations.append(TxObservation.from_dict(resp["observation"]))
                except Exception:
                    pass
        unique = {o.observer_id: o for o in observations}
        cert = TransactionCertificate(
            chain_id=self.chain_id,
            shard_id=self.shard_id,
            tx_id=tx.tx_id,
            observations=list(unique.values()),
            quorum=self.quorum,
            validator_public_keys=self.validator_public_keys,
            validator_shards=self.validator_shards,
        )
        return cert if cert.valid() else None

    def _make_frontier_vote(self, statement: FrontierStatement) -> Vote:
        return Vote(
            vote_type="FRONTIER",
            chain_id=self.chain_id,
            shard_id=self.shard_id,
            height=statement.height,
            block_id=statement.object_id(),
            voter_id=self.node_id,
            voter_public_key=self.public_key,
            timestamp=time.time(),
        ).sign(self.private_key)

    async def _gather_frontier_certificate(
        self,
        statement: FrontierStatement,
    ) -> FrontierCertificate | None:
        votes = [self._make_frontier_vote(statement)]
        msg = {"msg_type": "SIGN_FRONTIER", "sender_id": self.node_id, "payload": {"statement": statement.to_dict()}}
        responses = await asyncio.gather(*(self._send_best_effort(peer, msg) for peer in self._peer_targets()), return_exceptions=True)
        for resp in responses:
            if isinstance(resp, dict) and resp.get("ok") and resp.get("vote"):
                try:
                    votes.append(vote_from_dict(resp["vote"]))
                except Exception:
                    pass
        unique = {v.voter_id: v for v in votes}
        cert = FrontierCertificate(
            statement=statement,
            votes=list(unique.values()),
            quorum=self.quorum,
            validator_public_keys=self.validator_public_keys,
            validator_shards=self.validator_shards,
        )
        return cert if cert.valid() else None

    async def _build_protocol_metadata(
        self,
        txs: list[Transaction],
        next_height: int,
        previous_hash: str,
        block_kind: str = "execution",
    ) -> tuple[list[Transaction], dict] | tuple[None, None]:
        spec = self.protocol_spec
        meta = {
            "protocol": spec.name,
            "ordering_rule": spec.ordering_rule,
            "tx_certificate_required": spec.tx_certificate_required,
            "frontier_certificate_required": spec.frontier_certificate_required,
            "finality_phases": list(spec.finality_phases),
            "block_kind": block_kind,
        }
        cross_receipts = {}
        if block_kind != "cross_route_source":
            for tx in txs:
                if int(tx.sender_shard) != int(tx.contract_shard) or spec.name == "haechi":
                    receipt = self.cross_route_receipts.get(tx.tx_id)
                    if receipt is None:
                        return None, None
                    ok, _reason = self._validate_cross_route_receipt(tx, receipt)
                    if not ok:
                        return None, None
                    cross_receipts[tx.tx_id] = receipt
        meta["cross_shard_receipts"] = cross_receipts
        meta["cross_shard_receipt_count"] = len(cross_receipts)

        if not spec.tx_certificate_required:
            meta["tx_certificates"] = {}
            meta["frontier_certificate"] = None
            if spec.name == "ahl":
                meta["ahl_attested_consensus"] = make_ahl_block_proof(
                    private_key=self.private_key,
                    chain_id=self.chain_id,
                    shard_id=self.shard_id,
                    node_id=self.node_id,
                    public_key=self.public_key,
                    height=next_height,
                    block_digest=sha256_json({
                        "height": next_height,
                        "previous_hash": previous_hash,
                        "block_kind": block_kind,
                        "tx_ids": [tx.tx_id for tx in txs],
                    }),
                )
                meta["cross_shard_protocol"] = {
                    "model": "AHL_2PC_2PL_BASELINE",
                    "fair_finalization": False,
                    "description": "source shard processing + relay receipt + contract shard execution",
                }
            return txs, meta

        certs: dict[str, TransactionCertificate] = {}
        for tx in txs:
            cert = await self._gather_tx_certificate(tx)
            if cert is None:
                return None, None
            certs[tx.tx_id] = cert
        if spec.name == "haechi" and block_kind != "cross_route_source":
            # Haechi POEC: execution follows the beacon-chain order over
            # CrossLinks, not local receipt-arrival order and not destination
            # observation timestamps.
            crosslinks = [make_crosslink_from_receipt(cross_receipts[tx.tx_id]) for tx in txs if tx.tx_id in cross_receipts]
            _ordered_cls, beacon_meta = beacon_order_crosslinks(crosslinks, self.num_shards)
            ordered_txs = sorted(txs, key=lambda tx: crosslink_sort_key_for_tx(tx.tx_id, cross_receipts[tx.tx_id]))
        elif self.protocol in PROTECTED_PROTOCOLS:
            def _protected_order_key(tx: Transaction):
                cert = certs[tx.tx_id]
                receipt = cross_receipts.get(tx.tx_id)
                if isinstance(receipt, dict) and receipt.get("source_block_kind") == "cross_route_source":
                    source_ids = list(receipt.get("source_tx_ids") or [])
                    source_idx = receipt.get("source_tx_index")
                    if source_idx is None:
                        try:
                            source_idx = source_ids.index(tx.tx_id)
                        except ValueError:
                            source_idx = len(source_ids)
                    source_ts = int(receipt.get("source_block_timestamp_ns") or cert.fair_timestamp_ns)
                    return (source_ts, int(receipt.get("source_shard", tx.sender_shard)), int(receipt.get("source_height", 0)), int(source_idx), cert.fair_timestamp_ns, cert.fair_clock, tx.tx_id)
                return (cert.fair_timestamp_ns, int(tx.contract_shard), 0, 0, cert.fair_timestamp_ns, cert.fair_clock, tx.tx_id)
            ordered_txs = sorted(txs, key=_protected_order_key)
        else:
            ordered_txs = list(txs)
        ordered_ids = [tx.tx_id for tx in ordered_txs]
        meta["tx_certificates"] = {tx_id: certs[tx_id].to_dict() for tx_id in ordered_ids}
        meta["frontier_certificate"] = None
        meta["protocol_timing"] = {
            "model": spec.ordering_rule,
            "certificate_count": len(ordered_ids),
            "protocol_started_unix_ns": time.time_ns(),
        }

        if spec.name == "haechi":
            cycle = max(0.0, self.haechi_ordering_cycle_ms) / 1000.0
            if cycle:
                await asyncio.sleep(cycle)
            if block_kind == "cross_route_source":
                meta["haechi_crosslink"] = {
                    "model": "PROCESS_PHASE_CROSSLINK_SOURCE",
                    "blockTS_pending": True,
                    "Ltx": ordered_ids,
                    "shard_id": self.shard_id,
                    "height": next_height,
                }
                meta["haechi_global_order"] = {
                    "model": "PROCESS_ONLY_NOT_EXECUTION",
                    "ordered_tx_ids": ordered_ids,
                    "ordered_certificate_ids": [certs[tx_id].certificate_id() for tx_id in ordered_ids],
                }
            else:
                crosslinks = [make_crosslink_from_receipt(cross_receipts[tx_id]) for tx_id in ordered_ids if tx_id in cross_receipts]
                _ordered_cls, beacon_meta = beacon_order_crosslinks(crosslinks, self.num_shards)
                meta["haechi_global_order"] = {
                    **beacon_meta,
                    "ordered_tx_ids": ordered_ids,
                    "ordered_certificate_ids": [certs[tx_id].certificate_id() for tx_id in ordered_ids],
                    "crosslinks": [make_crosslink_from_receipt(cross_receipts[tx_id]).to_dict() for tx_id in ordered_ids],
                    "ccls": {str(self.shard_id): ordered_ids},
                    "ordering_cycle_ms": self.haechi_ordering_cycle_ms,
                }
            meta["protocol_timing"]["haechi_ordering_finished_unix_ns"] = time.time_ns()

        if spec.frontier_certificate_required:
            statement = FrontierStatement(
                chain_id=self.chain_id,
                protocol=spec.name,
                shard_id=self.shard_id,
                height=next_height,
                previous_hash=previous_hash,
                tx_ids=ordered_ids,
                tx_certificate_ids=[certs[tx_id].certificate_id() for tx_id in ordered_ids],
                certified_frontier_ns=max((certs[tx_id].fair_timestamp_ns for tx_id in ordered_ids), default=0),
                mempool_root=mempool_root_for_tx_ids(ordered_ids),
                target_ids=sorted({
                    str((tx.payload or {}).get("target_id"))
                    for tx in ordered_txs
                    if (tx.payload or {}).get("target_id")
                }),
            )
            if self.clof_frontier_vote_ms > 0:
                await asyncio.sleep(self.clof_frontier_vote_ms / 1000.0)
            frontier = await self._gather_frontier_certificate(statement)
            if frontier is None:
                return None, None
            meta["frontier_certificate"] = frontier.to_dict()
            meta["protocol_timing"]["frontier_finished_unix_ns"] = time.time_ns()
        meta["protocol_timing"]["protocol_finished_unix_ns"] = time.time_ns()
        return ordered_txs, meta

    def _requeue_txs_unlocked(self, txs: list[Transaction], source: str) -> None:
        for tx in txs:
            if tx.tx_id not in self.committed_tx_ids:
                self.mempool.add(tx, arrival_time=time.monotonic(), source=source)

    async def _relay_committed_cross_routes(self, block: Block, votes: list[Vote]) -> None:
        if (block.protocol_metadata or {}).get("block_kind") != "cross_route_source":
            return
        tasks = []
        for tx_dict in block.txs:
            tx = Transaction.from_dict(tx_dict)
            receipt = self._build_committed_cross_route_receipt(tx, block, votes)
            if receipt is None:
                continue
            tasks.append(asyncio.create_task(self._route_to_contract_shard(tx, receipt)))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def _is_source_route_tx(self, tx: Transaction) -> bool:
        if int(tx.sender_shard) != self.shard_id:
            return False
        if tx.tx_id in self.routed_tx_ids:
            return False
        if self.protocol == "haechi":
            # Haechi processing phase handles every OSC tx first, including
            # sender==contract transactions, and emits a CrossLink.
            return tx.tx_id not in self.cross_route_receipts
        return int(tx.contract_shard) != self.shard_id

    def _is_execution_tx(self, tx: Transaction) -> bool:
        if int(tx.contract_shard) != self.shard_id:
            return False
        if self.protocol == "haechi":
            return tx.tx_id in self.cross_route_receipts
        return True

    def _haechi_same_destination_prefix_ids(self, tx: Transaction, receipt: dict) -> list[str]:
        """Return earlier same-destination tx ids from the committed source block.

        Haechi's ordering phase creates a globally fair order from processing
        CrossLinks.  A destination shard must therefore execute a safe prefix of
        each source block for its own contract shard; otherwise a later receipt
        that arrives first can be executed in an earlier destination block and
        recreate the front-running window that Haechi is meant to close.
        """
        source_ids = list(receipt.get("source_tx_ids") or [])
        try:
            source_idx = int(receipt.get("source_tx_index"))
        except Exception:
            try:
                source_idx = source_ids.index(tx.tx_id)
            except ValueError:
                source_idx = len(source_ids)
        source_idx = max(0, min(source_idx, len(source_ids)))
        destinations = receipt.get("source_tx_destinations")
        prefix = source_ids[:source_idx]
        if isinstance(destinations, list) and len(destinations) == len(source_ids):
            filtered = []
            for prev_id, dest in zip(prefix, destinations[:source_idx]):
                try:
                    if int(dest) == self.shard_id:
                        filtered.append(prev_id)
                except Exception:
                    # If the destination metadata is malformed, fall back to
                    # conservative prefix enforcement; receipt validation will
                    # still catch hard mismatches for the current tx.
                    filtered.append(prev_id)
            return filtered
        # Backward-compatible conservative fallback for receipts produced by
        # older logs: enforce the full source-block prefix.
        return prefix

    def _haechi_prefix_ready_unlocked(self, tx: Transaction, chosen_ids: set[str]) -> bool:
        receipt = self.cross_route_receipts.get(tx.tx_id)
        if not isinstance(receipt, dict):
            return False
        for prev_id in self._haechi_same_destination_prefix_ids(tx, receipt):
            if prev_id in self.committed_tx_ids or prev_id in chosen_ids:
                continue
            # The earlier same-destination source tx must be locally available
            # to execute in this block before a later tx from the same source
            # block is allowed to pass.  Holding back here is the protocol-level
            # version of Haechi's safe-prefix ordering rule.
            return False
        return True

    def _select_haechi_execution_batch_unlocked(self) -> list[Transaction]:
        items = [tx for tx in self.mempool._tx.values() if self._is_execution_tx(tx)]
        if not items:
            return []
        def _key(tx: Transaction):
            receipt = self.cross_route_receipts.get(tx.tx_id)
            if isinstance(receipt, dict):
                return crosslink_sort_key_for_tx(tx.tx_id, receipt)
            arrival = self.mempool.arrival.get(tx.tx_id, (0, ""))[0]
            return (2**63 - 1, int(tx.sender_shard), 0, 0, str(arrival), tx.tx_id)
        items.sort(key=_key)
        chosen: list[Transaction] = []
        chosen_ids: set[str] = set()
        # Single pass over globally ordered available receipts.  Later txs whose
        # source-block prefix is incomplete are held for a later block; other
        # independent source blocks can still make progress.
        for tx in items:
            if len(chosen) >= self.block_max_txs:
                break
            if not self._haechi_prefix_ready_unlocked(tx, chosen_ids):
                continue
            chosen.append(tx)
            chosen_ids.add(tx.tx_id)
        if chosen:
            self.mempool.remove_many([tx.tx_id for tx in chosen])
        return chosen

    def _validate_haechi_execution_prefix(self, block: Block) -> tuple[bool, str]:
        if self.protocol != "haechi":
            return True, "ok"
        meta = block.protocol_metadata or {}
        if meta.get("block_kind", "execution") == "cross_route_source":
            return True, "ok"
        receipts = meta.get("cross_shard_receipts") or {}
        seen: set[str] = set()
        for tx_dict in block.txs:
            tx = Transaction.from_dict(tx_dict)
            receipt = receipts.get(tx.tx_id)
            if not isinstance(receipt, dict):
                return False, f"missing Haechi receipt for prefix validation: {tx.tx_id}"
            for prev_id in self._haechi_same_destination_prefix_ids(tx, receipt):
                if prev_id in self.committed_tx_ids or prev_id in seen:
                    continue
                return False, f"Haechi execution skips source-prefix tx {prev_id} before {tx.tx_id}"
            seen.add(tx.tx_id)
        return True, "ok"

    def _select_fair_mixed_batch_unlocked(self) -> tuple[list[Transaction], str] | tuple[None, None]:
        """Select one block role without starving the other role.

        A cross-shard tx must first be committed in a source-route block and
        then relayed to the contract shard for execution.  Earlier versions
        selected a mixed mempool batch and prioritized route txs, requeueing
        execution txs. Under adversarial mixed workloads that could repeatedly
        push intra-shard execution behind route blocks and invert the expected
        intra/cross latency relationship.

        The scheduler now uses deterministic round-robin between execution and
        source-route blocks.  It still falls back when one queue is empty and it
        preserves the configured mempool ordering policy inside each queue.
        """
        preferred = self._next_mixed_block_kind
        candidates = (
            ("execution", self._is_execution_tx),
            ("cross_route_source", self._is_source_route_tx),
        )
        if preferred == "cross_route_source":
            candidates = tuple(reversed(candidates))

        for block_kind, predicate in candidates:
            if self.protocol == "haechi" and block_kind == "execution":
                txs = self._select_haechi_execution_batch_unlocked()
            else:
                txs = self.mempool.select_batch_filtered(
                    self.block_max_txs,
                    policy=self.mempool_policy,
                    predicate=predicate,
                )
            if txs:
                self._next_mixed_block_kind = "cross_route_source" if block_kind == "execution" else "execution"
                return txs, block_kind
        return None, None

    async def _try_propose_once(self) -> None:
        async with self.lock:
            if not self._is_next_leader():
                return
            txs, block_kind = self._select_fair_mixed_batch_unlocked()
            if not txs or not block_kind:
                return
            next_height = self.height + 1
            previous_hash = self.latest_hash

        ordered_txs, protocol_metadata = await self._build_protocol_metadata(txs, next_height, previous_hash, block_kind=block_kind)
        if ordered_txs is None or protocol_metadata is None:
            async with self.lock:
                self._requeue_txs_unlocked(txs, source="certificate_retry")
            return

        async with self.lock:
            if self.height + 1 != next_height or self.latest_hash != previous_hash:
                self._requeue_txs_unlocked(txs, source="stale_proposal_retry")
                return
            block = make_block(
                self.private_key,
                self.node_id,
                self.public_key,
                self.shard_id,
                next_height,
                previous_hash,
                ordered_txs,
                time.time(),
                chain_id=self.chain_id,
                protocol_metadata=protocol_metadata,
            )
            own_vote = self._make_vote(block)
            self.proposed_blocks[block.block_id] = block

        proposal = {"msg_type": "PROPOSE_BLOCK", "sender_id": self.node_id, "payload": {"block": asdict(block)}}
        responses = await asyncio.gather(*(self._send_best_effort(peer, proposal) for peer in self._peer_targets()), return_exceptions=True)
        votes = [own_vote]
        for resp in responses:
            if isinstance(resp, dict) and resp.get("ok") and resp.get("vote"):
                try:
                    votes.append(vote_from_dict(resp["vote"]))
                except Exception:
                    pass
        unique = {v.voter_id: v for v in votes}
        votes = list(unique.values())
        if not self._qc_valid(block, votes):
            async with self.lock:
                self._requeue_txs_unlocked(ordered_txs, source="proposal_retry")
            return

        async with self.lock:
            committed = self._commit_block_unlocked(block)
        if committed:
            commit_msg = {
                "msg_type": "COMMIT_BLOCK",
                "sender_id": self.node_id,
                "payload": {"block": asdict(block), "votes": [asdict(v) for v in votes]},
            }
            await asyncio.gather(*(self._send_best_effort(peer, commit_msg) for peer in self._peer_targets()), return_exceptions=True)
            await asyncio.sleep(0.02)
            await asyncio.gather(*(self._send_best_effort(peer, commit_msg) for peer in self._peer_targets()), return_exceptions=True)
            await self._relay_committed_cross_routes(block, votes)

    async def handle(self, msg: dict) -> dict:
        msg_type = msg.get("msg_type") or msg.get("type")
        if msg_type == "PING":
            return {"msg_type": "PONG", "sender_id": self.node_id, "ok": True, "height": self.height}
        if msg_type in {"TX_SUBMIT", "TX_GOSSIP", "TX_ROUTE"}:
            return await self._handle_tx_message(msg_type, msg)
        if msg_type == "PROPOSE_BLOCK":
            return await self._handle_propose(msg)
        if msg_type == "COMMIT_BLOCK":
            return await self._handle_commit(msg)
        if msg_type == "SIGN_CROSS_ROUTE":
            return await self._handle_sign_cross_route(msg)
        if msg_type == "GET_TX_WITNESS":
            return await self._handle_get_tx_witness(msg)
        if msg_type == "SIGN_FRONTIER":
            return await self._handle_sign_frontier(msg)
        if msg_type == "SYNC_SHARD":
            target_height = int(msg.get("payload", {}).get("target_height", self.height))
            preferred = msg.get("payload", {}).get("preferred_peer_id") or msg.get("sender_id")
            ok = await self._catch_up_to_height(target_height, preferred_peer_id=preferred)
            return {"msg_type": "SYNC_ACK", "ok": ok, "node_id": self.node_id, "height": self.height, "latest_hash": self.latest_hash}
        if msg_type == "GET_STATUS":
            return self._status()
        if msg_type == "GET_METRICS":
            return self._status()
        if msg_type == "GET_GENESIS":
            return {"msg_type": "GENESIS", "ok": True, "node_id": self.node_id, "genesis": self.genesis}
        if msg_type == "GET_VALIDATORS":
            return {"msg_type": "VALIDATORS", "ok": True, "node_id": self.node_id, "validators": list(self.genesis.get("validators", []))}
        if msg_type == "GET_TX":
            tx_id = msg.get("payload", {}).get("tx_id")
            return {"msg_type": "TX", "ok": tx_id in self.committed_txs, "node_id": self.node_id, "tx": self.committed_txs.get(tx_id)}
        if msg_type == "GET_BLOCK":
            height = msg.get("payload", {}).get("height")
            block_id = msg.get("payload", {}).get("block_id")
            block = None
            for b in self.chain:
                if (height is not None and b.height == int(height)) or (block_id is not None and b.block_id == block_id):
                    block = b
                    break
            return {"msg_type": "BLOCK", "ok": block is not None, "node_id": self.node_id, "block": asdict(block) if block else None}
        if msg_type == "GET_CHAIN":
            return {"msg_type": "CHAIN", "ok": True, "node_id": self.node_id, "blocks": [asdict(b) for b in self.chain]}
        if msg_type == "SHUTDOWN":
            self.stop_event.set()
            return {"msg_type": "SHUTDOWN_ACK", "ok": True, "node_id": self.node_id}
        return {"msg_type": "ERROR", "ok": False, "error": f"unknown message type {msg_type}"}

    async def _handle_sign_cross_route(self, msg: dict) -> dict:
        try:
            tx = Transaction.from_dict(msg["payload"]["tx"])
        except Exception as exc:
            return {"msg_type": "CROSS_ROUTE_VOTE", "ok": False, "node_id": self.node_id, "error": f"bad tx: {exc}"}
        if not verify_transaction(tx, expected_chain_id=self.chain_id):
            return {"msg_type": "CROSS_ROUTE_VOTE", "ok": False, "node_id": self.node_id, "tx_id": tx.tx_id, "error": "invalid tx"}
        if int(tx.sender_shard) == int(tx.contract_shard):
            return {"msg_type": "CROSS_ROUTE_VOTE", "ok": False, "node_id": self.node_id, "tx_id": tx.tx_id, "error": "intra-shard tx does not need route receipt"}
        if int(tx.sender_shard) != self.shard_id:
            return {"msg_type": "CROSS_ROUTE_VOTE", "ok": False, "node_id": self.node_id, "tx_id": tx.tx_id, "error": "wrong source shard"}
        vote = self._make_cross_route_vote(tx)
        return {"msg_type": "CROSS_ROUTE_VOTE", "ok": True, "node_id": self.node_id, "tx_id": tx.tx_id, "vote": asdict(vote)}

    async def _handle_tx_message(self, msg_type: str, msg: dict) -> dict:
        try:
            tx = Transaction.from_dict(msg["payload"]["tx"])
        except Exception as exc:
            return {"msg_type": "TX_ACK", "ok": False, "error": f"bad transaction: {exc}"}
        if not verify_transaction(tx, expected_chain_id=self.chain_id):
            return {"msg_type": "TX_ACK", "ok": False, "tx_id": tx.tx_id, "error": "invalid transaction signature/hash"}

        sender_shard = int(tx.sender_shard)
        contract_shard = int(tx.contract_shard)
        is_cross = sender_shard != contract_shard
        route_receipt = msg.get("payload", {}).get("cross_shard_receipt")

        if (is_cross or self.protocol == "haechi") and self.shard_id == sender_shard and route_receipt is None and tx.tx_id not in self.cross_route_receipts:
            # AHL/CLO/CLO-F use the two-phase cross-shard route only for cross
            # txs.  Haechi follows the POEC paper path for all OSC txs: the
            # sender shard first processes the tx and emits a CrossLink; only
            # then does the contract shard execute it according to beacon order.
            async with self.lock:
                added = self.mempool.add(tx, arrival_time=time.monotonic(), source=msg.get("sender_id", "unknown"))
                self._ensure_tx_observation_unlocked(tx, source=msg.get("sender_id", "unknown"))
            if added and msg_type != "TX_GOSSIP":
                asyncio.create_task(self._gossip_tx(tx))
            return {"msg_type": "TX_ACK", "ok": True, "node_id": self.node_id, "tx_id": tx.tx_id, "accepted": added, "source_route_pending": True, "mempool_size": len(self.mempool)}

        if self.shard_id != contract_shard and not (self.protocol == "haechi" and self.shard_id == sender_shard):
            # If a client accidentally submits to a non-source/non-destination
            # shard, forward it to the declared source shard rather than letting
            # the destination skip the source-shard receipt phase.
            route_resp = await self._route_to_sender_shard(tx)
            return {"msg_type": "TX_ACK", "ok": bool(route_resp.get("ok")), "tx_id": tx.tx_id, "routed_to_source": True, "route_response": route_resp}

        if is_cross or self.protocol == "haechi":
            cached = self.cross_route_receipts.get(tx.tx_id)
            route_receipt = route_receipt or cached
            ok, reason = self._validate_cross_route_receipt(tx, route_receipt)
            if not ok:
                if msg_type == "TX_SUBMIT":
                    route_resp = await self._route_to_sender_shard(tx)
                    return {"msg_type": "TX_ACK", "ok": bool(route_resp.get("ok")), "tx_id": tx.tx_id, "routed_to_source": True, "route_response": route_resp}
                return {"msg_type": "TX_ACK", "ok": False, "tx_id": tx.tx_id, "error": reason}
            self.cross_route_receipts[tx.tx_id] = route_receipt

        async with self.lock:
            added = self.mempool.add(tx, arrival_time=time.monotonic(), source=msg.get("sender_id", "unknown"))
            self._ensure_tx_observation_unlocked(tx, source=msg.get("sender_id", "unknown"))
        if added and msg_type != "TX_GOSSIP":
            asyncio.create_task(self._gossip_tx(tx, self.cross_route_receipts.get(tx.tx_id) if (is_cross or self.protocol == "haechi") else None))
        return {"msg_type": "TX_ACK", "ok": True, "node_id": self.node_id, "tx_id": tx.tx_id, "accepted": added, "mempool_size": len(self.mempool)}

    async def _handle_get_tx_witness(self, msg: dict) -> dict:
        try:
            tx = Transaction.from_dict(msg["payload"]["tx"])
        except Exception as exc:
            return {"msg_type": "TX_WITNESS", "ok": False, "node_id": self.node_id, "error": f"bad tx: {exc}"}
        if not verify_transaction(tx, expected_chain_id=self.chain_id):
            return {"msg_type": "TX_WITNESS", "ok": False, "node_id": self.node_id, "tx_id": tx.tx_id, "error": "invalid tx"}
        is_source_route_witness = (
            int(tx.sender_shard) == self.shard_id
            and (int(tx.contract_shard) != self.shard_id or self.protocol == "haechi")
        )
        if int(tx.contract_shard) != self.shard_id and not is_source_route_witness:
            return {"msg_type": "TX_WITNESS", "ok": False, "node_id": self.node_id, "tx_id": tx.tx_id, "error": "wrong shard"}
        route_receipt = msg.get("payload", {}).get("cross_shard_receipt")
        if (int(tx.sender_shard) != int(tx.contract_shard) or self.protocol == "haechi") and int(tx.contract_shard) == self.shard_id:
            cached = self.cross_route_receipts.get(tx.tx_id)
            route_receipt = route_receipt or cached
            # During Haechi's processing phase the sender shard witnesses the
            # transaction before a CrossLink receipt exists.  During execution
            # witness requests the receipt is present and must be verified.
            if route_receipt is not None or not is_source_route_witness:
                ok, reason = self._validate_cross_route_receipt(tx, route_receipt)
                if not ok:
                    return {"msg_type": "TX_WITNESS", "ok": False, "node_id": self.node_id, "tx_id": tx.tx_id, "error": reason}
                self.cross_route_receipts[tx.tx_id] = route_receipt
        async with self.lock:
            # A validator can only witness a valid tx for its own shard.  If the
            # tx arrived by direct witness request before gossip, store it too;
            # this models a formal observe-and-sign phase rather than a fake
            # certificate minted by the proposer alone.
            if tx.tx_id not in self.committed_tx_ids:
                self.mempool.add(tx, arrival_time=time.monotonic(), source="witness_request")
            obs = self._ensure_tx_observation_unlocked(tx, source="witness_request")
        return {"msg_type": "TX_WITNESS", "ok": True, "node_id": self.node_id, "tx_id": tx.tx_id, "observation": obs.to_dict()}

    async def _handle_sign_frontier(self, msg: dict) -> dict:
        try:
            statement = FrontierStatement.from_dict(msg["payload"]["statement"])
        except Exception as exc:
            return {"msg_type": "FRONTIER_VOTE", "ok": False, "node_id": self.node_id, "error": f"bad frontier statement: {exc}"}
        async with self.lock:
            if statement.chain_id != self.chain_id:
                return {"msg_type": "FRONTIER_VOTE", "ok": False, "node_id": self.node_id, "error": "wrong chain id"}
            if int(statement.shard_id) != self.shard_id:
                return {"msg_type": "FRONTIER_VOTE", "ok": False, "node_id": self.node_id, "error": "wrong shard"}
            if statement.protocol != "clof":
                return {"msg_type": "FRONTIER_VOTE", "ok": False, "node_id": self.node_id, "error": "frontier only valid for clof"}
            if int(statement.height) != self.height + 1:
                return {"msg_type": "FRONTIER_VOTE", "ok": False, "node_id": self.node_id, "error": "unexpected height"}
            if statement.previous_hash != self.latest_hash:
                return {"msg_type": "FRONTIER_VOTE", "ok": False, "node_id": self.node_id, "error": "previous hash mismatch"}
            if statement.mempool_root != mempool_root_for_tx_ids(statement.tx_ids):
                return {"msg_type": "FRONTIER_VOTE", "ok": False, "node_id": self.node_id, "error": "mempool root mismatch"}
            target_ids = set(statement.target_ids or [])
            if target_ids:
                for pending in list(self.mempool._tx.values()):
                    payload = getattr(pending, "payload", {}) or {}
                    if payload.get("target_id") in target_ids and pending.tx_id not in set(statement.tx_ids):
                        return {
                            "msg_type": "FRONTIER_VOTE",
                            "ok": False,
                            "node_id": self.node_id,
                            "error": "frontier omits locally observed target-pair tx",
                        }
            vote = self._make_frontier_vote(statement)
        return {"msg_type": "FRONTIER_VOTE", "ok": True, "node_id": self.node_id, "vote": asdict(vote)}

    async def _handle_propose(self, msg: dict) -> dict:
        try:
            block = block_from_dict(msg["payload"]["block"])
        except Exception as exc:
            return {"msg_type": "VOTE", "ok": False, "node_id": self.node_id, "error": f"bad block: {exc}"}
        if int(block.shard_id) == self.shard_id and int(block.height) > self.height + 1:
            await self._catch_up_to_height(int(block.height) - 1, preferred_peer_id=msg.get("sender_id"))
        async with self.lock:
            ok, reason = self._validate_candidate_block(block)
            if ok:
                self.proposed_blocks[block.block_id] = block
                vote = self._make_vote(block)
                return {"msg_type": "VOTE", "ok": True, "node_id": self.node_id, "vote": asdict(vote)}
        return {"msg_type": "VOTE", "ok": False, "node_id": self.node_id, "error": reason}

    async def _handle_commit(self, msg: dict) -> dict:
        try:
            block = block_from_dict(msg["payload"]["block"])
            votes = [vote_from_dict(v) for v in msg["payload"].get("votes", [])]
        except Exception as exc:
            return {"msg_type": "COMMIT_ACK", "ok": False, "node_id": self.node_id, "error": f"bad commit payload: {exc}"}
        if int(block.shard_id) == self.shard_id and int(block.height) > self.height + 1:
            await self._catch_up_to_height(int(block.height) - 1, preferred_peer_id=msg.get("sender_id"))
        async with self.lock:
            if block.height <= self.height and block.block_id == self.latest_hash:
                return {"msg_type": "COMMIT_ACK", "ok": True, "node_id": self.node_id, "duplicate": True, "height": self.height}
            ok, reason = self._validate_candidate_block(block)
            if not ok:
                return {"msg_type": "COMMIT_ACK", "ok": False, "node_id": self.node_id, "error": reason}
            if not self._qc_valid(block, votes):
                return {"msg_type": "COMMIT_ACK", "ok": False, "node_id": self.node_id, "error": "invalid quorum certificate"}
            committed = self._commit_block_unlocked(block)
            return {"msg_type": "COMMIT_ACK", "ok": committed, "node_id": self.node_id, "height": self.height, "latest_hash": self.latest_hash}

    def _status(self) -> dict:
        latencies = [x["latency_seconds"] for x in self.committed_txs.values()]
        mean_latency = sum(latencies) / len(latencies) if latencies else 0.0
        uptime = max(0.001, time.time() - self.started_at)
        return {
            "msg_type": "STATUS",
            "ok": True,
            "node_id": self.node_id,
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash,
            "shard_id": self.shard_id,
            "host": self.host,
            "port": self.port,
            "height": self.height,
            "latest_hash": self.latest_hash,
            "mempool_size": len(self.mempool),
            "committed_txs": len(self.committed_tx_ids),
            "mean_latency_seconds": mean_latency,
            "local_tps_since_start": len(self.committed_tx_ids) / uptime,
            "quorum": self.quorum,
            "block_max_txs": self.block_max_txs,
            "protocol": self.protocol,
            "mempool_policy": self.mempool_policy,
            "is_next_leader": self._is_next_leader(),
        }

    async def start(self) -> None:
        print(f"[{self.node_id}] chain={self.chain_id} shard={self.shard_id} listening on {self.host}:{self.port}", flush=True)
        self.server = NetworkServer(self.host, self.port, self.handle)
        await self.server.start()
        self.proposer_task = asyncio.create_task(self._proposer_loop())
        loop = asyncio.get_running_loop()
        for sig in (getattr(signal, "SIGINT", None), getattr(signal, "SIGTERM", None)):
            if sig is None:
                continue
            try:
                loop.add_signal_handler(sig, self.stop_event.set)
            except (NotImplementedError, RuntimeError):
                pass
        await self.stop_event.wait()
        if self.proposer_task:
            self.proposer_task.cancel()
            try:
                await self.proposer_task
            except asyncio.CancelledError:
                pass
        if self.server:
            await self.server.stop()
        print(f"[{self.node_id}] stopped at height={self.height} committed_txs={len(self.committed_tx_ids)}", flush=True)


def parse_args():
    p = argparse.ArgumentParser(description="Run one independent blockchain validator node")
    p.add_argument("--node-id", required=True)
    p.add_argument("--shard-id", type=int, required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--config", default="configs/local_2shards_4validators.json")
    p.add_argument("--data-dir", default="data")
    return p.parse_args()


def main():
    a = parse_args()
    asyncio.run(ValidatorNode(a.node_id, a.shard_id, a.host, a.port, a.config, a.data_dir).start())


if __name__ == "__main__":
    main()
