from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from cross_shard.consensus.votes import Vote, vote_from_dict
from cross_shard.core.canonical import canonical_json
from cross_shard.core.genesis import DEFAULT_CHAIN_ID
from cross_shard.crypto.certificates import QuorumCertificate
from cross_shard.crypto.hashing import sha256_json


@dataclass(frozen=True)
class CrossLink:
    """Protocol-level Haechi CrossLink.

    The Haechi paper defines a CrossLink as CL=<blockTS, Ltx, i, h>,
    where blockTS is the processing block timestamp, Ltx is the ordered list
    of OSC transactions in that processing block, i is the shard id and h is
    the shard block height.  The localnet stores the CrossLink inside compact
    receipts rather than embedding full source blocks.
    """

    chain_id: str
    block_timestamp_ns: int
    ltx: list[str]
    shard_id: int
    height: int
    block_id: str
    quorum: int
    votes: list[dict[str, Any]]

    def order_key_for(self, tx_id: str) -> tuple[int, int, int, int, str]:
        try:
            idx = self.ltx.index(tx_id)
        except ValueError:
            idx = len(self.ltx)
        return (int(self.block_timestamp_ns), int(self.shard_id), int(self.height), int(idx), tx_id)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "CrossLink":
        return cls(
            chain_id=d.get("chain_id", DEFAULT_CHAIN_ID),
            block_timestamp_ns=int(d.get("block_timestamp_ns", d.get("blockTS", 0))),
            ltx=list(d.get("ltx", d.get("Ltx", [])) or []),
            shard_id=int(d.get("shard_id", d.get("i", 0))),
            height=int(d.get("height", d.get("h", 0))),
            block_id=str(d.get("block_id", "")),
            quorum=int(d.get("quorum", 1)),
            votes=list(d.get("votes", [])),
        )

    def crosslink_id(self) -> str:
        payload = self.to_dict().copy()
        payload.pop("votes", None)
        return sha256_json(payload)

    def valid_commit_qc(self, *, validator_public_keys: dict[str, str], validator_shards: dict[str, int]) -> bool:
        try:
            votes = [vote_from_dict(v) for v in self.votes]
        except Exception:
            return False
        qc = QuorumCertificate(
            "COMMIT",
            self.chain_id,
            int(self.shard_id),
            int(self.height),
            self.block_id,
            votes,
            quorum=int(self.quorum),
            validator_public_keys=validator_public_keys,
            validator_shards=validator_shards,
        )
        return qc.valid()


def make_crosslink_from_receipt(receipt: dict[str, Any]) -> CrossLink:
    return CrossLink(
        chain_id=receipt.get("chain_id", DEFAULT_CHAIN_ID),
        block_timestamp_ns=int(receipt.get("source_block_timestamp_ns", 0)),
        ltx=list(receipt.get("source_tx_ids") or []),
        shard_id=int(receipt.get("source_shard", 0)),
        height=int(receipt.get("source_height", 0)),
        block_id=str(receipt.get("source_block_id", "")),
        quorum=int(receipt.get("quorum", 1)),
        votes=list(receipt.get("votes", [])),
    )


def beacon_order_crosslinks(crosslinks: list[CrossLink], num_shards: int) -> tuple[list[CrossLink], dict[str, Any]]:
    """Implement Haechi's ordering-cycle rule at protocol level.

    The beacon chain starts an ordering cycle when it has at least one
    consecutive CrossLink from each shard. In this localnet, each receipt has
    already been verified as coming from a committed source block; therefore
    the set passed here is the available CrossLinks for one destination block.
    We order all transactions whose CrossLink timestamp is <= the minimum of
    the latest received CrossLink timestamp among shards represented in the
    block, matching the paper's safe prefix idea. If the current batch does not
    contain all shards, the proposer may still form a block for liveness in the
    small localnet, but the metadata records that the at-least-one condition was
    not complete.
    """
    by_shard: dict[int, list[CrossLink]] = {}
    for cl in crosslinks:
        by_shard.setdefault(int(cl.shard_id), []).append(cl)
    for v in by_shard.values():
        v.sort(key=lambda cl: (cl.height, cl.block_timestamp_ns, cl.block_id))
    represented = sorted(by_shard)
    at_least_one = len(represented) >= int(num_shards)
    if at_least_one:
        frontier_ts = min(max(cl.block_timestamp_ns for cl in v) for v in by_shard.values())
        eligible = [cl for cl in crosslinks if cl.block_timestamp_ns <= frontier_ts]
    else:
        frontier_ts = min((cl.block_timestamp_ns for cl in crosslinks), default=0)
        eligible = list(crosslinks)
    ordered = sorted(eligible, key=lambda cl: (cl.block_timestamp_ns, cl.shard_id, cl.height, cl.block_id))
    meta = {
        "model": "POEC_CROSSLINK_AT_LEAST_ONE",
        "beacon_chain_model": True,
        "ordering_indicator": "CrossLink.blockTS",
        "at_least_one_rule_satisfied": at_least_one,
        "represented_shards": represented,
        "num_shards": int(num_shards),
        "safe_frontier_timestamp_ns": int(frontier_ts),
        "crosslink_ids": [cl.crosslink_id() for cl in ordered],
    }
    return ordered, meta


def crosslink_sort_key_for_tx(tx_id: str, receipt: dict[str, Any]) -> tuple[int, int, int, int, str]:
    cl = make_crosslink_from_receipt(receipt)
    return cl.order_key_for(tx_id)
