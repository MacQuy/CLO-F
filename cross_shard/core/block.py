from __future__ import annotations

from dataclasses import asdict, dataclass, field

from cross_shard.core.canonical import canonical_json
from cross_shard.core.genesis import DEFAULT_CHAIN_ID
from cross_shard.core.transaction import Transaction, verify_transaction
from cross_shard.crypto.hashing import sha256_json
from cross_shard.crypto.keys import public_key_from_b64
from cross_shard.crypto.signing import sign_bytes, verify_signature


@dataclass
class Block:
    block_id: str
    chain_id: str
    shard_id: int
    height: int
    proposer_id: str
    proposer_public_key: str
    previous_hash: str
    tx_ids: list[str]
    txs: list[dict]
    timestamp: float
    proposer_signature: str
    protocol_metadata: dict = field(default_factory=dict)

    def signing_dict(self):
        d = asdict(self)
        d.pop("block_id", None)
        d.pop("proposer_signature", None)
        return d

    def signing_bytes(self):
        return canonical_json(self.signing_dict())

    def compute_block_id(self):
        return sha256_json(self.signing_dict())


def make_block(
    private_key,
    proposer_id,
    proposer_public_key,
    shard_id,
    height,
    previous_hash,
    txs,
    timestamp,
    chain_id: str = DEFAULT_CHAIN_ID,
    protocol_metadata: dict | None = None,
):
    b = Block(
        "",
        chain_id,
        shard_id,
        height,
        proposer_id,
        proposer_public_key,
        previous_hash,
        [t.tx_id for t in txs],
        [t.to_dict() for t in txs],
        timestamp,
        "",
        protocol_metadata or {},
    )
    b.block_id = b.compute_block_id()
    b.proposer_signature = sign_bytes(private_key, b.signing_bytes())
    return b


def verify_block(block: Block, expected_chain_id: str | None = None) -> bool:
    if expected_chain_id is not None and block.chain_id != expected_chain_id:
        return False
    if block.block_id != block.compute_block_id():
        return False
    if not verify_signature(public_key_from_b64(block.proposer_public_key), block.signing_bytes(), block.proposer_signature):
        return False
    if block.tx_ids != [Transaction.from_dict(t).tx_id for t in block.txs]:
        return False
    return all(verify_transaction(Transaction.from_dict(t), expected_chain_id=block.chain_id) for t in block.txs)


def block_from_dict(d: dict) -> Block:
    if "chain_id" not in d:
        d = {"chain_id": DEFAULT_CHAIN_ID, **d}
    return Block(**d)
