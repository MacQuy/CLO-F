from __future__ import annotations

from dataclasses import asdict, dataclass

from cross_shard.core.canonical import canonical_json
from cross_shard.core.genesis import DEFAULT_CHAIN_ID
from cross_shard.crypto.hashing import sha256_json
from cross_shard.crypto.keys import public_key_from_b64, public_key_to_b64
from cross_shard.crypto.signing import sign_bytes, verify_signature


@dataclass
class Transaction:
    tx_id: str
    chain_id: str
    sender: str
    contract: str
    method: str
    payload: dict
    nonce: int
    timestamp: float
    sender_shard: int
    contract_shard: int
    public_key: str
    signature: str

    def signing_dict(self) -> dict:
        d = asdict(self)
        d.pop("tx_id", None)
        d.pop("signature", None)
        return d

    def signing_bytes(self) -> bytes:
        return canonical_json(self.signing_dict())

    def compute_tx_id(self) -> str:
        return sha256_json(self.signing_dict())

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Transaction":
        d = dict(d)
        if "chain_id" not in d:
            d = {"chain_id": DEFAULT_CHAIN_ID, **d}
        return cls(**d)


def build_signed_tx(
    private_key,
    sender: str,
    contract: str,
    method: str,
    payload: dict,
    nonce: int,
    timestamp: float,
    sender_shard: int,
    contract_shard: int,
    chain_id: str = DEFAULT_CHAIN_ID,
) -> Transaction:
    pk = public_key_to_b64(private_key.public_key())
    tx = Transaction(
        "",
        chain_id,
        sender,
        contract,
        method,
        payload,
        nonce,
        timestamp,
        sender_shard,
        contract_shard,
        pk,
        "",
    )
    tx.tx_id = tx.compute_tx_id()
    tx.signature = sign_bytes(private_key, tx.signing_bytes())
    return tx


def verify_transaction(tx: Transaction, expected_chain_id: str | None = None) -> bool:
    if expected_chain_id is not None and tx.chain_id != expected_chain_id:
        return False
    if tx.tx_id != tx.compute_tx_id():
        return False
    return verify_signature(public_key_from_b64(tx.public_key), tx.signing_bytes(), tx.signature)
