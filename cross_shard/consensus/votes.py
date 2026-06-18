from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Literal

from cross_shard.core.canonical import canonical_json
from cross_shard.core.genesis import DEFAULT_CHAIN_ID
from cross_shard.crypto.keys import public_key_from_b64
from cross_shard.crypto.signing import sign_bytes, verify_signature


@dataclass
class Vote:
    vote_type: Literal["PREPARE", "COMMIT", "ORDER", "FRONTIER"]
    chain_id: str
    shard_id: int
    height: int
    block_id: str
    voter_id: str
    voter_public_key: str
    timestamp: float
    signature: str = ""

    def signing_dict(self):
        d = asdict(self)
        d.pop("signature", None)
        return d

    def signing_bytes(self):
        return canonical_json(self.signing_dict())

    def sign(self, private_key):
        self.signature = sign_bytes(private_key, self.signing_bytes())
        return self

    def verify(self, expected_public_key: str | None = None) -> bool:
        if expected_public_key is not None and self.voter_public_key != expected_public_key:
            return False
        return verify_signature(public_key_from_b64(self.voter_public_key), self.signing_bytes(), self.signature)


def vote_object_id(votes):
    return votes[0].block_id if votes else ""


def vote_from_dict(d: dict) -> Vote:
    if "chain_id" not in d:
        d = {"chain_id": DEFAULT_CHAIN_ID, **d}
    return Vote(**d)
