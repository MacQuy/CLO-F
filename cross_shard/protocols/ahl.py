from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from cross_shard.consensus.votes import Vote
from cross_shard.core.canonical import canonical_json
from cross_shard.crypto.hashing import sha256_json
from cross_shard.crypto.signing import sign_bytes


@dataclass
class AttestedLogEntry:
    """Protocol-level AHL attested append-only log entry.

    The AHL paper uses a TEE-maintained append-only log to prevent
    equivocation.  This localnet does not run SGX, but it makes the AHL proof
    explicit and verifiable at the protocol layer: each phase append binds a
    digest, monotonic sequence number, node id, and signature.
    """

    chain_id: str
    shard_id: int
    node_id: str
    phase: str
    sequence: int
    digest: str
    public_key: str
    signature: str = ""

    def signing_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("signature", None)
        return d

    def signing_bytes(self) -> bytes:
        return canonical_json(self.signing_dict())

    def sign(self, private_key) -> "AttestedLogEntry":
        self.signature = sign_bytes(private_key, self.signing_bytes())
        return self

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["entry_id"] = sha256_json(self.signing_dict())
        return d


def make_ahl_block_proof(*, private_key, chain_id: str, shard_id: int, node_id: str, public_key: str, height: int, block_digest: str) -> dict[str, Any]:
    entries = []
    for offset, phase in enumerate(("pre_prepare", "prepare", "commit"), start=1):
        entry = AttestedLogEntry(
            chain_id=chain_id,
            shard_id=int(shard_id),
            node_id=node_id,
            phase=phase,
            sequence=int(height) * 10 + offset,
            digest=block_digest,
            public_key=public_key,
        ).sign(private_key)
        entries.append(entry.to_dict())
    return {
        "model": "AHL_ATTESTED_APPEND_ONLY_LOG",
        "tee_realization": "protocol_level_signature_model",
        "quorum_rule": "f_plus_1_non_equivocating",
        "entries": entries,
    }
