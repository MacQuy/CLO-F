from __future__ import annotations

from dataclasses import dataclass

from cross_shard.consensus.votes import Vote


@dataclass
class QuorumCertificate:
    cert_type: str
    chain_id: str
    shard_id: int
    height: int
    object_id: str
    votes: list[Vote]
    quorum: int = 3
    validator_public_keys: dict[str, str] | None = None
    validator_shards: dict[str, int] | None = None

    def valid(self) -> bool:
        seen: set[str] = set()
        good = 0
        for v in self.votes:
            if v.voter_id in seen:
                continue
            if v.vote_type != self.cert_type:
                return False
            if v.chain_id != self.chain_id or v.shard_id != self.shard_id or v.height != self.height or v.block_id != self.object_id:
                return False
            if self.validator_shards is not None and int(self.validator_shards.get(v.voter_id, -1)) != self.shard_id:
                return False
            expected_pk = None if self.validator_public_keys is None else self.validator_public_keys.get(v.voter_id)
            if expected_pk is None and self.validator_public_keys is not None:
                return False
            if v.verify(expected_public_key=expected_pk):
                seen.add(v.voter_id)
                good += 1
        return good >= self.quorum
