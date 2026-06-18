import hashlib
from cross_shard.core.canonical import canonical_json

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def sha256_json(obj: dict) -> str:
    return sha256_bytes(canonical_json(obj))

def shard_of_id(value: str, num_shards: int) -> int:
    digest = hashlib.sha256(value.encode()).digest()
    return int.from_bytes(digest[:8], "big") % num_shards
