import time

from cross_shard.consensus.votes import Vote
from cross_shard.core.transaction import build_signed_tx
from cross_shard.crypto.keys import generate_ed25519_keypair, public_key_to_b64
from cross_shard.protocols.formal import (
    FrontierCertificate,
    FrontierStatement,
    TransactionCertificate,
    TxObservation,
    mempool_root_for_tx_ids,
    validate_protocol_metadata,
)


def _signed_obs(private_key, public_key, node_id, tx, logical_clock):
    return TxObservation(
        chain_id=tx.chain_id,
        shard_id=tx.contract_shard,
        tx_id=tx.tx_id,
        observer_id=node_id,
        observer_public_key=public_key_to_b64(public_key),
        observed_unix_ns=time.time_ns() + logical_clock,
        logical_clock=logical_clock,
        source="test",
    ).sign(private_key)


def _frontier_vote(private_key, public_key, node_id, statement):
    return Vote(
        vote_type="FRONTIER",
        chain_id=statement.chain_id,
        shard_id=statement.shard_id,
        height=statement.height,
        block_id=statement.object_id(),
        voter_id=node_id,
        voter_public_key=public_key_to_b64(public_key),
        timestamp=time.time(),
    ).sign(private_key)


def test_clof_metadata_requires_valid_frontier_certificate():
    client_key, _ = generate_ed25519_keypair()
    validator_keys = [generate_ed25519_keypair() for _ in range(3)]
    validator_public_keys = {f"node{i+1}": public_key_to_b64(pub) for i, (_, pub) in enumerate(validator_keys)}
    validator_shards = {f"node{i+1}": 0 for i in range(3)}
    tx = build_signed_tx(client_key, "alice", "amm0", "swap_x_for_y", {"amount_in": 7}, 1, time.time(), 0, 0)

    observations = [
        _signed_obs(priv, pub, f"node{i+1}", tx, i + 1)
        for i, (priv, pub) in enumerate(validator_keys)
    ]
    tx_cert = TransactionCertificate(
        chain_id=tx.chain_id,
        shard_id=0,
        tx_id=tx.tx_id,
        observations=observations,
        quorum=2,
        validator_public_keys=validator_public_keys,
        validator_shards=validator_shards,
    )
    assert tx_cert.valid()

    statement = FrontierStatement(
        chain_id=tx.chain_id,
        protocol="clof",
        shard_id=0,
        height=1,
        previous_hash="GENESIS",
        tx_ids=[tx.tx_id],
        tx_certificate_ids=[tx_cert.certificate_id()],
        certified_frontier_ns=tx_cert.fair_timestamp_ns,
        mempool_root=mempool_root_for_tx_ids([tx.tx_id]),
    )
    frontier = FrontierCertificate(
        statement=statement,
        votes=[
            _frontier_vote(priv, pub, f"node{i+1}", statement)
            for i, (priv, pub) in enumerate(validator_keys[:2])
        ],
        quorum=2,
        validator_public_keys=validator_public_keys,
        validator_shards=validator_shards,
    )
    assert frontier.valid()

    metadata = {
        "protocol": "clof",
        "ordering_rule": "FRONTIER_CERTIFIED_FAIR_ORDER",
        "tx_certificate_required": True,
        "frontier_certificate_required": True,
        "finality_phases": ["TX_CERT", "FRONTIER_QC", "COMMIT_QC"],
        "tx_certificates": {tx.tx_id: tx_cert.to_dict()},
        "frontier_certificate": frontier.to_dict(),
    }
    ok, reason = validate_protocol_metadata(
        protocol="clof",
        chain_id=tx.chain_id,
        shard_id=0,
        height=1,
        previous_hash="GENESIS",
        tx_ids=[tx.tx_id],
        protocol_metadata=metadata,
        quorum=2,
        validator_public_keys=validator_public_keys,
        validator_shards=validator_shards,
    )
    assert ok, reason

    broken = dict(metadata)
    broken["frontier_certificate"] = None
    ok, reason = validate_protocol_metadata(
        protocol="clof",
        chain_id=tx.chain_id,
        shard_id=0,
        height=1,
        previous_hash="GENESIS",
        tx_ids=[tx.tx_id],
        protocol_metadata=broken,
        quorum=2,
        validator_public_keys=validator_public_keys,
        validator_shards=validator_shards,
    )
    assert not ok
    assert "frontier" in reason.lower()


def test_clof_frontier_batch_selection_keeps_target_pairs_together():
    from cross_shard.mempool.mempool import Mempool

    client_key, _ = generate_ed25519_keypair()
    mp = Mempool()
    base = time.monotonic()
    victim = build_signed_tx(
        client_key,
        "victim",
        "amm0",
        "swap_x_for_y",
        {"role": "victim", "target_id": "pair-1"},
        11,
        time.time(),
        1,
        0,
    )
    attacker = build_signed_tx(
        client_key,
        "attacker",
        "amm0",
        "swap_x_for_y",
        {"role": "attacker", "target_id": "pair-1"},
        12,
        time.time(),
        0,
        0,
    )
    other = build_signed_tx(
        client_key,
        "other",
        "amm1",
        "swap_x_for_y",
        {"role": "victim", "target_id": "pair-2"},
        13,
        time.time(),
        1,
        0,
    )
    mp.add(victim, arrival_time=base + 0.001)
    mp.add(other, arrival_time=base + 0.002)
    mp.add(attacker, arrival_time=base + 0.003)

    chosen = mp.select_batch(2, policy="FRONTIER_TARGET_CLOSURE")
    chosen_ids = {tx.tx_id for tx in chosen}
    assert victim.tx_id in chosen_ids
    assert attacker.tx_id in chosen_ids
    assert other.tx_id not in chosen_ids


def test_haechi_metadata_requires_global_order_certificate_binding():
    client_key, _ = generate_ed25519_keypair()
    validator_keys = [generate_ed25519_keypair() for _ in range(3)]
    validator_public_keys = {f"node{i+1}": public_key_to_b64(pub) for i, (_, pub) in enumerate(validator_keys)}
    validator_shards = {f"node{i+1}": 0 for i in range(3)}
    tx = build_signed_tx(client_key, "alice", "amm0", "swap_x_for_y", {"amount_in": 7}, 21, time.time(), 1, 0)
    observations = [
        _signed_obs(priv, pub, f"node{i+1}", tx, i + 1)
        for i, (priv, pub) in enumerate(validator_keys)
    ]
    tx_cert = TransactionCertificate(
        chain_id=tx.chain_id,
        shard_id=0,
        tx_id=tx.tx_id,
        observations=observations,
        quorum=2,
        validator_public_keys=validator_public_keys,
        validator_shards=validator_shards,
    )
    metadata = {
        "protocol": "haechi",
        "ordering_rule": "POEC_GLOBAL_ORDER_AT_LEAST_ONE_CROSSLINK",
        "tx_certificate_required": True,
        "frontier_certificate_required": False,
        "finality_phases": ["TX_CERT", "GLOBAL_ORDER", "COMMIT_QC"],
        "tx_certificates": {tx.tx_id: tx_cert.to_dict()},
        "block_kind": "cross_route_source",
        "haechi_crosslink": {
            "model": "PROCESS_PHASE_CROSSLINK_SOURCE",
            "Ltx": [tx.tx_id],
            "shard_id": 0,
            "height": 1,
        },
        "haechi_global_order": {
            "model": "PROCESS_ONLY_NOT_EXECUTION",
            "ordered_tx_ids": [tx.tx_id],
            "ordered_certificate_ids": [tx_cert.certificate_id()],
        },
        "frontier_certificate": None,
    }
    ok, reason = validate_protocol_metadata(
        protocol="haechi",
        chain_id=tx.chain_id,
        shard_id=0,
        height=1,
        previous_hash="GENESIS",
        tx_ids=[tx.tx_id],
        protocol_metadata=metadata,
        quorum=2,
        validator_public_keys=validator_public_keys,
        validator_shards=validator_shards,
    )
    assert ok, reason

    broken = dict(metadata)
    broken["haechi_global_order"] = {"model": "POEC_CROSSLINK_AT_LEAST_ONE"}
    ok, reason = validate_protocol_metadata(
        protocol="haechi",
        chain_id=tx.chain_id,
        shard_id=0,
        height=1,
        previous_hash="GENESIS",
        tx_ids=[tx.tx_id],
        protocol_metadata=broken,
        quorum=2,
        validator_public_keys=validator_public_keys,
        validator_shards=validator_shards,
    )
    assert not ok
    assert "haechi" in reason.lower() or "global" in reason.lower()
