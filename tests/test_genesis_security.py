import time

from cross_shard.consensus.votes import Vote
from cross_shard.crypto.certificates import QuorumCertificate
from cross_shard.crypto.keys import generate_ed25519_keypair, public_key_to_b64


def test_quorum_rejects_public_key_not_bound_to_genesis_identity():
    chain_id = "test-chain"
    good_keys = {}
    votes = []
    for i in range(3):
        private_key, public_key = generate_ed25519_keypair()
        node_id = f"node{i+1}"
        good_keys[node_id] = public_key_to_b64(public_key)
        votes.append(
            Vote("COMMIT", chain_id, 0, 1, "block-a", node_id, good_keys[node_id], time.time()).sign(private_key)
        )
    assert QuorumCertificate("COMMIT", chain_id, 0, 1, "block-a", votes, 3, good_keys, {"node1": 0, "node2": 0, "node3": 0}).valid()

    forged_private, forged_public = generate_ed25519_keypair()
    forged = Vote("COMMIT", chain_id, 0, 1, "block-a", "node1", public_key_to_b64(forged_public), time.time()).sign(forged_private)
    bad_votes = [forged, votes[1], votes[2]]
    assert not QuorumCertificate("COMMIT", chain_id, 0, 1, "block-a", bad_votes, 3, good_keys, {"node1": 0, "node2": 0, "node3": 0}).valid()
