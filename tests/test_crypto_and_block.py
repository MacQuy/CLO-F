import time
from cross_shard.core.block import make_block, verify_block
from cross_shard.core.transaction import build_signed_tx, verify_transaction
from cross_shard.crypto.keys import generate_ed25519_keypair, public_key_to_b64


def test_signed_transaction_and_block_verify():
    client_key, _ = generate_ed25519_keypair()
    proposer_key, proposer_pub = generate_ed25519_keypair()
    tx = build_signed_tx(client_key, 'client', 'amm0', 'swap_x_for_y', {'amount_in': 100}, 1, time.time(), 0, 0)
    assert verify_transaction(tx)
    block = make_block(proposer_key, 'node1', public_key_to_b64(proposer_pub), 0, 1, 'GENESIS', [tx], time.time())
    assert verify_block(block)
