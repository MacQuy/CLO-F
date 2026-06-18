from cross_shard.production_experiment import (
    compute_representative_chain_metrics,
    representative_metrics_from_chains,
)


def _sample_chains():
    return [
        {
            "shard_id": 0,
            "blocks": [
                {
                    "height": 1,
                    "timestamp": 10.0,
                    "txs": [
                        {"tx_id": "a", "timestamp": 8.0, "sender_shard": 1, "contract_shard": 0},
                        {"tx_id": "b", "timestamp": 9.0, "sender_shard": 0, "contract_shard": 0},
                    ],
                }
            ],
        }
    ]


def test_representative_metrics_from_chains_keeps_legacy_tuple():
    committed, blocks, mean_latency, cross_latency = representative_metrics_from_chains(_sample_chains())
    assert committed == 2
    assert blocks == 1
    assert mean_latency == 1.5
    assert cross_latency == 2.0


def test_compute_representative_chain_metrics_splits_intra_and_cross_latency():
    metrics = compute_representative_chain_metrics(_sample_chains())
    assert metrics["committed_txs"] == 2
    assert metrics["total_blocks"] == 1
    assert metrics["mean_latency_seconds"] == 1.5
    assert metrics["cross_shard_latency_seconds"] == 2.0
    assert metrics["intra_shard_latency_seconds"] == 1.0
    assert metrics["cross_shard_tx_count"] == 1
    assert metrics["intra_shard_tx_count"] == 1
    assert metrics["unknown_route_tx_count"] == 0
