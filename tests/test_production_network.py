import asyncio
from pathlib import Path

from cross_shard.production_experiment import parse_args, run_async


def test_production_network_commits_transactions(tmp_path):
    args = parse_args([])
    args.config = 'configs/local_2shards_4validators.json'
    args.duration = 1.5
    args.tx_rate = 4.0
    args.out = str(tmp_path / 'results')
    args.data_dir = str(tmp_path / 'data')
    args.startup_timeout = 20.0
    args.settle_timeout = 8.0
    args.clean = True
    summary = asyncio.run(run_async(args))
    assert summary['node_processes'] == 8
    assert summary['accepted_txs'] > 0
    assert summary['committed_txs'] == summary['accepted_txs']
    assert summary['consensus_ok'] is True
    assert Path(summary['out_dir'], 'production_summary.json').exists()
