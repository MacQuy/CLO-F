import json
from pathlib import Path

def load_config(path):
    with open(path,'r',encoding='utf-8') as f: return json.load(f)

def all_nodes(cfg):
    return [n | {'shard_id': s['shard_id']} for s in cfg['shards'] for n in s['nodes']]

def shard_nodes(cfg, shard_id):
    for s in cfg['shards']:
        if s['shard_id']==shard_id: return s['nodes']
    raise KeyError(shard_id)

def leader_for_height(cfg, shard_id, height):
    nodes=shard_nodes(cfg,shard_id); return nodes[(height - 1) % len(nodes)]
