import time


class Mempool:
    def __init__(self):
        self._tx = {}
        self.arrival = {}

    def add(self, tx, arrival_time=None, source="unknown"):
        if tx.tx_id in self._tx:
            return False
        self._tx[tx.tx_id] = tx
        self.arrival[tx.tx_id] = (arrival_time or time.monotonic(), source)
        return True

    def has(self, tx_id: str) -> bool:
        return tx_id in self._tx

    @staticmethod
    def _role_priority(tx) -> int:
        payload = getattr(tx, "payload", {}) or {}
        # Used only by unprotected benchmark protocols to model an adversarial
        # mempool/orderer that can prioritize an observed attacker transaction.
        return 0 if payload.get("role") == "attacker" else 1

    def _target_id(self, tx):
        payload = getattr(tx, "payload", {}) or {}
        value = payload.get("target_id")
        return str(value) if value else None

    def _select_frontier_closed_batch(self, items, max_txs):
        """Select a CLO-F frontier-closed batch.

        CLO-F validators refuse to sign a frontier if they have already observed
        another uncommitted transaction for one of the frontier's target ids.
        Therefore the leader must not cut a victim/attacker target group across
        block boundaries.  This policy builds the batch from complete target
        groups in first-observation order.  It may slightly exceed max_txs only
        when the first group itself is larger than max_txs; this preserves
        liveness without weakening the frontier closure rule.
        """
        items.sort(key=lambda t: (self.arrival[t.tx_id][0], t.tx_id))
        groups = []
        by_target = {}
        no_target = []
        for tx in items:
            target = self._target_id(tx)
            if not target:
                no_target.append([tx])
                continue
            by_target.setdefault(target, []).append(tx)
        # Keep groups ordered by the earliest local arrival of any member.
        groups.extend(by_target.values())
        groups.extend(no_target)
        groups.sort(key=lambda g: (min(self.arrival[t.tx_id][0] for t in g), min(t.tx_id for t in g)))
        chosen = []
        chosen_ids = set()
        for group in groups:
            group = sorted(group, key=lambda t: (self.arrival[t.tx_id][0], t.tx_id))
            if chosen and len(chosen) + len(group) > max_txs:
                continue
            for tx in group:
                if tx.tx_id not in chosen_ids:
                    chosen.append(tx)
                    chosen_ids.add(tx.tx_id)
            if len(chosen) >= max_txs:
                break
        return chosen

    def select_batch(self, max_txs, policy="FAIR_TIMESTAMP"):
        return self.select_batch_filtered(max_txs, policy=policy, predicate=None)

    def select_batch_filtered(self, max_txs, policy="FAIR_TIMESTAMP", predicate=None):
        """Select and remove a deterministic batch, optionally filtered by role.

        Cross-shard localnet nodes can hold two logically different queues at
        the same time: source-shard route transactions and contract-shard
        execution transactions.  The optional predicate lets the proposer pick
        one role without first popping and requeueing the other role, which
        avoids scheduler-induced starvation while preserving the same ordering
        policy inside the selected role.
        """
        items = list(self._tx.values())
        if predicate is not None:
            items = [tx for tx in items if predicate(tx)]
        policy = (policy or "FAIR_TIMESTAMP").upper()
        if policy == "ATTACKER_PRIORITY":
            items.sort(key=lambda t: (self._role_priority(t), self.arrival[t.tx_id][0], t.tx_id))
            chosen = items[:max_txs]
        elif policy == "FRONTIER_TARGET_CLOSURE":
            chosen = self._select_frontier_closed_batch(items, int(max_txs))
        else:
            # CLO-F/Haechi benchmark path: deterministic fair ordering by first
            # local arrival timestamp, then tx_id as a stable tie breaker.
            items.sort(key=lambda t: (self.arrival[t.tx_id][0], t.tx_id))
            chosen = items[:max_txs]
        for t in chosen:
            self._tx.pop(t.tx_id, None)
            self.arrival.pop(t.tx_id, None)
        return chosen

    def remove_many(self, tx_ids):
        for tx_id in tx_ids:
            self._tx.pop(tx_id, None)
            self.arrival.pop(tx_id, None)

    def __len__(self):
        return len(self._tx)
