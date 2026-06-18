from __future__ import annotations

import statistics
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from cross_shard.consensus.votes import Vote
from cross_shard.core.canonical import canonical_json
from cross_shard.core.genesis import DEFAULT_CHAIN_ID
from cross_shard.crypto.certificates import QuorumCertificate
from cross_shard.crypto.hashing import sha256_json
from cross_shard.crypto.keys import public_key_from_b64
from cross_shard.crypto.signing import sign_bytes, verify_signature
from cross_shard.protocols.haechi import CrossLink, beacon_order_crosslinks, crosslink_sort_key_for_tx, make_crosslink_from_receipt

PROTECTED_PROTOCOLS = {"haechi", "clof"}
FRONTIER_PROTOCOLS = {"clof"}
TX_CERT_PROTOCOLS = {"haechi", "clofnf", "clof"}
SUPPORTED_PROTOCOLS = {"ahl", "haechi", "clo", "clofnf", "clof"}


@dataclass(frozen=True)
class ProtocolSpec:
    """Protocol-level switch used by the benchmark and node validator.

    This is intentionally explicit so the experiment is not a hidden mempool
    trick: every protocol has a declared ordering rule and a declared proof
    requirement.  AHL/CLO/CLO-no-frontier are unsafe baselines.  Haechi and
    CLO-F require quorum certified first-observation timestamps; CLO-F also
    requires a signed frontier certificate for every block.
    """

    name: str
    ordering_rule: str
    tx_certificate_required: bool
    frontier_certificate_required: bool
    finality_phases: tuple[str, ...]
    benchmark_latency_class: str


def protocol_spec(name: str) -> ProtocolSpec:
    p = (name or "clof").lower()
    if p == "ahl":
        return ProtocolSpec(p, "ADVERSARIAL_MEMPOOL_PRIORITY", False, False, ("COMMIT_QC",), "low_but_unsafe")
    if p == "clo":
        return ProtocolSpec(p, "LOCAL_CROSS_SHARD_LOCK_ORDER", False, False, ("COMMIT_QC",), "low_but_unsafe")
    if p == "clofnf":
        return ProtocolSpec(p, "CERTIFIED_OBSERVATIONS_WITHOUT_FRONTIER_ABLATION", True, False, ("TX_CERT", "COMMIT_QC"), "low_but_unsafe")
    if p == "haechi":
        return ProtocolSpec(p, "POEC_GLOBAL_ORDER_AT_LEAST_ONE_CROSSLINK", True, False, ("TX_CERT", "GLOBAL_ORDER", "COMMIT_QC"), "safe_high_latency")
    if p == "clof":
        return ProtocolSpec(p, "FRONTIER_CERTIFIED_FAIR_ORDER", True, True, ("TX_CERT", "FRONTIER_QC", "COMMIT_QC"), "safe_low_latency")
    raise ValueError(f"unsupported benchmark protocol: {name}")


@dataclass
class TxObservation:
    chain_id: str
    shard_id: int
    tx_id: str
    observer_id: str
    observer_public_key: str
    observed_unix_ns: int
    logical_clock: int
    source: str
    signature: str = ""

    def signing_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("signature", None)
        return d

    def signing_bytes(self) -> bytes:
        return canonical_json(self.signing_dict())

    def sign(self, private_key) -> "TxObservation":
        self.signature = sign_bytes(private_key, self.signing_bytes())
        return self

    def verify(self, expected_public_key: str | None = None) -> bool:
        if expected_public_key is not None and self.observer_public_key != expected_public_key:
            return False
        return verify_signature(public_key_from_b64(self.observer_public_key), self.signing_bytes(), self.signature)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TxObservation":
        d = dict(d)
        if "chain_id" not in d:
            d = {"chain_id": DEFAULT_CHAIN_ID, **d}
        return cls(**d)


@dataclass
class TransactionCertificate:
    chain_id: str
    shard_id: int
    tx_id: str
    observations: list[TxObservation]
    quorum: int
    validator_public_keys: dict[str, str] | None = None
    validator_shards: dict[str, int] | None = None

    def valid(self) -> bool:
        seen: set[str] = set()
        good = 0
        for obs in self.observations:
            if obs.observer_id in seen:
                continue
            if obs.chain_id != self.chain_id or int(obs.shard_id) != int(self.shard_id) or obs.tx_id != self.tx_id:
                return False
            if self.validator_shards is not None and int(self.validator_shards.get(obs.observer_id, -1)) != int(self.shard_id):
                return False
            expected_pk = None if self.validator_public_keys is None else self.validator_public_keys.get(obs.observer_id)
            if self.validator_public_keys is not None and expected_pk is None:
                return False
            if obs.verify(expected_public_key=expected_pk):
                seen.add(obs.observer_id)
                good += 1
        return good >= int(self.quorum)

    @property
    def fair_timestamp_ns(self) -> int:
        """A deterministic fair timestamp derived from quorum witnesses.

        The median is robust to one very early/late faulty witness in the 3f+1
        case, and it remains deterministic for one- or two-validator shards used
        by the small laptop benchmark topology.
        """
        if not self.observations:
            return 0
        values = sorted(int(o.observed_unix_ns) for o in self.observations)
        return int(statistics.median(values))

    @property
    def fair_clock(self) -> int:
        if not self.observations:
            return 0
        values = sorted(int(o.logical_clock) for o in self.observations)
        return int(statistics.median(values))

    def certificate_id(self) -> str:
        return sha256_json(self.to_dict(include_validator_sets=False))

    def to_dict(self, include_validator_sets: bool = False) -> dict[str, Any]:
        d = {
            "chain_id": self.chain_id,
            "shard_id": self.shard_id,
            "tx_id": self.tx_id,
            "observations": [o.to_dict() for o in self.observations],
            "quorum": self.quorum,
            "fair_timestamp_ns": self.fair_timestamp_ns,
            "fair_clock": self.fair_clock,
        }
        if include_validator_sets:
            d["validator_public_keys"] = self.validator_public_keys
            d["validator_shards"] = self.validator_shards
        return d

    @classmethod
    def from_dict(
        cls,
        d: dict[str, Any],
        validator_public_keys: dict[str, str] | None = None,
        validator_shards: dict[str, int] | None = None,
    ) -> "TransactionCertificate":
        return cls(
            chain_id=d.get("chain_id", DEFAULT_CHAIN_ID),
            shard_id=int(d["shard_id"]),
            tx_id=d["tx_id"],
            observations=[TxObservation.from_dict(x) for x in d.get("observations", [])],
            quorum=int(d.get("quorum", 1)),
            validator_public_keys=validator_public_keys,
            validator_shards=validator_shards,
        )


@dataclass
class FrontierStatement:
    chain_id: str
    protocol: str
    shard_id: int
    height: int
    previous_hash: str
    tx_ids: list[str]
    tx_certificate_ids: list[str]
    certified_frontier_ns: int
    mempool_root: str
    # Benchmark-visible closure for adversarial victim/attacker pairs.
    # Validators refuse to sign a frontier if they have an uncommitted tx with
    # the same target_id that the proposed frontier omits.  This makes the
    # frontier certificate a real exclusion proof for front-running workloads
    # instead of a signature over only the block's included tx ids.
    target_ids: list[str] = field(default_factory=list)

    def object_id(self) -> str:
        return sha256_json(asdict(self))

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["object_id"] = self.object_id()
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "FrontierStatement":
        d = dict(d)
        d.pop("object_id", None)
        d.setdefault("target_ids", [])
        return cls(**d)


@dataclass
class FrontierCertificate:
    statement: FrontierStatement
    votes: list[Vote]
    quorum: int
    validator_public_keys: dict[str, str] | None = None
    validator_shards: dict[str, int] | None = None

    def valid(self) -> bool:
        if self.statement.protocol != "clof":
            return False
        if self.statement.height <= 0:
            return False
        if self.statement.certified_frontier_ns < 0:
            return False
        qc = QuorumCertificate(
            "FRONTIER",
            self.statement.chain_id,
            self.statement.shard_id,
            self.statement.height,
            self.statement.object_id(),
            self.votes,
            quorum=self.quorum,
            validator_public_keys=self.validator_public_keys,
            validator_shards=self.validator_shards,
        )
        return qc.valid()

    def to_dict(self, include_validator_sets: bool = False) -> dict[str, Any]:
        d = {
            "statement": self.statement.to_dict(),
            "votes": [asdict(v) for v in self.votes],
            "quorum": self.quorum,
        }
        if include_validator_sets:
            d["validator_public_keys"] = self.validator_public_keys
            d["validator_shards"] = self.validator_shards
        return d

    @classmethod
    def from_dict(
        cls,
        d: dict[str, Any],
        validator_public_keys: dict[str, str] | None = None,
        validator_shards: dict[str, int] | None = None,
    ) -> "FrontierCertificate":
        from cross_shard.consensus.votes import vote_from_dict

        return cls(
            statement=FrontierStatement.from_dict(d["statement"]),
            votes=[vote_from_dict(v) for v in d.get("votes", [])],
            quorum=int(d.get("quorum", 1)),
            validator_public_keys=validator_public_keys,
            validator_shards=validator_shards,
        )


def mempool_root_for_tx_ids(tx_ids: list[str]) -> str:
    return sha256_json({"tx_ids": sorted(tx_ids)})


def validate_protocol_metadata(
    *,
    protocol: str,
    chain_id: str,
    shard_id: int,
    height: int,
    previous_hash: str,
    tx_ids: list[str],
    protocol_metadata: dict[str, Any] | None,
    txs: list[dict[str, Any]] | None = None,
    quorum: int,
    validator_public_keys: dict[str, str],
    validator_shards: dict[str, int],
) -> tuple[bool, str]:
    spec = protocol_spec(protocol)
    meta = protocol_metadata or {}
    meta_protocol = (meta.get("protocol") or protocol).lower()
    if meta_protocol != spec.name:
        return False, f"protocol metadata mismatch: {meta_protocol} != {spec.name}"

    if spec.name == "ahl":
        ahl = meta.get("ahl_attested_consensus") or {}
        if ahl.get("model") != "AHL_ATTESTED_APPEND_ONLY_LOG":
            return False, "missing AHL attested append-only log proof"
        entries = ahl.get("entries") or []
        phases = {e.get("phase") for e in entries if isinstance(e, dict)}
        if not {"pre_prepare", "prepare", "commit"}.issubset(phases):
            return False, "incomplete AHL attested log phases"

    certs_by_tx: dict[str, TransactionCertificate] = {}
    raw_certs = meta.get("tx_certificates") or {}
    if spec.tx_certificate_required:
        if set(raw_certs.keys()) != set(tx_ids):
            missing = sorted(set(tx_ids) - set(raw_certs.keys()))
            extra = sorted(set(raw_certs.keys()) - set(tx_ids))
            return False, f"tx certificate set mismatch missing={missing[:3]} extra={extra[:3]}"
        for tx_id in tx_ids:
            cert = TransactionCertificate.from_dict(raw_certs[tx_id], validator_public_keys, validator_shards)
            if int(cert.shard_id) != int(shard_id) or cert.chain_id != chain_id or cert.tx_id != tx_id:
                return False, f"tx certificate identity mismatch for {tx_id}"
            if int(cert.quorum) != int(quorum):
                return False, f"tx certificate quorum mismatch for {tx_id}"
            if not cert.valid():
                return False, f"invalid transaction certificate for {tx_id}"
            certs_by_tx[tx_id] = cert
        # Haechi and CLO-F enforce certified fair order.  For intra-shard
        # transactions the order key is the destination-shard transaction
        # certificate.  For cross-shard transactions, however, the fair order is
        # already established by the source shard's committed route block and
        # carried to the destination as a compact COMMIT-QC receipt.  The
        # destination must validate the same source-route order that the
        # proposer uses; otherwise honest blocks are rejected whenever receipt
        # arrival order differs from the source block order.
        #
        # CLO-F-no-frontier carries observation certificates but deliberately
        # does not enforce the frontier-bound order; this is the ablation that
        # should remain front-runnable in Benchmark 1.
        if spec.name in {"haechi", "clof"}:
            cross_receipts = meta.get("cross_shard_receipts") or {}

            def _protected_order_key(tx_id: str):
                cert = certs_by_tx[tx_id]
                receipt = cross_receipts.get(tx_id)
                if isinstance(receipt, dict) and receipt.get("source_block_kind") == "cross_route_source":
                    source_ids = list(receipt.get("source_tx_ids") or [])
                    source_idx = receipt.get("source_tx_index")
                    if source_idx is None:
                        try:
                            source_idx = source_ids.index(tx_id)
                        except ValueError:
                            source_idx = len(source_ids)
                    source_ts = int(receipt.get("source_block_timestamp_ns") or cert.fair_timestamp_ns)
                    return (
                        source_ts,
                        int(receipt.get("source_shard", shard_id)),
                        int(receipt.get("source_height", 0)),
                        int(source_idx),
                        cert.fair_timestamp_ns,
                        cert.fair_clock,
                        tx_id,
                    )
                return (
                    cert.fair_timestamp_ns,
                    int(shard_id),
                    0,
                    0,
                    cert.fair_timestamp_ns,
                    cert.fair_clock,
                    tx_id,
                )

            ordered = sorted(tx_ids, key=_protected_order_key)
            if ordered != tx_ids:
                return False, "block transaction order violates protected source-route fair order"
    else:
        # Unsafe baselines must not pretend they used CLO-F proof material.
        if raw_certs:
            return False, "unsafe baseline block unexpectedly contains transaction certificates"

    if spec.name == "haechi":
        ordering = meta.get("haechi_global_order") or {}
        expected_ids = [certs_by_tx[tx_id].certificate_id() for tx_id in tx_ids]
        if ordering.get("ordered_tx_ids") != tx_ids:
            return False, "Haechi order metadata does not match block order"
        if ordering.get("ordered_certificate_ids") != expected_ids:
            return False, "Haechi order does not bind transaction certificates"
        block_kind = meta.get("block_kind", "execution")
        if block_kind == "cross_route_source":
            if ordering.get("model") != "PROCESS_ONLY_NOT_EXECUTION":
                return False, "Haechi processing block must not claim execution ordering"
            cl_meta = meta.get("haechi_crosslink") or {}
            if cl_meta.get("model") != "PROCESS_PHASE_CROSSLINK_SOURCE":
                return False, "missing Haechi processing-phase CrossLink metadata"
        else:
            if ordering.get("model") != "POEC_CROSSLINK_AT_LEAST_ONE":
                return False, "missing Haechi POEC CrossLink ordering phase"
            cross_receipts = meta.get("cross_shard_receipts") or {}
            if set(cross_receipts.keys()) != set(tx_ids):
                return False, "Haechi execution requires CrossLink receipts for every tx"
            try:
                crosslinks = [make_crosslink_from_receipt(cross_receipts[tx_id]) for tx_id in tx_ids]
            except Exception as exc:
                return False, f"bad Haechi CrossLink receipt: {exc}"
            for cl in crosslinks:
                if not cl.valid_commit_qc(validator_public_keys=validator_public_keys, validator_shards=validator_shards):
                    return False, "invalid Haechi CrossLink commit QC"
            expected_order = sorted(tx_ids, key=lambda tx_id: crosslink_sort_key_for_tx(tx_id, cross_receipts[tx_id]))
            if expected_order != tx_ids:
                return False, "Haechi execution order violates CrossLink global order"

    raw_frontier = meta.get("frontier_certificate")
    if spec.frontier_certificate_required:
        if not raw_frontier:
            return False, "missing CLO-F frontier certificate"
        frontier = FrontierCertificate.from_dict(raw_frontier, validator_public_keys, validator_shards)
        st = frontier.statement
        if st.chain_id != chain_id or int(st.shard_id) != int(shard_id) or int(st.height) != int(height):
            return False, "frontier statement identity mismatch"
        if st.previous_hash != previous_hash:
            return False, "frontier previous hash mismatch"
        if st.tx_ids != tx_ids:
            return False, "frontier tx list mismatch"
        if st.mempool_root != mempool_root_for_tx_ids(tx_ids):
            return False, "frontier mempool root mismatch"
        expected_cert_ids = [certs_by_tx[tx_id].certificate_id() for tx_id in tx_ids]
        if st.tx_certificate_ids != expected_cert_ids:
            return False, "frontier does not bind transaction certificates"
        if txs is not None:
            expected_targets = sorted({
                str((tx.get("payload", {}) or {}).get("target_id"))
                for tx in txs
                if (tx.get("payload", {}) or {}).get("target_id")
            })
            if sorted(st.target_ids or []) != expected_targets:
                return False, "frontier target set mismatch"
        expected_frontier = max((certs_by_tx[tx_id].fair_timestamp_ns for tx_id in tx_ids), default=0)
        if int(st.certified_frontier_ns) != int(expected_frontier):
            return False, "frontier timestamp mismatch"
        if int(frontier.quorum) != int(quorum):
            return False, "frontier quorum mismatch"
        if not frontier.valid():
            return False, "invalid frontier quorum certificate"
    else:
        if raw_frontier:
            return False, "non-CLO-F protocol unexpectedly contains a frontier certificate"

    return True, "ok"
