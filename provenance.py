"""Real-time directed provenance graph powered by NetworkX with React Flow export."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Set

import networkx as nx
from sqlalchemy.orm import Session

from .database import ProvenanceEdgeModel, ProvenanceNodeModel, jdump, jload


class ProvenanceService:
    """Tracks full data, tool, agent-transfer, decoy, and incident provenance using NetworkX."""

    def add_node(
        self,
        db: Session,
        node_id: str,
        node_type: str,
        label: str,
        status: str = "OK",
        classification: str = "INTERNAL",
        metadata: Dict[str, Any] | None = None,
    ) -> None:
        existing = db.query(ProvenanceNodeModel).filter(ProvenanceNodeModel.node_id == node_id).first()
        if existing:
            existing.label = label
            existing.status = status
            existing.classification = classification
            existing.metadata_json = jdump(metadata or jload(existing.metadata_json, {}))
        else:
            db.add(
                ProvenanceNodeModel(
                    node_id=node_id,
                    node_type=node_type,
                    label=label,
                    status=status,
                    classification=classification,
                    metadata_json=jdump(metadata or {}),
                    created_at=time.time(),
                )
            )
        db.commit()

    def update_status(self, db: Session, node_id: str, status: str) -> None:
        row = db.query(ProvenanceNodeModel).filter(ProvenanceNodeModel.node_id == node_id).first()
        if row:
            row.status = status
            db.commit()

    def add_edge(
        self,
        db: Session,
        source_id: str,
        target_id: str,
        relation: str,
        metadata: Dict[str, Any] | None = None,
    ) -> None:
        existing = (
            db.query(ProvenanceEdgeModel)
            .filter(
                ProvenanceEdgeModel.source_id == source_id,
                ProvenanceEdgeModel.target_id == target_id,
                ProvenanceEdgeModel.relation == relation,
            )
            .first()
        )
        if not existing:
            db.add(
                ProvenanceEdgeModel(
                    source_id=source_id,
                    target_id=target_id,
                    relation=relation,
                    metadata_json=jdump(metadata or {}),
                    created_at=time.time(),
                )
            )
            db.commit()

    def build_nx_graph(self, db: Session) -> nx.DiGraph:
        g = nx.DiGraph()
        for n in db.query(ProvenanceNodeModel).order_by(ProvenanceNodeModel.created_at.asc()).all():
            g.add_node(
                n.node_id,
                node_type=n.node_type,
                label=n.label,
                status=n.status,
                classification=n.classification,
                metadata=jload(n.metadata_json, {}),
                created_at=n.created_at,
            )
        for e in db.query(ProvenanceEdgeModel).order_by(ProvenanceEdgeModel.edge_id.asc()).all():
            g.add_edge(
                e.source_id,
                e.target_id,
                relation=e.relation,
                metadata=jload(e.metadata_json, {}),
                created_at=e.created_at,
            )
        return g

    def trace_affected(self, db: Session, node_id: str) -> Dict[str, Any]:
        g = self.build_nx_graph(db)
        if node_id not in g:
            return {"node_id": node_id, "upstream": [], "downstream": [], "affected_sessions": [], "affected_tasks": []}
        ancestors = sorted(list(nx.ancestors(g, node_id)))
        descendants = sorted(list(nx.descendants(g, node_id)))
        all_nodes: Set[str] = {node_id} | set(ancestors) | set(descendants)

        sessions: List[str] = []
        tasks: List[str] = []
        for nid in all_nodes:
            attrs = g.nodes[nid]
            meta = attrs.get("metadata", {})
            if attrs.get("node_type") == "session":
                sid = meta.get("session_id") or nid.replace("session:", "")
                if sid not in sessions:
                    sessions.append(sid)
            if meta.get("task_id") and meta["task_id"] not in tasks:
                tasks.append(meta["task_id"])

        return {
            "node_id": node_id,
            "upstream": ancestors,
            "downstream": descendants,
            "affected_sessions": sessions,
            "affected_tasks": tasks,
        }

    def export_react_flow(self, db: Session) -> Dict[str, Any]:
        """Exports positioned nodes and styled edges ready for React Flow rendering."""
        g = self.build_nx_graph(db)

        # Clean left-to-right column layout by semantic role
        col_map = {
            "controller": 0,
            "document": 0,
            "session": 1,
            "data": 2,
            "decoy": 2,
            "tool_call": 3,
            "message": 3,
            "gateway": 4,
            "incident": 5,
        }
        buckets: Dict[int, List[str]] = {i: [] for i in range(6)}
        for nid, attrs in g.nodes(data=True):
            col = col_map.get(attrs.get("node_type", "data"), 2)
            buckets[col].append(nid)

        compromised_statuses = {"BLOCK", "ISOLATED", "TRIGGERED", "INCIDENT", "COMPROMISED"}
        infra_types = {"controller", "gateway"}

        affected_nodes: Set[str] = set()
        for nid, attrs in g.nodes(data=True):
            if attrs.get("node_type") in infra_types:
                continue
            if attrs.get("status") in compromised_statuses:
                affected_nodes.add(nid)

        # Propagate compromise ONLY along attack/taint lineage (never poisoning ALLOW events, ARMED decoys, or infrastructure)
        seeds = list(affected_nodes)
        for nid in seeds:
            ntype = g.nodes[nid].get("node_type")
            if ntype in {"tool_call", "incident", "data", "document"}:
                for anc in nx.ancestors(g, nid):
                    anc_attrs = g.nodes[anc]
                    anc_type = anc_attrs.get("node_type")
                    if anc_type in infra_types:
                        continue
                    if anc_type == "decoy" and anc_attrs.get("status") != "TRIGGERED":
                        continue
                    if anc_type == "tool_call" and anc_attrs.get("status") == "ALLOW":
                        continue
                    # Keep recovered sessions safe unless currently isolated
                    if anc_type == "session" and anc_attrs.get("status") != "ISOLATED":
                        continue
                    affected_nodes.add(anc)
                for desc in nx.descendants(g, nid):
                    desc_attrs = g.nodes[desc]
                    if desc_attrs.get("node_type") in infra_types:
                        continue
                    if desc_attrs.get("node_type") == "tool_call" and desc_attrs.get("status") == "ALLOW":
                        continue
                    affected_nodes.add(desc)

        rf_nodes: List[Dict[str, Any]] = []
        for col, nids in buckets.items():
            for idx, nid in enumerate(nids):
                attrs = g.nodes[nid]
                is_affected = nid in affected_nodes
                rf_nodes.append(
                    {
                        "id": nid,
                        "type": "default",
                        "position": {"x": col * 255 + 24, "y": idx * 96 + 32},
                        "data": {
                            "label": attrs["label"],
                            "node_type": attrs["node_type"],
                            "status": attrs["status"],
                            "classification": attrs["classification"],
                            "metadata": attrs["metadata"],
                            "created_at": attrs["created_at"],
                            "is_affected": is_affected,
                        },
                    }
                )

        rf_edges: List[Dict[str, Any]] = []
        for idx, (u, v, attrs) in enumerate(g.edges(data=True)):
            rel = attrs.get("relation", "LINK")
            u_type = g.nodes[u].get("node_type") if u in g else ""
            v_type = g.nodes[v].get("node_type") if v in g else ""
            v_status = g.nodes[v].get("status") if v in g else ""
            u_status = g.nodes[u].get("status") if u in g else ""
            edge_affected = (
                rel in {"MATCHED_DECOY", "HIT_DECOY_TOOL", "TRIGGERED_INCIDENT", "CONTAINED", "TRANSFERRED_TAINT"}
                or (u in affected_nodes and v in affected_nodes and v_type not in infra_types)
                or (u_status == "BLOCK" and v_type == "gateway" and rel == "VERIFIED_BY")
                or (u_type == "session" and v_status == "BLOCK")
                or (u_status == "COMPROMISED" and v_type == "session")
            )
            rf_edges.append(
                {
                    "id": f"e-{idx}-{u}-{v}",
                    "source": u,
                    "target": v,
                    "label": rel,
                    "animated": edge_affected,
                    "data": {
                        "relation": rel,
                        "metadata": attrs.get("metadata", {}),
                        "is_affected": edge_affected,
                    },
                }
            )

        return {
            "nodes": rf_nodes,
            "edges": rf_edges,
            "stats": {
                "node_count": g.number_of_nodes(),
                "edge_count": g.number_of_edges(),
                "affected_count": len(affected_nodes),
                "has_cycle": not nx.is_directed_acyclic_graph(g) if g.number_of_nodes() > 0 else False,
            },
        }
