"""Graph feed API contracts (P5-01)."""

from __future__ import annotations

from pydantic import BaseModel


class GraphNode(BaseModel):
    id: str
    type: str
    label: str
    truncated: bool  # degree_total > neighbours rendered → "showing N of M" applies
    degree_total: int


class GraphEdge(BaseModel):
    id: str
    src_type: str
    src_id: str
    dst_type: str
    dst_id: str
    edge_type: str
    confidence: str
    review_state: str


class GraphResponse(BaseModel):
    root_id: str
    depth: int
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    truncated: bool
