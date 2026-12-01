"""TLP clearance filtering (P1-05 criterion 4).

Enforcement point: app/core/tlp.py — the single named helper every service read/export path
must pass records through before returning them to a principal. CLEAR < GREEN < AMBER < RED;
a user sees records marked at or below their own clearance.
"""

from __future__ import annotations

import pytest


def test_rank_ordering() -> None:
    from app.core.tlp import rank

    assert rank("CLEAR") < rank("GREEN") < rank("AMBER") < rank("RED")


@pytest.mark.parametrize(
    ("record_tlp", "clearance", "visible"),
    [
        ("CLEAR", "CLEAR", True),
        ("GREEN", "GREEN", True),
        ("AMBER", "GREEN", False),
        ("RED", "AMBER", False),
        ("RED", "RED", True),
        ("GREEN", "RED", True),
    ],
)
def test_passes_clearance(record_tlp: str, clearance: str, visible: bool) -> None:
    from app.core.tlp import passes_clearance

    assert passes_clearance(record_tlp, clearance) is visible


def test_unknown_markings_rejected() -> None:
    from app.core.tlp import passes_clearance

    with pytest.raises(ValueError):
        passes_clearance("PINK", "RED")
    with pytest.raises(ValueError):
        passes_clearance("CLEAR", "BLUE")


def test_filter_by_clearance_fixture_data() -> None:
    from app.core.tlp import filter_by_clearance

    records = [
        {"id": 1, "tlp": "CLEAR"},
        {"id": 2, "tlp": "GREEN"},
        {"id": 3, "tlp": "AMBER"},
        {"id": 4, "tlp": "RED"},
    ]
    analyst = filter_by_clearance(records, clearance="AMBER")
    assert [r["id"] for r in analyst] == [1, 2, 3]
    reader = filter_by_clearance(records, clearance="CLEAR")
    assert [r["id"] for r in reader] == [1]


def test_records_without_marking_are_refused() -> None:
    """Fail closed: an unmarked record must never leak through a filtered read."""
    from app.core.tlp import filter_by_clearance

    with pytest.raises(ValueError):
        filter_by_clearance([{"id": 9}], clearance="RED")
