"""In-memory scene checks for the local planner. No screen data is persisted."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class Observation:
    frame: Any
    seq: int
    captured_ms: int
    input_revision: int
    received_at: float


def _thumbnail(frame: Any) -> bytes:
    # PyAV planes may have row padding. Skip it so padding never affects decisions.
    gray = frame.reformat(width=192, height=108, format="gray")
    plane = gray.planes[0]
    raw = bytes(plane)
    return b"".join(raw[i:i + 192] for i in range(0, 108 * plane.line_size, plane.line_size))


def scene_changed(before: Any, after: Any) -> bool:
    """Reject major scene changes and localized changes such as a new dialog.

    A heuristic for invalidating plans, never proof of a successful operation.
    """
    if before is None or after is None:
        return True
    if before is after:
        return False
    if (before.width, before.height) != (after.width, after.height):
        return True
    a, b = _thumbnail(before), _thumbnail(after)
    changed = 0
    tiles = [0] * (16 * 9)
    for index, (x, y) in enumerate(zip(a, b, strict=True)):
        if abs(x - y) < 32:
            continue
        changed += 1
        tile = (index // 192 // 12) * 16 + (index % 192 // 12)
        tiles[tile] += 1
        if changed >= 415 or tiles[tile] >= 48:
            return True
    return False


def receipt(step: int, results: list[dict], expected: int) -> str:
    """Keep observed outcomes distinct from proposed actions in planner history."""
    ok = sum(bool(item.get("ok")) for item in results)
    return f"第{step}轮：发送{expected}条，确认执行{ok}条，未确认或失败{expected - ok}条。"
