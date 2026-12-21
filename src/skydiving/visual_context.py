"""In-memory scene checks for the local planner. No screen data is persisted."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class Observation:
    frame: Any
    seq: int
    captured_ms: int
    input_revision: int
    received_at: float


_NON_POINTER_COMMANDS = frozenset({
    "computer.press",
    "computer.hold",
    "computer.release",
    "computer.hotkey",
    "computer.text",
    "computer.sleep",
    "computer.wait",
    "press",
    "hold",
    "release",
    "hotkey",
    "text",
    "sleep",
    "wait",
})


def _thumbnail(frame: Any) -> bytes:
    # PyAV planes may have row padding. Skip it so padding never affects decisions.
    gray = frame.reformat(width=192, height=108, format="gray")
    plane = gray.planes[0]
    raw = bytes(plane)
    return b"".join(raw[i:i + 192] for i in range(0, 108 * plane.line_size, plane.line_size))


def scene_diff(before: Any, after: Any) -> tuple[int, int, set[tuple[int, int]]]:
    """Return ``(changed_pixels, max_tile_pixels, hot_tiles)`` on a 192x108 (16x9 tiles) grid."""
    if before is None or after is None:
        return (192 * 108, 144, set())
    if before is after:
        return (0, 0, set())
    if (before.width, before.height) != (after.width, after.height):
        return (192 * 108, 144, set())
    a, b = _thumbnail(before), _thumbnail(after)
    changed = 0
    tiles = [0] * (16 * 9)
    for index, (x, y) in enumerate(zip(a, b, strict=True)):
        if abs(x - y) < 32:
            continue
        changed += 1
        tile = (index // 192 // 12) * 16 + (index % 192 // 12)
        tiles[tile] += 1
    hot_tiles = {(idx % 16, idx // 16) for idx, count in enumerate(tiles) if count >= 48}
    return (changed, max(tiles), hot_tiles)


def scene_changed(before: Any, after: Any) -> bool:
    """Reject major scene changes and localized changes such as a new dialog.

    A heuristic for invalidating plans, never proof of a successful operation.
    """
    changed, max_tile, _hot = scene_diff(before, after)
    return changed >= 415 or max_tile >= 48


def _extract_abs_point(cmd: Mapping[str, Any]) -> tuple[float, float] | None:
    rx = cmd.get("x")
    ry = cmd.get("y")
    if isinstance(rx, Mapping) and isinstance(ry, Mapping):
        ax, ay = rx.get("absolute"), ry.get("absolute")
        if (
            isinstance(ax, (int, float)) and not isinstance(ax, bool)
            and isinstance(ay, (int, float)) and not isinstance(ay, bool)
        ):
            return (float(ax), float(ay))
    return None


def scene_invalidates_plan(
    before: Any,
    after: Any,
    commands: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...] = (),
    *,
    frame_size: tuple[int, int] | None = None,
) -> tuple[bool, int, int, int]:
    """Return ``(invalidated, changed_px, max_tile_px, hot_tile_count)``.

    Major scene switches (>=10% of pixels or >=12 hot tiles) always invalidate.
    Small localized animations (spinners, rotating album art, progress bars) only
    invalidate when a pointer action targets the changed or adjacent tile, or when
    a pointer action has no explicit absolute coordinates.
    """
    if before is None or after is None:
        return (True, 20736, 144, 144)
    if before is not after and (before.width, before.height) != (after.width, after.height):
        return (True, 20736, 144, 144)
    changed, max_tile, hot_tiles = scene_diff(before, after)
    hot_count = len(hot_tiles)
    if changed < 415 and max_tile < 48:
        return (False, changed, max_tile, hot_count)
    if changed >= 2074 or hot_count >= 12:
        return (True, changed, max_tile, hot_count)
    if not commands:
        return (False, changed, max_tile, hot_count)
    if all(str(cmd.get("type") or "").strip().lower() in _NON_POINTER_COMMANDS for cmd in commands):
        return (False, changed, max_tile, hot_count)

    targets: list[tuple[float, float]] = []
    has_explicit_move = False
    for cmd in commands:
        ct = str(cmd.get("type") or "").strip().lower()
        if ct in _NON_POINTER_COMMANDS:
            continue
        if ct in ("computer.move", "move"):
            pt = _extract_abs_point(cmd)
            if pt is None:
                return (True, changed, max_tile, hot_count)
            targets.append(pt)
            has_explicit_move = True
        elif ct in ("computer.drag", "drag"):
            frm = cmd.get("from")
            to = cmd.get("to")
            if isinstance(frm, Mapping) and isinstance(to, Mapping):
                fx, fy = frm.get("x"), frm.get("y")
                tx, ty = to.get("x"), to.get("y")
                if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (fx, fy, tx, ty)):
                    targets.append((float(fx), float(fy)))
                    targets.append((float(tx), float(ty)))
                    continue
            if not has_explicit_move:
                return (True, changed, max_tile, hot_count)
        elif ct in ("computer.click", "click", "computer.double_click", "double_click"):
            if not has_explicit_move:
                return (True, changed, max_tile, hot_count)
        else:
            return (True, changed, max_tile, hot_count)

    if not targets or not frame_size or frame_size[0] <= 0 or frame_size[1] <= 0:
        return (True, changed, max_tile, hot_count)

    fw, fh = float(frame_size[0]), float(frame_size[1])
    for px, py in targets:
        tx = min(15, max(0, int(px * 16.0 / fw)))
        ty = min(8, max(0, int(py * 9.0 / fh)))
        if any(abs(hx - tx) <= 1 and abs(hy - ty) <= 1 for hx, hy in hot_tiles):
            return (True, changed, max_tile, hot_count)
    return (False, changed, max_tile, hot_count)


def receipt(step: int, results: list[dict], expected: int) -> str:
    """Keep observed outcomes distinct from proposed actions in planner history."""
    ok = sum(bool(item.get("ok")) for item in results)
    return f"第{step}轮：发送{expected}条，确认执行{ok}条，未确认或失败{expected - ok}条。"
