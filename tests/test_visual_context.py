import unittest
from types import SimpleNamespace
from skydiving.visual_context import receipt, scene_changed, scene_invalidates_plan


class Frame:
    width = 192
    height = 108

    def __init__(self):
        self.data = bytearray(192 * 108)

    def reformat(self, **kwargs):
        class Plane(bytes):
            line_size = 192
        return SimpleNamespace(planes=[Plane(self.data)])


def _with_hot_tile(tile_x: int, tile_y: int) -> Frame:
    f = Frame()
    for dy in range(10):
        y = tile_y * 12 + dy
        start = y * 192 + tile_x * 12
        f.data[start:start + 10] = bytes([255]) * 10
    return f


class VisualContextTests(unittest.TestCase):
    def test_noise_and_dialog(self):
        old, new = Frame(), Frame()
        new.data[:] = bytes([5]) * len(new.data)
        new.data[0] = 255
        self.assertFalse(scene_changed(old, new))
        for y in range(10):
            new.data[192*y:192*y+10] = bytes([255]) * 10
        self.assertTrue(scene_changed(old, new))

    def test_resize_and_no_frame(self):
        new = Frame()
        new.width += 1
        self.assertTrue(scene_changed(Frame(), new))
        self.assertTrue(scene_changed(Frame(), None))

    def test_receipt_distinguishes_missing_results(self):
        text = receipt(1, [{"ok": True}, {"ok": False}], 3)
        self.assertIn("确认执行1条", text)
        self.assertIn("未确认或失败2条", text)

    def test_localized_animation_ignores_keyboard_empty_and_distant_click(self):
        old = Frame()
        animated = _with_hot_tile(0, 0)
        self.assertTrue(scene_changed(old, animated))

        self.assertFalse(scene_invalidates_plan(old, animated, [{"type": "computer.press", "key": "return"}])[0])
        self.assertFalse(scene_invalidates_plan(old, animated, [])[0])
        distant_click = [
            {"type": "computer.move", "x": {"absolute": 1000}, "y": {"absolute": 550}},
            {"type": "computer.click", "button": "left"},
        ]
        self.assertFalse(scene_invalidates_plan(old, animated, distant_click, frame_size=(1184, 604))[0])

    def test_localized_change_near_click_invalidates(self):
        old = Frame()
        animated = _with_hot_tile(5, 4)
        near_click = [
            {"type": "computer.move", "x": {"absolute": 450}, "y": {"absolute": 300}},
            {"type": "computer.click", "button": "left"},
        ]
        self.assertTrue(scene_invalidates_plan(old, animated, near_click, frame_size=(1184, 604))[0])

    def test_major_scene_change_always_invalidates(self):
        old = Frame()
        new = Frame()
        new.data[:] = bytes([200]) * len(new.data)
        self.assertTrue(scene_invalidates_plan(old, new, [{"type": "computer.press", "key": "return"}])[0])
        self.assertTrue(scene_invalidates_plan(old, new, [])[0])
