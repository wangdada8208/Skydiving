import unittest
from types import SimpleNamespace
from skydiving.visual_context import receipt, scene_changed


class Frame:
    width = 192
    height = 108

    def __init__(self):
        self.data = bytearray(192 * 108)

    def reformat(self, **kwargs):
        class Plane(bytes):
            line_size = 192
        return SimpleNamespace(planes=[Plane(self.data)])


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
