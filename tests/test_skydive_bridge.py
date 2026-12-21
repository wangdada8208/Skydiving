"""Offline integration checks for the visual planner. No sockets, desktop or API keys."""
import asyncio
import unittest
from unittest.mock import AsyncMock, Mock, patch

try:
    import av
except ImportError:
    av = None
from skydiving import skydive_bridge as bridge


def image(value=48):
    frame = av.VideoFrame(640, 360, "yuv420p")
    for i, plane in enumerate(frame.planes):
        plane.update(bytes([128 if i else value]) * plane.buffer_size)
    return frame


CLICK = ({"done": False, "commands": [{"type": "computer.click", "button": "left"}]}, "test")
DONE = ({"done": True, "commands": [], "summary": "目标已出现"}, "test")


@unittest.skipIf(av is None, "requires PyAV")
class BridgeTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.session = s = bridge._BridgeSession(
            "test", offer_env=bridge.SkydiveOfferEnvelope("", "raw_sdp"),
            upstream_endpoint="", upstream_dialect="", upstream_scheme="", upstream_token="",
            upstream_model="", log_fn=None,
        )
        self.frames = asyncio.Queue()
        self.track = asyncio.create_task(s._capture_downstream_video(Mock(recv=self.frames.get)))
        self.addAsyncCleanup(self.stop)
        s._active_action_id = "test"
        s._step_refresh_delay_s = 0.08
        s._set_status_label = Mock()
        s._start_store_task = Mock(return_value="test")
        s._finish_store_task = Mock()
        s._emit_task_finish_if_known = Mock()
        s.send_skydive_commands = AsyncMock(return_value=[{"ok": True}])
        await self.push()

    async def stop(self):
        await self.session.close()
        self.assertIsNone(self.session._observation)
        self.track.cancel()
        await asyncio.gather(self.track, return_exceptions=True)

    async def push(self, value=48):
        self.frames.put_nowait(image(value))
        await asyncio.sleep(0)
        self.assertFalse(self.track.done())

    async def run_task(self, plans):
        with patch.object(bridge, "call_vision_planner", side_effect=plans) as planner:
            await self.session._execute_single_action(
                gen=0, source="local", call_id="test", instruction="测试", task_id="t")
            return planner

    async def test_continuous_frames(self):
        for i in range(8):
            await self.push(i)
        self.assertEqual(self.session._observation.seq, 9)

    async def test_stale_not_replayed(self):
        s = self.session
        s.send_skydive_commands.return_value = [{"ok": False, "code": "stale_context"}]
        await self.run_task([CLICK])
        s.send_skydive_commands.assert_awaited_once()
        s._emit_task_finish_if_known.assert_not_called()

    async def test_execution_requires_new_frame_even_on_fast_path(self):
        s = self.session
        self.assertFalse(await s._wait_between_steps(action_gen=0, after_ntp_ms=0,
            after_cached_frame_seq=1, already_slept_ms=1000, frames_refreshed_during_batch=True))
        await self.run_task([CLICK])
        s._emit_task_finish_if_known.assert_not_called()
        self.assertIn("未收到", s._session_task_memory[-1])

    async def test_change_while_planning(self):
        loop = asyncio.get_running_loop()
        def planner(*args, **kwargs):
            if self.session.video_frames == 1:
                asyncio.run_coroutine_threadsafe(self.push(192), loop).result(2)
                return CLICK
            return DONE
        calls = await self.run_task(planner)
        self.assertEqual(calls.call_count, 2)
        self.session.send_skydive_commands.assert_not_called()

    async def test_continuous_changes_bound_replanning(self):
        loop = asyncio.get_running_loop()
        def planner(*args, **kwargs):
            color = 220 if self.session.video_frames % 2 else 48
            asyncio.run_coroutine_threadsafe(self.push(color), loop).result(2)
            return CLICK
        calls = await self.run_task(planner)
        self.assertEqual(calls.call_count, 3)
        self.session.send_skydive_commands.assert_not_called()
        self.session._emit_task_finish_if_known.assert_not_called()

    async def test_unchanged_new_frame_preserves_original_capture_time(self):
        loop = asyncio.get_running_loop()
        captured = self.session._observation.captured_ms
        def planner(*args, **kwargs):
            asyncio.run_coroutine_threadsafe(self.push(), loop).result(2)
            return CLICK
        self.session.send_skydive_commands.return_value = []
        await self.run_task(planner)
        self.assertEqual(self.session.send_skydive_commands.call_args.kwargs["input_video_capture_ntp_ms"], captured)

    async def test_no_video_after_disconnect(self):
        self.track.cancel()
        await asyncio.gather(self.track, return_exceptions=True)
        calls = await self.run_task([CLICK])
        calls.assert_not_called()
        self.session.send_skydive_commands.assert_not_called()
        self.session._emit_task_finish_if_known.assert_not_called()

    async def test_interrupt(self):
        loop = asyncio.get_running_loop()
        def planner(*args, **kwargs):
            loop.call_soon_threadsafe(self.session.mark_nack_fence)
            return CLICK
        await self.run_task(planner)
        self.session.send_skydive_commands.assert_not_called()
        self.session._emit_task_finish_if_known.assert_not_called()

    async def test_verification_and_followup(self):
        s = self.session
        first = s._observation.captured_ms
        async def send(*args, **kwargs):
            self.assertEqual(kwargs["input_video_capture_ntp_ms"], first)
            async def update():
                await asyncio.sleep(0.05)
                await self.push(200)
            self.update = asyncio.create_task(update())
            return [{"ok": True}]
        s.send_skydive_commands.side_effect = send
        planner = await self.run_task([CLICK, DONE])
        await self.update
        self.assertEqual(planner.call_count, 2)
        self.assertIn("确认执行1条", planner.call_args.kwargs["conversation_turns"][0]["result_summary"])
        s._emit_task_finish_if_known.assert_called_once()
        followup = await self.run_task([DONE])
        self.assertIn("目标已出现", followup.call_args.kwargs["session_task_memory"][0])

    async def test_timeout_or_missing_receipt(self):
        for result in ([], [{"ok": False, "code": "timeout"}]):
            self.session.send_skydive_commands.return_value = result
            await self.run_task([CLICK])
            self.session._emit_task_finish_if_known.assert_not_called()

    async def test_invalid_plan_never_completed(self):
        for text in ("", "malformed", "{}", '{"done":false,"commands":[]}'):
            self.assertFalse(bridge.parse_planner_json(text)["done"])
        await self.run_task([({"done": False, "commands": []}, "test")])
        self.session._emit_task_finish_if_known.assert_not_called()
        self.assertEqual(self.session._finish_store_task.call_args.kwargs["reason"], "partial")

    async def test_step1_settles_past_trailing_ambient_nack_after_submit(self):
        s = self.session
        s._step_refresh_delay_s = 0.2
        s._sei_packets = 1
        s._latest_sei_capture_ntp_ms = 4_000_000_010_000
        s._mark_post_accept_fence()
        s._input_revision += 1

        async def trailing_submit_release():
            await asyncio.sleep(0.01)
            # Simulate Enter keyUp / Send mouseUp ambient nack right after input.text.append
            s.mark_nack_fence(reason="computer.input.nack")
            await asyncio.sleep(0.01)
            # Frame before +51ms freshness fence should not yet unblock planning
            s._latest_sei_capture_ntp_ms = 4_000_000_010_020
            await self.push(52)
            await asyncio.sleep(0.01)
            # Frame past +51ms freshness fence unblocks planning cleanly
            s._latest_sei_capture_ntp_ms = 4_000_000_010_060
            await self.push(56)

        feeder = asyncio.create_task(trailing_submit_release())
        planner = await self.run_task([DONE])
        await feeder
        self.assertEqual(planner.call_count, 1)
        s._emit_task_finish_if_known.assert_called_once()
        self.assertEqual(s._finish_store_task.call_args.kwargs["reason"], "completed")

    async def test_static_screen_during_slow_planner_stays_current(self):
        s = self.session
        obs = s._observation
        s._observation = bridge.Observation(
            obs.frame, obs.seq, obs.captured_ms, obs.input_revision, obs.received_at - 3.5,
        )
        self.assertEqual(await s._check_scene(s._observation), "current")
        planner = await self.run_task([DONE])
        self.assertEqual(planner.call_count, 1)
        s._emit_task_finish_if_known.assert_called_once()

    async def test_trailing_sleep_frame_after_mutating_cmd_satisfies_post_action_wait(self):
        s = self.session
        press_and_sleep = (
            {
                "done": False,
                "commands": [
                    {"type": "computer.press", "key": "return"},
                    {"type": "computer.sleep", "ms": 1000},
                ],
                "summary": "打开应用并等待启动",
            },
            "test",
        )

        async def send_with_sleep_frame(cmds, **kwargs):
            s._last_mutating_end_seq = s._cached_video_frame_seq
            s._last_mutating_end_ntp = s._observation.captured_ms
            await asyncio.sleep(0.01)
            await self.push(200)
            return [{"ok": True} for _ in cmds]

        s.send_skydive_commands.side_effect = send_with_sleep_frame
        planner = await self.run_task([press_and_sleep, DONE])
        self.assertEqual(planner.call_count, 2)
        s._emit_task_finish_if_known.assert_called_once()
        self.assertEqual(s._finish_store_task.call_args.kwargs["reason"], "completed")

    async def test_frame_arriving_before_last_cmd_receipt_satisfies_post_action_wait(self):
        s = self.session
        press_and_sleep = (
            {
                "done": False,
                "commands": [
                    {"type": "computer.press", "key": "return"},
                    {"type": "computer.sleep", "ms": 800},
                ],
                "summary": "打开应用",
            },
            "test",
        )

        async def send_mid_batch_frame(cmds, **kwargs):
            await asyncio.sleep(0.01)
            # Frame renders BEFORE _last_mutating_end_seq is snapshotted, then screen goes static.
            await self.push(210)
            s._last_mutating_end_seq = s._cached_video_frame_seq
            s._last_mutating_end_ntp = s._observation.captured_ms
            return [{"ok": True} for _ in cmds]

        s.send_skydive_commands.side_effect = send_mid_batch_frame
        planner = await self.run_task([press_and_sleep, DONE])
        self.assertEqual(planner.call_count, 2)
        s._emit_task_finish_if_known.assert_called_once()
        self.assertEqual(s._finish_store_task.call_args.kwargs["reason"], "completed")

    async def test_localized_animation_does_not_abort_keyboard_or_distant_click(self):
        def pulsed_frame(corner_val):
            frame = av.VideoFrame(640, 360, "yuv420p")
            for i, plane in enumerate(frame.planes):
                data = bytearray([128 if i else 40]) * plane.buffer_size
                if i == 0:
                    for y in range(36):
                        row = y * plane.line_size
                        data[row:row + 36] = bytes([corner_val]) * 36
                plane.update(data)
            return frame

        loop = asyncio.get_running_loop()
        round_idx = [0]
        keyboard_plan = ({"done": False, "commands": [{"type": "computer.press", "key": "return"}], "summary": "按回车"}, "test")
        distant_click_plan = (
            {
                "done": False,
                "commands": [
                    {"type": "computer.move", "x": {"absolute": 560}, "y": {"absolute": 300}},
                    {"type": "computer.click", "button": "left"},
                ],
                "summary": "点击右下角播放按钮",
            },
            "test",
        )
        plans = [keyboard_plan, distant_click_plan, DONE]

        def planner(*args, **kwargs):
            idx = round_idx[0]
            round_idx[0] += 1
            f = pulsed_frame(230 if idx % 2 == 0 else 40)
            async def _push_frame():
                self.frames.put_nowait(f)
                await asyncio.sleep(0)
            asyncio.run_coroutine_threadsafe(_push_frame(), loop).result(2)
            return plans[idx]

        async def send_and_advance(cmds, **kwargs):
            await asyncio.sleep(0.02)
            self.frames.put_nowait(pulsed_frame(200))
            await asyncio.sleep(0.01)
            return [{"ok": True} for _ in cmds]

        self.session.send_skydive_commands.side_effect = send_and_advance
        calls = await self.run_task(planner)
        self.assertEqual(calls.call_count, 3)
        self.assertEqual(self.session.send_skydive_commands.await_count, 2)
        self.session._emit_task_finish_if_known.assert_called_once()
        self.assertEqual(self.session._finish_store_task.call_args.kwargs["reason"], "completed")

    async def test_pointer_nack_during_planning_replans_past_fence_instead_of_aborting(self):
        s = self.session
        s._sei_packets = 1
        s._latest_sei_capture_ntp_ms = 4_000_000_020_000
        await self.push(50)
        loop = asyncio.get_running_loop()
        round_idx = [0]

        def planner(*args, **kwargs):
            idx = round_idx[0]
            round_idx[0] += 1
            if idx == 0:
                async def emit_pointer_nack_and_fresh_frame():
                    s.mark_nack_fence(
                        reason="computer.input.nack",
                        payload={
                            "type": "computer.input.nack",
                            "nack": "NACK user-input scope=pointer since=1.0 latest=1.1",
                        },
                    )
                    s._latest_sei_capture_ntp_ms = 4_000_000_020_060
                    await self.push(55)
                asyncio.run_coroutine_threadsafe(emit_pointer_nack_and_fresh_frame(), loop).result(2)
                return CLICK
            if idx == 1:
                return CLICK
            return DONE

        async def send_and_advance(cmds, **kwargs):
            s._latest_sei_capture_ntp_ms += 100
            await self.push(180)
            return [{"ok": True} for _ in cmds]

        s.send_skydive_commands.side_effect = send_and_advance
        calls = await self.run_task(planner)
        self.assertEqual(calls.call_count, 3)
        self.assertEqual(s.send_skydive_commands.await_count, 1)
        self.assertEqual(s.send_skydive_commands.call_args.kwargs["input_video_capture_ntp_ms"], 4_000_000_020_060)
        s._emit_task_finish_if_known.assert_called_once()
        self.assertEqual(s._finish_store_task.call_args.kwargs["reason"], "completed")

    async def test_click_and_keyboard_nack_during_planning_still_interrupt(self):
        for scope in ("click", "keyboard"):
            with self.subTest(scope=scope):
                loop = asyncio.get_running_loop()
                def planner(*args, scope=scope, **kwargs):
                    loop.call_soon_threadsafe(
                        lambda sc=scope: self.session.mark_nack_fence(
                            reason="computer.input.nack",
                            payload={
                                "type": "computer.input.nack",
                                "nack": f"NACK user-input scope={sc} since=2.0 latest=2.1",
                            },
                        )
                    )
                    return CLICK
                self.session.send_skydive_commands.reset_mock()
                self.session._emit_task_finish_if_known.reset_mock()
                await self.run_task(planner)
                self.session.send_skydive_commands.assert_not_called()
                self.session._emit_task_finish_if_known.assert_not_called()




class TextOnlyTests(unittest.TestCase):
    def test_voice_off_preserves_video_without_voice_credentials(self):
        from skydiving.split_proxy import _handle_skydive_request_full
        cfg = bridge.SkydivingConfig()
        cfg.realtime.voice_mode = "off"
        cfg.realtime.upstream_url = "https://voice.example.invalid"
        cfg.realtime.model = "voice-test"
        adapter = bridge.SkydiveWebRTCBridge()
        adapter.capabilities = Mock(return_value={"available": True, "mode": "in_process"})
        adapter._inproc = Mock()
        adapter._inproc.handle_offer_dict.return_value = (201, "Created", b"{}", "application/json")
        result = _handle_skydive_request_full(
            cfg, "POST", "/realtime/sd", {}, b"{}", bridge=adapter,
            env={"SKYDIVING_REALTIME_API_KEY":"fixture-voice"},
        )
        self.assertEqual(result[0], 201)
        payload = adapter._inproc.handle_offer_dict.call_args.args[0]
        for key in ("upstream_endpoint", "upstream_token", "upstream_scheme", "upstream_model"):
            self.assertEqual(payload[key], "")

    def test_call_vision_planner_surfaces_http_error_body_details(self):
        import io
        import json
        import urllib.error

        body = json.dumps({
            "error": {
                "code": "insufficient_quota",
                "message": "ChatGPT: The usage limit has been reached",
            }
        }).encode("utf-8")
        err = urllib.error.HTTPError(
            "https://example.invalid/v1/chat/completions",
            429,
            "Too Many Requests",
            hdrs=None,
            fp=io.BytesIO(body),
        )
        logs = []
        planner_cfg = {
            "primary": {
                "label": "primary:custom/test-model",
                "base_url": "https://example.invalid",
                "model": "test-model",
                "api_key": "sk-test",
                "timeout_s": 5.0,
            }
        }
        with patch.object(bridge, "_post_openai_vision_chat", side_effect=err):
            plan, used_model = bridge.call_vision_planner(
                planner_cfg,
                "点击确认",
                b"jpeg",
                log_fn=logs.append,
                secrets_tuple=("sk-test",),
            )
        self.assertEqual(used_model, "error")
        self.assertIn("insufficient_quota", plan["summary"])
        self.assertIn("The usage limit has been reached", plan["summary"])
        self.assertTrue(any("insufficient_quota" in line and "The usage limit has been reached" in line for line in logs))

    def test_telemetry_report_does_not_poison_client_ntp_offset(self):
        session = bridge._BridgeSession(
            "test",
            offer_env=bridge.SkydiveOfferEnvelope("", "raw_sdp"),
            upstream_endpoint="",
            upstream_dialect="",
            upstream_scheme="",
            upstream_token="",
            upstream_model="",
            log_fn=None,
        )
        stale_ntp = bridge.unix_to_ntp_ms() - 1200
        session._observe_client_ntp(
            {
                "type": "telemetry.report",
                "records": [{"type": "startup", "observed_at_ntp_ms": stale_ntp}],
            }
        )
        self.assertEqual(session._client_ntp_offset_ms, 0.0)

    def test_request_screen_inspect_alternates_omit_ntp_and_fresh_ntp(self):
        sent = []
        session = bridge._BridgeSession(
            "test",
            offer_env=bridge.SkydiveOfferEnvelope("", "raw_sdp"),
            upstream_endpoint="",
            upstream_dialect="",
            upstream_scheme="",
            upstream_token="",
            upstream_model="",
            log_fn=None,
        )
        session.downstream_dc = Mock(readyState="open")
        session._send_to_skydive = sent.append
        session._send_rtcp_pli = Mock()

        session._request_screen_inspect(omit_ntp=True)
        self.assertEqual(len(sent), 1)
        upd_omit = sent[0]["updates"][0]
        self.assertNotIn("input_video_capture_ntp_ms", upd_omit)

        before_ntp = bridge.unix_to_ntp_ms()
        session._request_screen_inspect(omit_ntp=False)
        self.assertEqual(len(sent), 2)
        upd_fresh = sent[1]["updates"][0]
        self.assertIn("input_video_capture_ntp_ms", upd_fresh)
        self.assertGreaterEqual(upd_fresh["input_video_capture_ntp_ms"], before_ntp)

    def test_post_openai_vision_chat_uses_generous_max_tokens_and_retries_empty_reasoning_output(self):
        import io
        import json

        bodies_sent = []
        responses = [
            (
                b'data: {"choices":[{"delta":{"role":"assistant","content":null,"reasoning_content":"thinking..."}}]}\n\n'
                b'data: {"choices":[{"delta":{"content":""},"finish_reason":"length"}]}\n\n'
                b'data: [DONE]\n\n'
            ),
            (
                b'data: {"choices":[{"delta":{"content":"{\\"summary\\":\\"ok\\",\\"done\\":true,\\"commands\\":[]}"}}]}\n\n'
                b'data: [DONE]\n\n'
            ),
        ]

        class FakeResp:
            def __init__(self, raw):
                self.status = 200
                self.reason = "OK"
                self.headers = {"Content-Type": "text/event-stream", "Connection": "close"}
                self.will_close = True
                self._buf = io.BytesIO(raw)

            def readline(self):
                return self._buf.readline()

            def read(self, n=-1):
                return self._buf.read(n)

        class FakeConn:
            def __init__(self):
                self.idx = None

            def request(self, method, path, body=None, headers=None):
                bodies_sent.append(json.loads(body.decode("utf-8")))
                self.idx = len(bodies_sent) - 1

            def getresponse(self):
                return FakeResp(responses[self.idx])

            def close(self):
                pass

        class FakePool:
            def acquire(self, scheme, host, port, timeout_s, force_new=False):
                return FakeConn(), False

            def release(self, scheme, host, port, conn, reusable=False):
                pass

        plan = bridge._post_openai_vision_chat(
            {
                "base_url": "https://example.invalid/v1",
                "model": "deepseek-flash",
                "api_key": "sk-test",
                "thinking_level": "minimal",
                "max_output_tokens": 16384,
            },
            system_prompt="sys",
            user_text="continue",
            jpeg_bytes=None,
            timeout_s=5.0,
            pool=FakePool(),
        )
        self.assertEqual(len(bodies_sent), 2)
        self.assertEqual(bodies_sent[0]["max_tokens"], 4096)
        self.assertEqual(bodies_sent[0]["reasoning_effort"], "minimal")
        self.assertEqual(bodies_sent[1]["max_tokens"], 8192)
        self.assertNotIn("reasoning_effort", bodies_sent[1])
        self.assertTrue(plan["done"])
        self.assertEqual(plan["summary"], "ok")


if __name__ == "__main__":
    unittest.main()
