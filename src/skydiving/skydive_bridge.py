"""Built-in Skydive v1 <-> OpenAI/Bailian/Gemini Realtime WebRTC bridge.

Core protocol parsing, event translation, and isolated venv discovery stay 100%
pure stdlib so Skydiving runs with zero mandatory dependencies. When ``aiortc``
is available (either in the current interpreter or inside the isolated bridge
venv ``<user_data_root>/.venv``), this module terminates unmodified Skydive.app
WebRTC sessions locally (pre-negotiated DataChannel ``id=0`` + ``session.created``
+ Opus audio + H.264 video drain) and relays bidirectional audio and events to
the configured upstream realtime provider.
"""

from __future__ import annotations

import argparse
import array
import asyncio
import base64
import fractions
import hashlib
import http.client
import http.server
import importlib.util
import json
import io
import math
import os
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from .config import (
    DEFAULT_MAX_OUTPUT_TOKENS,
    SkydivingConfig,
    clean_model_input,
    clean_url_input,
    resolve_realtime_dialect,
    resolve_user_data_root,
    slot_api_key_env,
)
from .providers import resolve_realtime_endpoint
from .redaction import redact_text
from .visual_context import Observation, receipt, scene_changed, scene_invalidates_plan

SKYDIVE_DATACHANNEL_ID = 0
SKYDIVE_DATACHANNEL_LABEL = ""
SKYDIVE_MAX_EVENT_BYTES = 65_536
TARGET_SAMPLE_RATE = 48_000
TARGET_CHANNELS = 2
TARGET_SAMPLES_PER_FRAME = 960  # 20 ms at 48 kHz
FRAME_DURATION_S = 0.02
MAX_AUDIO_QUEUE_FRAMES = 150  # ~3 seconds cap to bound latency
GEMINI_INPUT_SAMPLE_RATE = 16_000
GEMINI_OUTPUT_SAMPLE_RATE = 24_000
BRIDGE_PACKAGES = ("aiortc", "websockets")
SKYDIVE_BATCH_SEQ_START = 1
AUDIO_ACTIVE_RMS_THRESHOLD = 100.0
VIDEO_MAX_SEND_WIDTH = 1280
HISTORY_FRAME_MAX_WIDTH = 512
PLANNER_VIDEO_DETAIL = "auto"  # Mac bench: detail="low" caused 490-736px coord mismatch
VIDEO_JPEG_QMIN = 3
VIDEO_JPEG_QMAX = 7
NTP_EPOCH_OFFSET_S = 2_208_988_800.0
NTP_CLOCK_OFFSET_MAX_MS = 60_000.0
ABS_CAPTURE_TIME_URI = "http://www.webrtc.org/experiments/rtp-hdrext/abs-capture-time"
STIME_V3_UUID = bytes.fromhex("768bb58b6d65473fa68d5354494d4503")
SVIEW_V1_UUID = bytes.fromhex("768bb58b6d65473fa68d535649455701")
NACK_FRESHNESS_LEAD_MS = 51
MAX_H264_SEI_NAL_BYTES = 65_536
DEFAULT_PLANNER_PRIMARY_TIMEOUT_S = 45.0
DEFAULT_COMMAND_RESULT_TIMEOUT_S = 12.0
DEFAULT_MAX_PLANNER_COMMANDS = 12
DEFAULT_MAX_COMMANDS_PER_BATCH = 16
DEFAULT_MAX_ACTION_STEPS = 18
INITIAL_FRAME_WAIT_TIMEOUT_S = 5.0
INSPECT_RETRY_SLICE_S = 0.5
STEP_FRAME_REFRESH_DELAY_S = 0.8
STEP1_OBSERVATION_WAIT_TIMEOUT_S = 2.5
POST_ACTION_FRAME_WAIT_TIMEOUT_S = 4.0
DEFAULT_PLANNER_MAX_TOKENS = 4096
FAST_STEP_SETTLE_DELAY_S = 0.15
FAST_STEP_SLEEP_THRESHOLD_MS = 800
MEMORY_ACK_WAIT_TIMEOUT_S = 0.3
SLIDING_WINDOW_IMAGES = 2
MAX_SESSION_TASK_MEMORY = 6
LOOP_CLICK_DISTANCE_PX = 24
PLANNER_HTTP_IDLE_TTL_S = 55.0
PLANNER_HTTP_MAX_IDLE_PER_HOST = 4
LOCAL_TEXT_ONLY_FALLBACK_STATUSES = frozenset({402, 403, 429})
QUOTA_COOLDOWN_S = 180.0
LOCAL_TEXT_ONLY_MIC_RMS_THRESHOLD = 900.0
LOCAL_TEXT_ONLY_MIC_MIN_FRAMES = 8
LOCAL_TEXT_ONLY_MIC_NOTICE_CLEAR_S = 6.0
MAX_SPOKEN_SUMMARY_BYTES = 512
TASK_MUTATION_CHUNK_RAW_BYTES = 36_000
LABEL_AUTO_CLEAR_DELAY_S = 5.0
LOCAL_TEXT_ONLY_NOTICE_CLEAR_S = 4.0
DEFAULT_ASSISTANT_INSTRUCTIONS = (
    "你是运行在 macOS 上的语音电脑助手，请始终用简短、自然、直接的中文回答。"
    "如果是普通聊天或提问，直接简洁回复，文字会显示在用户屏幕上。"
    "每当用户要求查看当前屏幕内容或操作电脑（例如打开应用、点击、输入文字、滚动、切换窗口、快捷键等）时，"
    "必须调用 computer_action 工具，把用户的完整意图填入 instruction 参数。"
    "收到工具返回结果后，用一句话如实向用户总结；若仅发送了按键/打开指令而尚未通过截图确认应用已启动，"
    "只能说“已发送打开指令，正在确认是否启动”，切勿虚构已经完成或已经打开。"
)
COMPUTER_ACTION_TOOL_SCHEMA: dict[str, Any] = {
    "type": "function",
    "name": "computer_action",
    "description": "查看当前 macOS 屏幕画面或执行电脑操作任务（打开应用、点击、移动鼠标、拖拽、滚动、按键、快捷键、输入文本等）。",
    "parameters": {
        "type": "object",
        "properties": {
            "instruction": {
                "type": "string",
                "description": "要执行的看屏或电脑操作指令（保留用户提到的应用名、文字内容和目标位置）。",
            }
        },
        "required": ["instruction"],
    },
}
_ALLOWED_SKYDIVE_COMMANDS = frozenset({
    "inspect",
    "move",
    "click",
    "double_click",
    "drag",
    "scroll",
    "angle",
    "press",
    "hold",
    "hotkey",
    "text",
    "sleep",
    "wait",
    "stop",
    "hangup",
    "release",
    "confirm",
    "confirm.cancel",
    "clear",
    "annotations.clear",
    "label",
    "box",
    "fill",
    "rect",
    "platter",
    "circle",
    "arc",
    "line",
    "polyline",
    "canvas",
    "canvas.list",
    "ink",
    "task.activate",
    "task.dismiss",
    "task.finish",
})
_MODIFIER_KEY_ALIASES = {
    "cmd": "command",
    "command": "command",
    "meta": "command",
    "super": "command",
    "ctrl": "control",
    "control": "control",
    "opt": "option",
    "option": "option",
    "alt": "option",
    "shift": "shift",
}
_KEY_NAME_ALIASES = {
    "enter": "return",
    "esc": "escape",
    "spacebar": "space",
    "backspace": "delete",
    "del": "forward_delete",
    "forwarddelete": "forward_delete",
    "forward_delete": "forward_delete",
    "arrowup": "up",
    "up_arrow": "up",
    "arrowdown": "down",
    "down_arrow": "down",
    "arrowleft": "left",
    "left_arrow": "left",
    "arrowright": "right",
    "right_arrow": "right",
    "pageup": "page_up",
    "pagedown": "page_down",
    **_MODIFIER_KEY_ALIASES,
}


def _emit_log(log_fn: Callable[[str], None] | None, message: str, *, secrets: tuple[str, ...] = ()) -> None:
    if log_fn is None:
        return
    try:
        safe = redact_text(message, extra_secrets=secrets) if secrets else redact_text(message)
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        log_fn(f"[{stamp}] [Skydive-Bridge] {safe}")
    except Exception:
        pass


def normalize_sdp(sdp: str) -> str:
    """Enforce RFC 4566 CRLF endings for SDP strings."""
    cleaned = (sdp or "").replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    return (cleaned.replace("\n", "\r\n") + "\r\n") if cleaned else ""


@dataclass(slots=True)
class SkydiveOfferEnvelope:
    """Parsed incoming POST /realtime/sd or /v1/connect offer."""

    offer_sdp: str
    shape: str  # "skydive_envelope" | "flat_sdp" | "raw_sdp"
    dcid: int | None = SKYDIVE_DATACHANNEL_ID
    session_model: str = ""
    session_context: str = ""
    session_type: str = ""
    reasoning_effort: str = ""
    requested_state_revision: int | None = None
    requested_history: dict[str, Any] | None = None
    state_snapshot: dict[str, Any] | None = None
    state_checkpoint: dict[str, Any] | None = None
    input_texts: tuple[str, ...] = ()
    submission_id: str = ""
    command_extensions: dict[str, Any] | None = None
    dot_id: str = ""
    inspect: bool | None = None
    frame_telemetry: bool | None = None
    confirm: bool | None = None
    canvas: bool | None = None
    ink: bool | None = None
    instant_connect: bool = False
    symbolic_hotkeys: tuple[str, ...] | None = None
    session_keys: tuple[str, ...] = ()
    transport_keys: tuple[str, ...] = ()
    raw_has_audio: bool = False
    raw_has_video: bool = False
    raw_has_datachannel: bool = False


def _sdp_has_active_media(sdp: str, media_kind: str) -> bool:
    """Return True if SDP contains an active (non-zero port, non-inactive) m=<media_kind> section."""
    target = f"m={media_kind.lower()} "
    in_section = False
    section_active = False
    for raw_line in (sdp or "").replace("\r\n", "\n").splitlines():
        line = raw_line.strip()
        if line.startswith("m="):
            if in_section and section_active:
                return True
            if line.lower().startswith(target):
                parts = line.split()
                port = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
                in_section = True
                section_active = port > 0
            else:
                in_section = False
                section_active = False
        elif in_section and line.lower() == "a=inactive":
            section_active = False
    return in_section and section_active


def _extract_input_texts(val: Any) -> list[str]:
    out: list[str] = []
    if val is None:
        return out
    if isinstance(val, str):
        if val.strip():
            out.append(val)
    elif isinstance(val, list):
        for item in val:
            out.extend(_extract_input_texts(item))
    elif isinstance(val, Mapping):
        text = val.get("text")
        if isinstance(text, str) and text.strip():
            out.append(text)
            return out
        if "content" in val:
            out.extend(_extract_input_texts(val.get("content")))
    return out


def extract_input_submission_id(val: Any) -> str:
    """Extract the first non-empty ``submission_id`` embedded inside ``session.input`` objects."""
    if isinstance(val, list):
        for item in val:
            sub = extract_input_submission_id(item)
            if sub:
                return sub
        return ""
    if isinstance(val, Mapping):
        raw = val.get("submission_id")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return ""


def _parse_forgiving_opt_bool(val: Any) -> bool | None:
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, (dict, list)):
        return True
    if isinstance(val, str):
        return bool(val.strip()) and val.strip().lower() not in ("false", "0")
    if isinstance(val, (int, float)):
        return val != 0
    return None


def _extract_reasoning_effort(sess_dict: Mapping[str, Any]) -> str:
    raw = sess_dict.get("reasoning_effort")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    if isinstance(raw, Mapping) and isinstance(raw.get("effort"), str) and raw["effort"].strip():
        return raw["effort"].strip()
    comp = sess_dict.get("computer")
    if isinstance(comp, Mapping):
        ce = comp.get("reasoning_effort")
        if isinstance(ce, str) and ce.strip():
            return ce.strip()
        if isinstance(ce, Mapping) and isinstance(ce.get("effort"), str) and ce["effort"].strip():
            return ce["effort"].strip()
        cr = comp.get("reasoning")
        if isinstance(cr, str) and cr.strip():
            return cr.strip()
        if isinstance(cr, Mapping) and isinstance(cr.get("effort"), str) and cr["effort"].strip():
            return cr["effort"].strip()
    sr = sess_dict.get("reasoning")
    if isinstance(sr, str) and sr.strip():
        return sr.strip()
    if isinstance(sr, Mapping) and isinstance(sr.get("effort"), str) and sr["effort"].strip():
        return sr["effort"].strip()
    return ""


def _extract_command_extensions(sess_dict: Mapping[str, Any]) -> dict[str, Any] | None:
    ext = sess_dict.get("command_extensions")
    if isinstance(ext, Mapping):
        return json.loads(json.dumps(dict(ext)))
    comp = sess_dict.get("computer")
    if isinstance(comp, Mapping):
        picked = {
            k: json.loads(json.dumps(comp[k]))
            for k in ("timing", "keyboard", "drawing", "previews")
            if k in comp and comp[k] is not None
        }
        if picked:
            return picked
    return None


def _extract_symbolic_hotkeys(sess_dict: Mapping[str, Any]) -> tuple[str, ...] | None:
    raw_sym: Any = None
    has_key = False
    if "symbolic_hotkeys" in sess_dict and sess_dict.get("symbolic_hotkeys") is not None:
        raw_sym = sess_dict.get("symbolic_hotkeys")
        has_key = True
    else:
        comp = sess_dict.get("computer")
        kb = comp.get("keyboard") if isinstance(comp, Mapping) else None
        if isinstance(kb, Mapping) and "symbolic_hotkeys" in kb and kb.get("symbolic_hotkeys") is not None:
            raw_sym = kb.get("symbolic_hotkeys")
            has_key = True
    if not has_key:
        return None
    if isinstance(raw_sym, list):
        items = [str(x).strip().lower() for x in raw_sym if x is not None and str(x).strip()]
        return tuple(items[:64])
    if isinstance(raw_sym, Mapping):
        items = [str(k).strip().lower() for k in raw_sym.keys() if str(k).strip()]
        return tuple(items[:64])
    if isinstance(raw_sym, str) and raw_sym.strip():
        return (raw_sym.strip().lower(),)
    return ()


def _extract_history_echo(session_obj: Mapping[str, Any]) -> tuple[int | None, dict[str, Any] | None]:
    state_rev: int | None = None
    snap = session_obj.get("state_snapshot")
    if isinstance(snap, Mapping):
        rev = snap.get("revision")
        if isinstance(rev, int) and not isinstance(rev, bool):
            state_rev = rev
    ckpt = session_obj.get("state_checkpoint")
    if state_rev is None and isinstance(ckpt, Mapping):
        rev = ckpt.get("revision")
        if isinstance(rev, int) and not isinstance(rev, bool):
            state_rev = rev
    history_echo: dict[str, Any] | None = None
    hist = session_obj.get("history")
    if isinstance(hist, Mapping):
        hid = hist.get("session_id") or hist.get("id")
        if hid:
            # Preserve all wire fields verbatim (including last_item_sequence & nested JSON values).
            try:
                history_echo = json.loads(json.dumps(dict(hist)))
            except (TypeError, ValueError):
                history_echo = {k: v for k, v in hist.items() if isinstance(v, (str, int, float, bool)) or v is None}
            if "session_id" not in history_echo and "id" not in history_echo:
                history_echo["id"] = str(hid)
    elif isinstance(hist, str) and hist.strip():
        history_echo = {"id": hist.strip()}
    return state_rev, history_echo


def parse_offer_video_ssrc(offer_sdp: str) -> int:
    """Extract the remote client's primary video SSRC from ``m=video`` (prefers FID group)."""
    in_video = False
    fallback_ssrc = 0
    for raw_line in (offer_sdp or "").replace("\r\n", "\n").splitlines():
        line = raw_line.strip()
        if line.startswith("m="):
            in_video = line.lower().startswith("m=video ")
            continue
        if not in_video:
            continue
        if line.startswith("a=ssrc-group:FID "):
            parts = line[len("a=ssrc-group:FID "):].split()
            if parts and parts[0].isdigit():
                val = int(parts[0])
                if val > 0:
                    return val
        elif not fallback_ssrc and line.startswith("a=ssrc:"):
            tok = line[len("a=ssrc:"):].split()[0] if line[len("a=ssrc:"):].split() else ""
            if tok.isdigit():
                val = int(tok)
                if val > 0:
                    fallback_ssrc = val
    return fallback_ssrc


def parse_skydive_offer_envelope(body: bytes, content_type: str = "") -> SkydiveOfferEnvelope | None:
    """Parse a Skydive BootstrapOfferEnvelope, flat JSON offer, or raw SDP offer."""
    if not body:
        return None
    stripped = body.lstrip()
    if stripped.startswith(b"v=0") or "application/sdp" in (content_type or "").lower():
        sdp = normalize_sdp(body.decode("utf-8", errors="replace"))
        if not sdp.startswith("v=0"):
            return None
        return SkydiveOfferEnvelope(
            offer_sdp=sdp,
            shape="raw_sdp",
            dcid=SKYDIVE_DATACHANNEL_ID,
            raw_has_audio=_sdp_has_active_media(sdp, "audio"),
            raw_has_video=_sdp_has_active_media(sdp, "video"),
            raw_has_datachannel=_sdp_has_active_media(sdp, "application"),
        )

    try:
        obj = json.loads(body.decode("utf-8", errors="strict"))
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None

    transport = obj.get("transport")
    session = obj.get("session")
    if isinstance(transport, dict):
        sdp_cand = transport.get("sdp")
        if not isinstance(sdp_cand, str) and isinstance(transport.get("offer"), dict):
            sdp_cand = transport["offer"].get("sdp")
        elif not isinstance(sdp_cand, str) and isinstance(transport.get("offer"), str):
            sdp_cand = transport.get("offer")
        if isinstance(sdp_cand, str) and sdp_cand.lstrip().startswith("v=0"):
            sdp = normalize_sdp(sdp_cand)
            raw_dcid = transport.get("dcid")
            if isinstance(raw_dcid, int) and not isinstance(raw_dcid, bool) and 0 <= raw_dcid <= 65535:
                dcid: int | None = raw_dcid
            elif "dcid" in transport and raw_dcid is None:
                dcid = None
            else:
                dcid = SKYDIVE_DATACHANNEL_ID
            sess_dict = session if isinstance(session, dict) else {}
            state_rev, hist_echo = _extract_history_echo(sess_dict)
            raw_snap = sess_dict.get("state_snapshot")
            snap_dict = json.loads(json.dumps(dict(raw_snap))) if isinstance(raw_snap, Mapping) else None
            raw_ckpt = sess_dict.get("state_checkpoint")
            ckpt_dict = json.loads(json.dumps(dict(raw_ckpt))) if isinstance(raw_ckpt, Mapping) else None
            raw_input = sess_dict.get("input")
            input_texts = tuple(_extract_input_texts(raw_input))
            sub_id = str(sess_dict.get("submission_id") or "").strip() or extract_input_submission_id(raw_input)
            sym_hotkeys = _extract_symbolic_hotkeys(sess_dict)
            comp_dict = sess_dict.get("computer") if isinstance(sess_dict.get("computer"), Mapping) else {}
            inspect_flag = _parse_forgiving_opt_bool(sess_dict.get("inspect"))
            if inspect_flag is None:
                inspect_flag = _parse_forgiving_opt_bool(comp_dict.get("inspect"))
            t_type = str(transport.get("type") or "").strip().lower()
            if t_type and t_type != "webrtc":
                return None
            return SkydiveOfferEnvelope(
                offer_sdp=sdp,
                shape="skydive_envelope",
                dcid=dcid,
                session_model=str(sess_dict.get("model") or "").strip(),
                session_context=str(sess_dict.get("context") or "").strip()[:4000],
                session_type=str(sess_dict.get("type") or "").strip(),
                reasoning_effort=_extract_reasoning_effort(sess_dict),
                requested_state_revision=state_rev,
                requested_history=hist_echo,
                state_snapshot=snap_dict,
                state_checkpoint=ckpt_dict,
                input_texts=input_texts,
                submission_id=sub_id,
                command_extensions=_extract_command_extensions(sess_dict),
                dot_id=str(sess_dict.get("dot_id") or "").strip(),
                inspect=inspect_flag,
                frame_telemetry=_parse_forgiving_opt_bool(sess_dict.get("frame_telemetry")),
                confirm=_parse_forgiving_opt_bool(sess_dict.get("confirm")),
                canvas=_parse_forgiving_opt_bool(sess_dict.get("canvas")),
                ink=_parse_forgiving_opt_bool(sess_dict.get("ink")),
                instant_connect=bool(transport.get("instant_connect", False)),
                symbolic_hotkeys=sym_hotkeys,
                session_keys=tuple(sorted(str(k) for k in sess_dict.keys())),
                transport_keys=tuple(sorted(str(k) for k in transport.keys())),
                raw_has_audio=_sdp_has_active_media(sdp, "audio"),
                raw_has_video=_sdp_has_active_media(sdp, "video"),
                raw_has_datachannel=_sdp_has_active_media(sdp, "application"),
            )

    for cand in (obj.get("sdp"), obj.get("offer")):
        if isinstance(cand, str) and cand.lstrip().startswith("v=0"):
            sdp = normalize_sdp(cand)
            return SkydiveOfferEnvelope(
                offer_sdp=sdp,
                shape="flat_sdp",
                dcid=SKYDIVE_DATACHANNEL_ID,
                raw_has_audio=_sdp_has_active_media(sdp, "audio"),
                raw_has_video=_sdp_has_active_media(sdp, "video"),
                raw_has_datachannel=_sdp_has_active_media(sdp, "application"),
            )
    return None


def summarize_skydive_offer_sdp(env: SkydiveOfferEnvelope) -> str:
    """Return a concise, secret-free diagnostic summary of an incoming Skydive offer."""
    lines = [ln.strip() for ln in env.offer_sdp.replace("\r\n", "\n").splitlines() if ln.strip()]
    media = [ln.split()[0][2:] + ":" + ln.split()[2] for ln in lines if ln.startswith("m=") and len(ln.split()) >= 3]
    setups = sorted({ln for ln in lines if ln.startswith("a=setup:")})
    fp_algs = sorted({ln.split()[0].split(":", 1)[1] for ln in lines if ln.startswith("a=fingerprint:") and " " in ln})
    candidates = [ln for ln in lines if ln.startswith("a=candidate:")]
    codecs = [
        ln.split(" ", 1)[1]
        for ln in lines
        if ln.startswith("a=rtpmap:") and any(c in ln.lower() for c in ("opus", "h264", "vp8", "vp9"))
    ][:8]
    sctp = [ln for ln in lines if ln.startswith(("a=sctp", "a=max-message-size"))]
    v_extmaps = [
        f"{eid}:{uri.rsplit('/', 1)[-1]}"
        for eid, uri in extract_offer_video_extmaps(env.offer_sdp)
    ][:12]
    return (
        f"shape={env.shape} session_type={env.session_type or '-'} dcid={env.dcid} "
        f"instant_connect={env.instant_connect} "
        f"symbolic_hotkeys={','.join(env.symbolic_hotkeys) if env.symbolic_hotkeys else ('none' if env.symbolic_hotkeys is not None else '-')} "
        f"session_keys={','.join(env.session_keys) or '-'} "
        f"transport_keys={','.join(env.transport_keys) or '-'} "
        f"media={','.join(media) or '-'} setups={','.join(setups) or '-'} "
        f"fp={','.join(fp_algs) or '-'} candidates={len(candidates)} "
        f"codecs={','.join(codecs) or '-'} v_extmaps={','.join(v_extmaps) or '-'} "
        f"sctp={','.join(sctp) or '-'}"
    )


def build_skydive_answer_response(session_id: str, answer_sdp: str) -> dict[str, Any]:
    """Build Skydive v1 AnswerResponse JSON matching unmodified Skydive.app expectations."""
    return {
        "session": {"id": session_id},
        "transport": {"type": "webrtc", "sdp": normalize_sdp(answer_sdp)},
    }


def build_skydive_session_created(
    session_id: str,
    *,
    state_revision: int | None = None,
    history: dict[str, Any] | None = None,
    window_index: int | None = None,
) -> dict[str, Any]:
    """Build the skydive-events session.created DataChannel payload.

    Skydive 26.1217.1002610 decodes ``state_revision``, ``history``, and
    ``window_index`` from the nested ``session`` container, and requires a
    non-negative ``window_index`` whenever ``history`` is present.
    """
    session: dict[str, Any] = {"id": session_id}
    if state_revision is not None:
        session["state_revision"] = int(state_revision)
    if history is not None:
        session["history"] = history
        session["window_index"] = 0 if window_index is None else int(window_index)
    return {
        "type": "session.created",
        "session": session,
    }


def _trim_utf8_bytes(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return text
    return raw[:max_bytes].decode("utf-8", errors="ignore")


def _extract_forgiving_records(val: Any) -> list[dict[str, Any]]:
    if isinstance(val, list):
        return [dict(item) for item in val if isinstance(item, Mapping)]
    if isinstance(val, Mapping):
        if "id" in val and "state" in val:
            return [dict(val)]
        return [dict(item) for item in val.values() if isinstance(item, Mapping)]
    return []


def derive_task_title(goal: str, *, max_bytes: int = 72) -> str:
    clean = " ".join((goal or "").strip().split())
    if not clean:
        return "Skydive Task"
    return _trim_utf8_bytes(clean, max_bytes)


def encode_memory_update_events(mutation: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Serialize a ``TaskStateMutation`` as ``memory.update``, chunking cleanly above 64 KiB."""
    direct = {"type": "memory.update", "update": dict(mutation)}
    encoded = json.dumps(direct, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) <= SKYDIVE_MAX_EVENT_BYTES:
        return [direct]
    raw = json.dumps(dict(mutation), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    total_chunks = max(1, (len(raw) + TASK_MUTATION_CHUNK_RAW_BYTES - 1) // TASK_MUTATION_CHUNK_RAW_BYTES)
    update_id = str(mutation.get("update_id") or f"upd_{uuid.uuid4().hex}")
    out: list[dict[str, Any]] = []
    for idx in range(total_chunks):
        piece = raw[idx * TASK_MUTATION_CHUNK_RAW_BYTES : (idx + 1) * TASK_MUTATION_CHUNK_RAW_BYTES]
        out.append({
            "type": "memory.update",
            "chunk": {
                "update_id": update_id,
                "chunk_index": idx,
                "chunk_count": total_chunks,
                "data": base64.b64encode(piece).decode("ascii"),
            },
        })
    return out


class TaskStateStore:
    """Monotonic server-side task store matching OpenGCUA/SkyBridge ``TaskStateStore`` invariants.

    - Initializes from ``state_snapshot`` or ``state_checkpoint`` so ``base_revision`` aligns with Skydive.app.
    - Enforces at most one ``state == 'active'`` task at any time (demoting prior active task to ``'queued'``).
    - Truncates ``spoken_summary`` ``request`` strings to <= 512 UTF-8 bytes on char boundaries.
    - Splits ``memory.update`` payloads exceeding 64 KiB into base64 ``chunk`` frames.
    - Deliberately never writes unencrypted ``upsert_files`` (protects Skydive's AEAD primary.sqlite3).
    """

    def __init__(
        self,
        snapshot: Mapping[str, Any] | None = None,
        checkpoint: Mapping[str, Any] | None = None,
    ) -> None:
        self.revision: int = 0
        self.next_task_id: int = 1
        self.tasks: dict[int, dict[str, Any]] = {}
        self.needs_resync: bool = False
        self.last_conflict_outcome: str = ""
        self.last_update_id: str = ""
        self.last_ack_revision: int | None = None

        if isinstance(snapshot, Mapping):
            raw_rev = snapshot.get("revision")
            if isinstance(raw_rev, int) and not isinstance(raw_rev, bool) and raw_rev >= 0:
                self.revision = raw_rev
            max_id = 0
            for rec in _extract_forgiving_records(snapshot.get("tasks")):
                raw_tid = rec.get("id")
                if isinstance(raw_tid, int) and not isinstance(raw_tid, bool) and raw_tid > 0:
                    clean_rec = self._sanitize_task(rec)
                    self.tasks[raw_tid] = clean_rec
                    max_id = max(max_id, raw_tid)
            raw_next = snapshot.get("next_task_id")
            snap_next = raw_next if isinstance(raw_next, int) and not isinstance(raw_next, bool) else 1
            self.next_task_id = max(snap_next, max_id + 1, 1)
            raw_upd = snapshot.get("last_update_id")
            if isinstance(raw_upd, str) and raw_upd:
                self.last_update_id = raw_upd
        elif isinstance(checkpoint, Mapping):
            raw_rev = checkpoint.get("revision")
            if isinstance(raw_rev, int) and not isinstance(raw_rev, bool) and raw_rev >= 0:
                self.revision = raw_rev
            self.next_task_id = max(self.revision + 1, 1)
            raw_upd = checkpoint.get("last_update_id")
            if isinstance(raw_upd, str) and raw_upd:
                self.last_update_id = raw_upd

    @staticmethod
    def _sanitize_task(task: Mapping[str, Any]) -> dict[str, Any]:
        clean = dict(task)
        if clean.get("source") == "spoken_summary" and isinstance(clean.get("request"), str):
            clean["request"] = _trim_utf8_bytes(clean["request"], MAX_SPOKEN_SUMMARY_BYTES)
        return clean

    def allocate_task_id(self) -> int:
        tid = self.next_task_id
        self.next_task_id += 1
        return tid

    def active_task_id(self) -> int | None:
        for tid, rec in sorted(self.tasks.items()):
            if rec.get("state") == "active":
                return tid
        return None

    def _commit_mutation(
        self,
        *,
        origin_event_id: str | None = None,
        upsert_tasks: list[dict[str, Any]] | None = None,
        delete_task_ids: list[int] | None = None,
    ) -> tuple[int, list[dict[str, Any]]]:
        base_revision = self.revision
        self.revision += 1
        update_id = f"upd_{uuid.uuid4().hex}"
        self.last_update_id = update_id
        mutation: dict[str, Any] = {
            "update_id": update_id,
            "base_revision": base_revision,
            "next_task_id": self.next_task_id,
            "upsert_tasks": upsert_tasks or [],
            "delete_task_ids": delete_task_ids or [],
            "upsert_files": [],
            "delete_file_ids": [],
            "upsert_items": [],
            "delete_item_ids": [],
        }
        if origin_event_id:
            mutation["origin_event_id"] = str(origin_event_id)
        return self.revision, encode_memory_update_events(mutation)

    def start_task(
        self,
        *,
        title: str,
        request: str,
        source: str = "typed",
        submission_id: str | None = None,
        origin_event_id: str | None = None,
        task_id: int | None = None,
    ) -> tuple[int, int, list[dict[str, Any]]]:
        eff_source = "spoken_summary" if source == "spoken_summary" else "typed"
        if task_id is not None and task_id > 0:
            tid = int(task_id)
            if tid >= self.next_task_id:
                self.next_task_id = tid + 1
        else:
            tid = self.allocate_task_id()
        now = time.time()
        upserts: list[dict[str, Any]] = []
        for existing_id, existing in self.tasks.items():
            if existing_id != tid and existing.get("state") == "active":
                existing["state"] = "queued"
                existing["changed"] = now
                existing["deactivated"] = now
                upserts.append(dict(existing))
        record: dict[str, Any] = {
            "id": tid,
            "title": str(title or "Skydive Task"),
            "request": _trim_utf8_bytes(str(request or ""), MAX_SPOKEN_SUMMARY_BYTES)
            if eff_source == "spoken_summary"
            else str(request or ""),
            "source": eff_source,
            "state": "active",
            "hidden": False,
            "created": now,
            "changed": now,
            "activated": now,
            "last_accessed": now,
        }
        if submission_id:
            record["submission_id"] = str(submission_id)
        self.tasks[tid] = record
        upserts.append(dict(record))
        new_rev, events = self._commit_mutation(origin_event_id=origin_event_id, upsert_tasks=upserts)
        return tid, new_rev, events

    def finish_task(
        self,
        task_id: int,
        *,
        origin_event_id: str | None = None,
        reason: str | None = None,
    ) -> tuple[int, list[dict[str, Any]]] | None:
        existing = self.tasks.get(int(task_id))
        if existing is None or existing.get("state") == "done":
            return None
        now = time.time()
        updated = dict(existing)
        updated["state"] = "done"
        updated["changed"] = now
        updated["deactivated"] = now
        if reason:
            updated["reason"] = str(reason)[:240]
        self.tasks[int(task_id)] = updated
        return self._commit_mutation(origin_event_id=origin_event_id, upsert_tasks=[dict(updated)])

    def transition_task(
        self,
        old_task_id: int | None,
        *,
        title: str,
        request: str,
        source: str = "typed",
        submission_id: str | None = None,
        origin_event_id: str | None = None,
        task_id: int | None = None,
        old_reason: str | None = "preempted",
    ) -> tuple[int, int, list[dict[str, Any]]]:
        """Atomically mark ``old_task_id`` (and any other active task) done and activate a new task in one revision."""
        eff_source = "spoken_summary" if source == "spoken_summary" else "typed"
        if task_id is not None and task_id > 0:
            tid = int(task_id)
            if tid >= self.next_task_id:
                self.next_task_id = tid + 1
        else:
            tid = self.allocate_task_id()
        now = time.time()
        upserts: list[dict[str, Any]] = []
        target_old_ids: list[int] = []
        if old_task_id is not None:
            target_old_ids.append(int(old_task_id))
        for existing_id, existing in self.tasks.items():
            if existing_id != tid and existing.get("state") == "active" and existing_id not in target_old_ids:
                target_old_ids.append(existing_id)
        seen_old: set[int] = set()
        for oid in target_old_ids:
            if oid == tid or oid in seen_old:
                continue
            existing = self.tasks.get(oid)
            if existing is None or existing.get("state") == "done":
                continue
            seen_old.add(oid)
            updated_old = dict(existing)
            updated_old["state"] = "done"
            updated_old["changed"] = now
            updated_old["deactivated"] = now
            if old_reason:
                updated_old["reason"] = str(old_reason)[:240]
            self.tasks[oid] = updated_old
            upserts.append(dict(updated_old))
        record: dict[str, Any] = {
            "id": tid,
            "title": str(title or "Skydive Task"),
            "request": _trim_utf8_bytes(str(request or ""), MAX_SPOKEN_SUMMARY_BYTES)
            if eff_source == "spoken_summary"
            else str(request or ""),
            "source": eff_source,
            "state": "active",
            "hidden": False,
            "created": now,
            "changed": now,
            "activated": now,
            "last_accessed": now,
        }
        if submission_id:
            record["submission_id"] = str(submission_id)
        self.tasks[tid] = record
        upserts.append(dict(record))
        new_rev, events = self._commit_mutation(origin_event_id=origin_event_id, upsert_tasks=upserts)
        return tid, new_rev, events

    def handle_ack(self, *, update_id: str = "", revision: Any = None, outcome: str = "") -> str:
        low_outcome = str(outcome or "").strip().lower()
        rev_int = revision if isinstance(revision, int) and not isinstance(revision, bool) and revision >= 0 else None
        if rev_int is not None:
            self.last_ack_revision = rev_int
        if any(tok in low_outcome for tok in ("conflict", "resync", "reject", "stale", "error", "mismatch")):
            self.needs_resync = True
            self.last_conflict_outcome = low_outcome or "conflict"
            if rev_int is not None and rev_int > self.revision:
                self.revision = rev_int
            return "conflict"
        if rev_int is not None and rev_int >= self.revision:
            self.revision = rev_int
        if update_id and update_id == self.last_update_id:
            self.needs_resync = False
        return "ok"


def encode_skydive_event(event: Mapping[str, Any]) -> str:
    """Serialize a Skydive DataChannel event, enforcing the 64 KiB wire cap."""
    encoded = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) <= SKYDIVE_MAX_EVENT_BYTES:
        return encoded
    if "title" in event and isinstance(event["title"], str):
        shrunk = dict(event)
        shrunk["title"] = _trim_utf8_bytes(event["title"], 4096)
        encoded = json.dumps(shrunk, ensure_ascii=False, separators=(",", ":"))
    elif "message" in event and isinstance(event["message"], str):
        shrunk = dict(event)
        shrunk["message"] = _trim_utf8_bytes(event["message"], 4096)
        encoded = json.dumps(shrunk, ensure_ascii=False, separators=(",", ":"))
    return encoded


def translate_skydive_client_event(raw_text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Translate a Skydive client DataChannel event.

    Returns ``(skydive_replies, upstream_oai_events, clear_audio)``.
    """
    try:
        obj = json.loads(raw_text)
    except Exception:
        return [], [], False
    if not isinstance(obj, dict):
        return [], [], False
    ev_type = str(obj.get("type") or "").strip()

    if ev_type == "input.text.append":
        text = str(obj.get("text") or "").strip()
        client_event_id = obj.get("event_id")
        submission_id = obj.get("submission_id")
        replies: list[dict[str, Any]] = []
        if client_event_id is not None:
            accepted: dict[str, Any] = {
                "type": "input.accepted",
                "delivery": "inference_transport",
                "client_event_id": str(client_event_id),
            }
            if submission_id is not None:
                accepted["submission_id"] = str(submission_id)
            replies.append(accepted)
        if not text:
            return replies, [], False
        upstream = [
            {
                "type": "conversation.item.create",
                "item": {
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": text}],
                },
            },
            {"type": "response.create"},
        ]
        return replies, upstream, False

    if ev_type == "audio_clear":
        # Bailian WebRTC rejects `output_audio_buffer.clear` with invalid_value.
        # Flush local outbound audio immediately; caller sends `response.cancel`
        # only when an upstream response is actively in flight.
        return [], [], True

    if ev_type == "tool.result.submit":
        call_id = str(obj.get("call_id") or "").strip()
        if not call_id:
            return [], [], False
        output = obj.get("output")
        out_str = output if isinstance(output, str) else json.dumps(output, ensure_ascii=False)
        return (
            [],
            [
                {
                    "type": "conversation.item.create",
                    "item": {
                        "type": "function_call_output",
                        "call_id": call_id,
                        "output": out_str,
                    },
                },
                {"type": "response.create"},
            ],
            False,
        )

    # computer.command.results, computer.input.nack, telemetry.report are consumed silently by the bridge
    return [], [], False


def translate_upstream_event(
    obj: Mapping[str, Any],
    state: dict[str, Any],
) -> tuple[list[dict[str, Any]], bool]:
    """Translate an upstream OpenAI/Bailian oai-events message into Skydive events.

    Returns ``(skydive_events, clear_audio)``.
    """
    ev_type = str(obj.get("type") or "").strip()
    if ev_type == "session.created":
        state["upstream_ready"] = True
        return [], False

    if ev_type == "input_audio_buffer.speech_started":
        return [{"type": "audio_clear"}], True

    if ev_type in (
        "response.audio_transcript.delta",
        "response.output_audio_transcript.delta",
        "response.text.delta",
        "response.output_text.delta",
    ):
        delta = str(obj.get("delta") or "")
        if not delta:
            return [], False
        item_id = str(obj.get("item_id") or obj.get("response_id") or "assistant")
        buf_map = state.setdefault("transcripts", {})
        cur = (buf_map.get(item_id, "") + delta)[-2000:]
        buf_map[item_id] = cur
        state["response_has_transcript"] = True
        return [build_skydive_label_update(item_id, cur)], False

    if ev_type in (
        "response.audio_transcript.done",
        "response.output_audio_transcript.done",
        "response.text.done",
        "response.output_text.done",
    ):
        text_val = str(obj.get("transcript") or obj.get("text") or "").strip()
        item_id = str(obj.get("item_id") or obj.get("response_id") or "assistant")
        if text_val:
            state.setdefault("transcripts", {})[item_id] = text_val[:2000]
            state["response_has_transcript"] = True
            return [build_skydive_label_update(item_id, text_val[:2000])], False
        return [], False

    if ev_type == "error":
        err = obj.get("error")
        err_type = ""
        if isinstance(err, Mapping):
            code = str(err.get("code") or "upstream_error")
            msg = redact_text(str(err.get("message") or "Upstream realtime error"))
            if err.get("type"):
                err_type = str(err["type"])[:64]
        else:
            code = "upstream_error"
            msg = redact_text(str(err or "Upstream realtime error"))
        err_payload: dict[str, Any] = {"code": code, "message": msg[:1000]}
        if err_type:
            err_payload["type"] = err_type
        return [{"type": "error", "error": err_payload}], False

    if ev_type == "session.closed":
        return [{"type": "closed", "reason": "server_closed", "message": "Upstream closed session"}], False

    if ev_type == "response.created":
        state["response_has_transcript"] = False
        state["response_has_tool_call"] = False
        return [build_skydive_label_update("assistant_status", "正在思考…")], False

    if ev_type == "response.function_call_arguments.done":
        name = str(obj.get("name") or "").strip()
        if name:
            state["response_has_tool_call"] = True
            return [build_skydive_label_update("assistant_status", "正在查看屏幕并执行…")], False

    if ev_type == "response.done":
        had_tool = bool(state.pop("response_has_tool_call", False))
        had_transcript = bool(state.pop("response_has_transcript", False))
        if not had_tool and not had_transcript:
            return [build_skydive_label_update("assistant_status", None)], False
        return [], False

    return [], False


def build_skydive_label_update(label_id: str, title: str | None) -> dict[str, Any]:
    """Build a native Skydive ``computer.label.updated`` event.

    In Skydive.app ``26.1217.1002610`` (``SkydiveAppEvent.label``), this is the
    native live text/status event on the DataChannel: ``label_id`` is required,
    ``title`` is optional (``None`` clears the active label when ``label_id``
    matches).
    """
    payload: dict[str, Any] = {
        "type": "computer.label.updated",
        "label_id": str(label_id or "assistant")[:128],
    }
    if title is None:
        payload["title"] = None
    else:
        # Collapse control characters / line breaks to spaces while keeping trailing space for streaming deltas.
        sanitized = re.sub(r"[\x00-\x1f\x7f]+", " ", str(title))
        payload["title"] = _trim_utf8_bytes(sanitized, 2000)
    return payload


def build_skydive_session_update(
    *,
    session_context: str = "",
    instructions: str = DEFAULT_ASSISTANT_INSTRUCTIONS,
    include_tools: bool = True,
    voice: str = "",
    turn_detection: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an OpenAI/Bailian Realtime session.update payload.

    Deliberately omits ``voice`` unless explicitly supplied, because Bailian
    ``qwen3.8-omni-flash-realtime`` rejects voices such as ``Cherry`` with 400
    and defaults to ``Tina``.
    """
    merged_instructions = (instructions or DEFAULT_ASSISTANT_INSTRUCTIONS).strip()
    ctx = (session_context or "").strip()[:1500]
    if ctx:
        merged_instructions = f"{merged_instructions}\n\n附加背景：\n{ctx}"
    session: dict[str, Any] = {
        "modalities": ["text", "audio"],
        "instructions": merged_instructions[:3500],
    }
    if voice:
        session["voice"] = voice
    if turn_detection is not None:
        session["turn_detection"] = dict(turn_detection)
    else:
        session["turn_detection"] = {
            "type": "server_vad",
            "threshold": 0.72,
            "prefix_padding_ms": 300,
            "silence_duration_ms": 800,
        }
    if include_tools:
        session["tools"] = [COMPUTER_ACTION_TOOL_SCHEMA]
    return {"type": "session.update", "session": session}


def _scale_coord(
    value: Any,
    *,
    axis: int,
    frame_size: tuple[int, int] | None,
    jpeg_size: tuple[int, int] | None,
) -> int | None:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num):
        return None
    if frame_size and jpeg_size and jpeg_size[axis] > 0 and frame_size[axis] > 0:
        num = num * (frame_size[axis] / jpeg_size[axis])
    out = int(round(num))
    if frame_size and frame_size[axis] > 0:
        out = max(0, min(out, frame_size[axis] - 1))
    else:
        out = max(0, out)
    return out


def _normalize_key_name(raw_key: str) -> str:
    cleaned = str(raw_key or "").strip().lower()
    if not cleaned:
        return ""
    return _KEY_NAME_ALIASES.get(cleaned, cleaned)[:64]


def _extract_axis_value(
    raw_val: Any,
    *,
    axis: int,
    frame_size: tuple[int, int] | None,
    jpeg_size: tuple[int, int] | None,
) -> dict[str, int] | None:
    if isinstance(raw_val, Mapping):
        if "relative" in raw_val and raw_val.get("relative") is not None:
            try:
                num = float(raw_val["relative"])
                if not math.isfinite(num):
                    return None
                return {"relative": int(round(num))}
            except (TypeError, ValueError):
                return None
        if "absolute" in raw_val and raw_val.get("absolute") is not None:
            coord = _scale_coord(raw_val["absolute"], axis=axis, frame_size=frame_size, jpeg_size=jpeg_size)
            return {"absolute": coord} if coord is not None else None
        return None
    coord = _scale_coord(raw_val, axis=axis, frame_size=frame_size, jpeg_size=jpeg_size)
    return {"absolute": coord} if coord is not None else None


def _normalize_skydive_cmd_type(raw_type: Any) -> str:
    cmd_type = str(raw_type or "").strip().lower()
    if cmd_type.startswith("computer."):
        cmd_type = cmd_type[len("computer."):]
    if cmd_type == "type":
        return "text"
    return cmd_type


def _normalize_point(
    raw_pt: Any,
    *,
    frame_size: tuple[int, int] | None,
    jpeg_size: tuple[int, int] | None,
) -> dict[str, int] | None:
    if isinstance(raw_pt, Mapping):
        rx = raw_pt.get("x")
        ry = raw_pt.get("y")
    elif isinstance(raw_pt, (list, tuple)) and len(raw_pt) == 2:
        rx, ry = raw_pt[0], raw_pt[1]
    else:
        return None
    px = _scale_coord(rx, axis=0, frame_size=frame_size, jpeg_size=jpeg_size)
    py = _scale_coord(ry, axis=1, frame_size=frame_size, jpeg_size=jpeg_size)
    if px is None or py is None:
        return None
    return {"x": px, "y": py}


def _build_move_command(
    action: Mapping[str, Any],
    *,
    frame_size: tuple[int, int] | None = None,
    jpeg_size: tuple[int, int] | None = None,
) -> dict[str, Any] | None:
    if action.get("relative"):
        try:
            dx = float(action.get("dx", action.get("x", 0)))
            dy = float(action.get("dy", action.get("y", 0)))
        except (TypeError, ValueError):
            return None
        if not (math.isfinite(dx) and math.isfinite(dy)):
            return None
        return {
            "type": "computer.move",
            "x": {"relative": int(round(dx))},
            "y": {"relative": int(round(dy))},
        }
    x_axis = _extract_axis_value(action.get("x"), axis=0, frame_size=frame_size, jpeg_size=jpeg_size)
    y_axis = _extract_axis_value(action.get("y"), axis=1, frame_size=frame_size, jpeg_size=jpeg_size)
    if x_axis is None or y_axis is None:
        return None
    return {"type": "computer.move", "x": x_axis, "y": y_axis}


def build_skydive_command(
    action: Mapping[str, Any],
    *,
    frame_size: tuple[int, int] | None = None,
    jpeg_size: tuple[int, int] | None = None,
) -> dict[str, Any] | None:
    """Validate and normalize a planned action into a Skydive v1 wire Command JSON object.

    Uses the ``computer.<kind>`` type prefix and tagged coordinate axes
    (``{"absolute": int}`` / ``{"relative": int}``) expected by Skydive.app.
    """
    if not isinstance(action, Mapping):
        return None
    cmd_type = _normalize_skydive_cmd_type(action.get("type"))
    if cmd_type not in _ALLOWED_SKYDIVE_COMMANDS or cmd_type == "double_click":
        return None

    if cmd_type in ("inspect", "release", "stop", "hangup", "confirm.cancel", "canvas.list"):
        return {"type": f"computer.{cmd_type}"}

    if cmd_type in ("clear", "annotations.clear"):
        return {"type": "computer.annotations.clear"}

    if cmd_type == "move":
        return _build_move_command(action, frame_size=frame_size, jpeg_size=jpeg_size)

    if cmd_type in ("click", "drag"):
        btn = str(action.get("button") or "left").strip().lower()
        if btn not in ("left", "right", "middle"):
            btn = "left"
        return {"type": f"computer.{cmd_type}", "button": btn}

    if cmd_type == "scroll":
        try:
            dy = float(action.get("dy", 0))
            dx = float(action.get("dx", 0))
        except (TypeError, ValueError):
            return None
        if not (math.isfinite(dy) and math.isfinite(dx)):
            return None
        return {"type": "computer.scroll", "dy": int(round(dy)), "dx": int(round(dx))}

    if cmd_type == "angle":
        try:
            degrees = float(action.get("degrees"))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None
        if not math.isfinite(degrees):
            return None
        return {"type": "computer.angle", "degrees": degrees}

    if cmd_type in ("press", "hold"):
        key = _normalize_key_name(str(action.get("key") or ""))
        char = str(action.get("character") or "")
        if key:
            return {"type": f"computer.{cmd_type}", "key": key}
        if char:
            return {"type": f"computer.{cmd_type}", "character": char[:8]}
        return None

    if cmd_type == "hotkey":
        name = str(action.get("name") or action.get("key") or "").strip().lower()
        if not name:
            return None
        return {"type": "computer.hotkey", "name": name[:64]}

    if cmd_type == "text":
        text = str(action.get("text") or "")
        if not text:
            return None
        return {"type": "computer.text", "text": text[:2000]}

    if cmd_type == "sleep":
        try:
            ms = int(round(float(action.get("ms", 200))))
        except (TypeError, ValueError):
            return None
        return {"type": "computer.sleep", "ms": max(10, min(ms, 5000))}

    if cmd_type == "wait":
        try:
            ts = float(action.get("timestamp"))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None
        if not math.isfinite(ts):
            return None
        return {"type": "computer.wait", "timestamp": ts}

    if cmd_type == "confirm":
        at_pt = _normalize_point(action.get("at"), frame_size=frame_size, jpeg_size=jpeg_size)
        try:
            ms = float(action.get("ms", 15_000.0))
        except (TypeError, ValueError):
            return None
        if at_pt is None or not math.isfinite(ms) or ms < 0:
            return None
        out_cf: dict[str, Any] = {"type": "computer.confirm", "at": at_pt, "ms": ms}
        act = str(action.get("action") or "").strip()
        if act:
            out_cf["action"] = act[:200]
        return out_cf

    def _normalize_style(raw_style: Any) -> dict[str, Any] | None:
        if not isinstance(raw_style, Mapping):
            return None
        st: dict[str, Any] = {}
        for sk in ("stroke", "fill", "text_style"):
            val = raw_style.get(sk)
            if isinstance(val, str) and val.strip():
                st[sk] = val.strip()[:64]
        col = raw_style.get("color") or raw_style.get("text_color")
        if isinstance(col, str) and col.strip():
            st["color"] = col.strip()[:64]
        wid = raw_style.get("width") if "width" in raw_style else raw_style.get("line_width")
        if wid is not None and not isinstance(wid, bool):
            try:
                wf = float(wid)
                if math.isfinite(wf) and wf >= 0:
                    st["width"] = wf
            except (TypeError, ValueError):
                pass
        fsz = raw_style.get("font_size")
        if fsz is not None and not isinstance(fsz, bool):
            try:
                ff = float(fsz)
                if math.isfinite(ff) and ff > 0:
                    st["font_size"] = ff
            except (TypeError, ValueError):
                pass
        return st or None

    def _attach_draw_meta(payload: dict[str, Any]) -> dict[str, Any]:
        st = _normalize_style(action.get("style"))
        if st:
            payload["style"] = st
        did = action.get("drawing_id")
        if isinstance(did, str) and did.strip():
            payload["drawing_id"] = did.strip()[:128]
        return payload

    if cmd_type == "label":
        at_pt = _normalize_point(action.get("at"), frame_size=frame_size, jpeg_size=jpeg_size)
        text_val = str(action.get("text") or action.get("title") or "").strip()
        if at_pt is None or not text_val:
            return None
        return _attach_draw_meta({"type": "computer.label", "at": at_pt, "text": text_val[:200]})

    if cmd_type in ("box", "fill", "rect", "platter", "line"):
        if "from" in action and "to" in action:
            frm = _normalize_point(action.get("from"), frame_size=frame_size, jpeg_size=jpeg_size)
            to = _normalize_point(action.get("to"), frame_size=frame_size, jpeg_size=jpeg_size)
            if frm is None or to is None:
                return None
            out_shape: dict[str, Any] = {"type": f"computer.{cmd_type}", "from": frm, "to": to}
        else:
            origin = _normalize_point(action.get("origin"), frame_size=frame_size, jpeg_size=jpeg_size)
            size = _normalize_point(action.get("size"), frame_size=frame_size, jpeg_size=jpeg_size)
            if origin is None or size is None or size["x"] <= 0 or size["y"] <= 0:
                return None
            out_shape = {
                "type": f"computer.{cmd_type}",
                "from": origin,
                "to": {"x": origin["x"] + size["x"], "y": origin["y"] + size["y"]},
            }
        if cmd_type in ("rect", "platter") and action.get("radius") is not None and not isinstance(action.get("radius"), bool):
            try:
                rad = float(action["radius"])
                if math.isfinite(rad) and rad >= 0:
                    out_shape["radius"] = rad
            except (TypeError, ValueError):
                pass
        return _attach_draw_meta(out_shape)

    if cmd_type == "circle":
        ctr = _normalize_point(action.get("center"), frame_size=frame_size, jpeg_size=jpeg_size)
        try:
            rad_i = int(round(float(action.get("radius"))))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None
        if ctr is None or rad_i < 0:
            return None
        return _attach_draw_meta({"type": "computer.circle", "center": ctr, "radius": rad_i})

    if cmd_type == "arc":
        ctr = _normalize_point(action.get("center"), frame_size=frame_size, jpeg_size=jpeg_size)
        try:
            rad_i = int(round(float(action.get("radius"))))  # type: ignore[arg-type]
            s_deg = int(round(float(action.get("start_degrees"))))  # type: ignore[arg-type]
            e_deg = int(round(float(action.get("end_degrees"))))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None
        if ctr is None or rad_i < 0:
            return None
        return _attach_draw_meta({
            "type": "computer.arc",
            "center": ctr,
            "radius": rad_i,
            "start_degrees": s_deg,
            "end_degrees": e_deg,
        })

    if cmd_type == "polyline":
        raw_pts = action.get("points")
        if not isinstance(raw_pts, list) or len(raw_pts) < 2:
            return None
        pts = [_normalize_point(p, frame_size=frame_size, jpeg_size=jpeg_size) for p in raw_pts]
        clean_pts = [p for p in pts if p is not None]
        if len(clean_pts) < 2:
            return None
        return _attach_draw_meta({"type": "computer.polyline", "points": clean_pts})

    if cmd_type == "canvas":
        cid = str(action.get("canvas_id") or "").strip()
        act = str(action.get("action") or "").strip()
        if not cid or not act:
            return None
        out_cv: dict[str, Any] = {"type": "computer.canvas", "canvas_id": cid[:128], "action": act[:64]}
        if isinstance(action.get("title"), str) and action["title"].strip():
            out_cv["title"] = action["title"].strip()[:200]
        if "origin" in action:
            orig = _normalize_point(action.get("origin"), frame_size=frame_size, jpeg_size=jpeg_size)
            if orig is not None:
                out_cv["origin"] = orig
        if "size" in action:
            sz = _normalize_point(action.get("size"), frame_size=frame_size, jpeg_size=jpeg_size)
            if sz is not None:
                out_cv["size"] = sz
        return out_cv

    if cmd_type == "ink":
        tool = str(action.get("tool") or "").strip().lower()
        if not tool:
            return None
        out_ink: dict[str, Any] = {
            "type": "computer.ink",
            "tool": tool[:32],
            "points": [str(p) for p in (action.get("points") or []) if isinstance(p, str)],
        }
        for fk in ("gesture", "color"):
            val = action.get(fk)
            if isinstance(val, str) and val.strip():
                out_ink[fk] = val.strip()[:64]
        for nf in ("size", "speed"):
            val = action.get(nf)
            if val is not None and not isinstance(val, bool):
                try:
                    fv = float(val)
                    if math.isfinite(fv) and fv >= 0:
                        out_ink[nf] = fv
                except (TypeError, ValueError):
                    pass
        if isinstance(action.get("text"), str) and action["text"]:
            out_ink["text"] = action["text"][:500]
        return out_ink

    if cmd_type in ("task.activate", "task.dismiss", "task.finish"):
        raw_tid = action.get("task_id")
        if isinstance(raw_tid, bool) or raw_tid is None:
            return None
        tid_s = str(raw_tid).strip()
        if not tid_s.isascii() or not tid_s.isdigit():
            return None
        tid_i = int(tid_s)
        if tid_i <= 0 or tid_i > 0xFFFF_FFFF_FFFF_FFFF:
            return None
        return {"type": f"computer.{cmd_type}", "task_id": tid_i}

    return None


def build_skydive_commands(
    actions: list[Mapping[str, Any]],
    *,
    frame_size: tuple[int, int] | None = None,
    jpeg_size: tuple[int, int] | None = None,
    max_commands: int = DEFAULT_MAX_COMMANDS_PER_BATCH,
) -> list[dict[str, Any]]:
    """Normalize and expand planner actions into valid Skydive v1 wire commands.

    Expands shorthand forms such as:
    - ``click`` with ``x``/``y`` -> ``[computer.move, computer.click]``
    - ``double_click`` -> ``[optional computer.move, computer.click, computer.click]``
    - ``drag`` with ``from``/``to`` -> ``[computer.move, computer.drag, computer.move, computer.release]``
    - ``hotkey`` chord with ``+`` (e.g. ``cmd+space``) -> ``[computer.hold..., computer.press, computer.release]``
    """
    out: list[dict[str, Any]] = []
    cap = max(1, int(max_commands))
    needs_release = False

    def _expand_one(action: Mapping[str, Any]) -> list[dict[str, Any]]:
        if not isinstance(action, Mapping):
            return []
        cmd_type = _normalize_skydive_cmd_type(action.get("type"))
        if cmd_type == "click" and action.get("x") is not None and action.get("y") is not None:
            mv = _build_move_command(action, frame_size=frame_size, jpeg_size=jpeg_size)
            clk = build_skydive_command({"type": "click", "button": action.get("button", "left")})
            return [c for c in (mv, clk) if c is not None]
        if cmd_type == "double_click":
            seq: list[dict[str, Any]] = []
            if action.get("x") is not None and action.get("y") is not None:
                mv = _build_move_command(action, frame_size=frame_size, jpeg_size=jpeg_size)
                if mv is None:
                    return []
                seq.append(mv)
            clk = build_skydive_command({"type": "click", "button": action.get("button", "left")})
            if clk is not None:
                seq.extend([dict(clk), dict(clk)])
            return seq
        if cmd_type == "drag" and isinstance(action.get("from"), (Mapping, list, tuple)) and isinstance(action.get("to"), (Mapping, list, tuple)):
            frm = _normalize_point(action.get("from"), frame_size=frame_size, jpeg_size=jpeg_size)
            to = _normalize_point(action.get("to"), frame_size=frame_size, jpeg_size=jpeg_size)
            if frm is None or to is None:
                return []
            btn = str(action.get("button") or "left").strip().lower()
            if btn not in ("left", "right", "middle"):
                btn = "left"
            return [
                {"type": "computer.move", "x": {"absolute": frm["x"]}, "y": {"absolute": frm["y"]}},
                {"type": "computer.drag", "button": btn},
                {"type": "computer.move", "x": {"absolute": to["x"]}, "y": {"absolute": to["y"]}},
                {"type": "computer.release"},
            ]
        if cmd_type == "hotkey":
            raw_name = str(action.get("name") or action.get("key") or "").strip().lower()
            if "+" in raw_name:
                parts = [_normalize_key_name(p) for p in raw_name.split("+") if p.strip()]
                if len(parts) >= 2:
                    seq = [{"type": "computer.hold", "key": k} for k in parts[:-1]]
                    seq.append({"type": "computer.press", "key": parts[-1]})
                    seq.append({"type": "computer.release"})
                    return seq
        single = build_skydive_command(action, frame_size=frame_size, jpeg_size=jpeg_size)
        return [single] if single is not None else []

    for raw_action in actions[:DEFAULT_MAX_PLANNER_COMMANDS]:
        expanded = _expand_one(raw_action)
        if not expanded:
            continue
        # Skydive DesktopInput.swift rejects computer.text and computer.hotkey while any key/modifier is held.
        if needs_release and expanded[0].get("type") in ("computer.text", "computer.hotkey"):
            expanded = [{"type": "computer.release"}, *expanded]
        adds_hold = any(c.get("type") in ("computer.hold", "computer.drag") for c in expanded)
        ends_release = expanded[-1].get("type") == "computer.release"
        reserve = 1 if (needs_release and not ends_release and expanded[0].get("type") != "computer.release") or (adds_hold and not ends_release) else 0
        if len(out) + len(expanded) + reserve > cap:
            break
        for cmd in expanded:
            if (
                out
                and cmd.get("type") == "computer.move"
                and out[-1].get("type") == "computer.move"
                and out[-1] == cmd
            ):
                continue
            out.append(cmd)
            ct = cmd.get("type")
            if ct in ("computer.hold", "computer.drag"):
                needs_release = True
            elif ct == "computer.release":
                needs_release = False

    if needs_release:
        if len(out) >= cap:
            out[-1] = {"type": "computer.release"}
        else:
            out.append({"type": "computer.release"})
    return out


def unix_to_ntp_ms(unix_s: float | None = None) -> int:
    """Convert Unix epoch seconds to RFC 5905 NTP milliseconds (matches Skydive.app 2208988800.0 offset)."""
    t = time.time() if unix_s is None else float(unix_s)
    return int(round((t + NTP_EPOCH_OFFSET_S) * 1000.0))


def _valid_ntp_ms(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(float(value)):
        return None
    iv = int(round(float(value)))
    # Reject Unix-ms or tiny numbers; real NTP ms in 2020-2040 is ~3.8e12..4.4e12.
    if iv < 3_000_000_000_000 or iv > 6_000_000_000_000:
        return None
    return iv


def ntp_q32_32_to_ms(q32_32: int, *, reference_ntp_s: int | None = None) -> int:
    """Convert an RFC 5905 Q32.32 NTP timestamp to integer ms matching Skydive.app 0x100432930."""
    raw = int(q32_32) & 0xFFFF_FFFF_FFFF_FFFF
    now_s = int(time.time() + NTP_EPOCH_OFFSET_S) if reference_ntp_s is None else int(reference_ntp_s)
    # Unwrap 32-bit NTP seconds relative to now_s using signed arithmetic shift.
    diff = (raw - (now_s << 32)) & 0xFFFF_FFFF_FFFF_FFFF
    if diff >= (1 << 63):
        diff -= 1 << 64
    sec = now_s + (diff >> 32)
    frac = raw & 0xFFFF_FFFF
    return sec * 1000 + ((frac * 1000) >> 32)


def extract_sdp_video_payload_types(sdp: str) -> tuple[set[int], set[int]]:
    """Return ``(all_video_pts, h264_pts)`` parsed from the ``m=video`` section of an SDP."""
    all_pts: set[int] = set()
    h264_pts: set[int] = set()
    excluded_pts: set[int] = set()
    in_video = False
    for raw in (sdp or "").replace("\r\n", "\n").splitlines():
        ln = raw.strip()
        if ln.startswith("m="):
            in_video = ln.lower().startswith("m=video ")
            if in_video:
                for tok in ln.split()[3:]:
                    if tok.isdigit():
                        all_pts.add(int(tok))
            continue
        if not in_video or not ln.startswith("a=rtpmap:"):
            continue
        rest = ln[len("a=rtpmap:"):].strip()
        parts = rest.split(None, 1)
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        pt = int(parts[0])
        codec = parts[1].split("/", 1)[0].strip().lower()
        all_pts.add(pt)
        if codec == "h264":
            h264_pts.add(pt)
        elif codec in ("rtx", "red", "ulpfec", "flexfec-03"):
            excluded_pts.add(pt)
    if not h264_pts:
        h264_pts = all_pts - excluded_pts
    return all_pts, h264_pts


def extract_offer_video_extmaps(sdp: str) -> list[tuple[int, str]]:
    """Parse ``a=extmap:<id>[/dir] <uri>`` entries from the ``m=video`` section of an SDP."""
    out: list[tuple[int, str]] = []
    in_video = False
    for raw in (sdp or "").replace("\r\n", "\n").splitlines():
        ln = raw.strip()
        if ln.startswith("m="):
            in_video = ln.lower().startswith("m=video ")
            continue
        if not in_video or not ln.startswith("a=extmap:"):
            continue
        rest = ln[len("a=extmap:"):].strip()
        parts = rest.split()
        if len(parts) < 2:
            continue
        id_tok = parts[0].split("/", 1)[0]
        if not id_tok.isdigit():
            continue
        ext_id = int(id_tok)
        if 1 <= ext_id <= 255:
            out.append((ext_id, parts[1].strip()))
    return out


def extract_offer_video_extmap_id(sdp: str, uri: str = ABS_CAPTURE_TIME_URI) -> int | None:
    """Return the negotiated ``m=video`` RTP header extension ID for ``uri``, if offered."""
    target = (uri or "").strip().lower()
    for ext_id, ext_uri in extract_offer_video_extmaps(sdp):
        if ext_uri.lower() == target:
            return ext_id
    return None


def parse_rtp_abs_capture_ntp_ms(
    packet_bytes: bytes,
    ext_id: int,
    *,
    reference_ntp_s: int | None = None,
) -> int | None:
    """Extract RFC 5905 NTP ms from an RTP packet's ``abs-capture-time`` header extension."""
    if not ext_id or len(packet_bytes) < 12:
        return None
    b0 = packet_bytes[0]
    if (b0 >> 6) != 2:
        return None
    has_ext = (b0 >> 4) & 1
    if not has_ext:
        return None
    cc = b0 & 0x0F
    pos = 12 + 4 * cc
    if pos + 4 > len(packet_bytes):
        return None
    profile, words = struct.unpack_from("!HH", packet_bytes, pos)
    pos += 4
    end = pos + words * 4
    if end > len(packet_bytes):
        return None
    if profile == 0xBEDE:
        while pos < end:
            hdr = packet_bytes[pos]
            if hdr == 0:
                pos += 1
                continue
            x_id = (hdr & 0xF0) >> 4
            if x_id == 15:
                break
            x_len = (hdr & 0x0F) + 1
            pos += 1
            if pos + x_len > end:
                return None
            if x_id == ext_id and x_len in (8, 16):
                q32 = struct.unpack_from("!Q", packet_bytes, pos)[0]
                return _valid_ntp_ms(ntp_q32_32_to_ms(q32, reference_ntp_s=reference_ntp_s))
            pos += x_len
    elif profile == 0x1000:
        while pos < end:
            if packet_bytes[pos] == 0:
                pos += 1
                continue
            if pos + 2 > end:
                return None
            x_id, x_len = struct.unpack_from("!BB", packet_bytes, pos)
            pos += 2
            if pos + x_len > end:
                return None
            if x_id == ext_id and x_len in (8, 16):
                q32 = struct.unpack_from("!Q", packet_bytes, pos)[0]
                return _valid_ntp_ms(ntp_q32_32_to_ms(q32, reference_ntp_s=reference_ntp_s))
            pos += x_len
    return None


def extract_rtp_payload(packet_bytes: bytes) -> tuple[int, int, int, bytes] | None:
    """Parse an RTP v2 packet header and return ``(pt, ssrc, seq, payload)``."""
    n = len(packet_bytes)
    if n < 12:
        return None
    b0 = packet_bytes[0]
    if (b0 >> 6) != 2:
        return None
    has_pad = bool(b0 & 0x20)
    has_ext = bool(b0 & 0x10)
    cc = b0 & 0x0F
    pt = packet_bytes[1] & 0x7F
    seq = struct.unpack_from("!H", packet_bytes, 2)[0]
    ssrc = struct.unpack_from("!I", packet_bytes, 8)[0]
    pos = 12 + 4 * cc
    if pos > n:
        return None
    if has_ext:
        if pos + 4 > n:
            return None
        _profile, words = struct.unpack_from("!HH", packet_bytes, pos)
        pos += 4 + words * 4
        if pos > n:
            return None
    end = n
    if has_pad:
        if end <= pos:
            return None
        pad_len = packet_bytes[end - 1]
        if pad_len == 0 or end - pad_len < pos:
            return None
        end -= pad_len
    if end <= pos:
        return None
    return pt, ssrc, seq, packet_bytes[pos:end]


def rbsp_unescape(data: bytes) -> bytes:
    """Remove H.264 emulation-prevention bytes (``00 00 03`` -> ``00 00``)."""
    if b"\x00\x00\x03" not in data:
        return data
    out = bytearray()
    zeros = 0
    for b in data:
        if zeros >= 2 and b == 0x03:
            zeros = 0
            continue
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out)


@dataclass(slots=True)
class H264SeiMetadata:
    """Parsed Skydive custom H.264 SEI payload metadata (``STIME\\x03`` / ``SVIEW\\x01``)."""

    capture_ntp_ms: int | None = None
    view_id: int | None = None
    cursor_present: bool = False
    cursor_x: int | None = None
    cursor_y: int | None = None


def parse_h264_sei_nal(
    nal: bytes,
    *,
    reference_ntp_s: int | None = None,
) -> H264SeiMetadata | None:
    """Parse ``STIME\\x03`` and optional ``SVIEW\\x01`` messages from an H.264 SEI NAL (type 6)."""
    if len(nal) < 2 or (nal[0] & 0x1F) != 6:
        return None
    rbsp = rbsp_unescape(nal[1:])
    n = len(rbsp)
    p = 0
    capture_ntp_ms: int | None = None
    view_id: int | None = None
    cursor_present = False
    cursor_x: int | None = None
    cursor_y: int | None = None
    while p < n:
        if rbsp[p] == 0x80:
            break
        ptype = 0
        while p < n:
            b = rbsp[p]
            p += 1
            ptype += b
            if b != 0xFF:
                break
        else:
            break
        psize = 0
        while p < n:
            b = rbsp[p]
            p += 1
            psize += b
            if b != 0xFF:
                break
        else:
            break
        if p + psize > n:
            break
        sei = rbsp[p : p + psize]
        p += psize
        if ptype == 5 and psize == 40 and sei[:16] == STIME_V3_UUID:
            q32 = struct.unpack_from(">Q", sei, 16)[0]
            ntp_ms = _valid_ntp_ms(ntp_q32_32_to_ms(q32, reference_ntp_s=reference_ntp_s))
            if ntp_ms is not None:
                capture_ntp_ms = ntp_ms
        elif ptype == 5 and psize == 26 and sei[:16] == SVIEW_V1_UUID:
            view_id = sei[16]
            cursor_present = sei[17] != 0
            cursor_x, cursor_y = struct.unpack_from(">ii", sei, 18)
    if capture_ntp_ms is None and view_id is None:
        return None
    return H264SeiMetadata(
        capture_ntp_ms=capture_ntp_ms,
        view_id=view_id,
        cursor_present=cursor_present,
        cursor_x=cursor_x,
        cursor_y=cursor_y,
    )


class H264RtpSeiDepacketizer:
    """Minimal RFC 6184 H.264 RTP depacketizer extracting complete SEI NAL units (type 6)."""

    def __init__(self, *, max_nal_bytes: int = MAX_H264_SEI_NAL_BYTES) -> None:
        self._max_nal_bytes = max(64, int(max_nal_bytes))
        self._fu_buf: bytearray | None = None
        self._fu_last_seq: int | None = None
        self._fu_ssrc: int | None = None
        self._fu_orig_type: int = 0

    def _reset_fu(self) -> None:
        self._fu_buf = None
        self._fu_last_seq = None
        self._fu_ssrc = None
        self._fu_orig_type = 0

    def feed_payload(
        self,
        payload: bytes,
        *,
        seq: int | None = None,
        ssrc: int | None = None,
    ) -> list[bytes]:
        """Consume one H.264 RTP payload and return any complete ``nal_type == 6`` NAL units."""
        if not payload:
            return []
        nal_hdr = payload[0]
        nal_type = nal_hdr & 0x1F
        if 1 <= nal_type <= 23:
            self._reset_fu()
            return [payload] if nal_type == 6 else []
        if nal_type == 24:
            # STAP-A aggregation packet.
            self._reset_fu()
            out: list[bytes] = []
            pos = 1
            n = len(payload)
            while pos + 2 <= n:
                sz = struct.unpack_from("!H", payload, pos)[0]
                pos += 2
                if sz == 0 or pos + sz > n:
                    break
                nalu = payload[pos : pos + sz]
                pos += sz
                if (nalu[0] & 0x1F) == 6:
                    out.append(nalu)
            return out
        if nal_type == 28:
            # FU-A fragmentation unit; only reassemble SEI (type 6).
            if len(payload) < 2:
                self._reset_fu()
                return []
            fu_hdr = payload[1]
            is_start = bool(fu_hdr & 0x80)
            is_end = bool(fu_hdr & 0x40)
            orig_type = fu_hdr & 0x1F
            frag = payload[2:]
            if orig_type != 6:
                self._reset_fu()
                return []
            if is_start:
                rebuilt_hdr = (nal_hdr & 0xE0) | orig_type
                buf = bytearray([rebuilt_hdr])
                if len(buf) + len(frag) > self._max_nal_bytes:
                    self._reset_fu()
                    return []
                buf.extend(frag)
                if is_end:
                    self._reset_fu()
                    return [bytes(buf)]
                self._fu_buf = buf
                self._fu_last_seq = seq
                self._fu_ssrc = ssrc
                self._fu_orig_type = orig_type
                return []
            buf = self._fu_buf
            if buf is None or self._fu_orig_type != orig_type:
                self._reset_fu()
                return []
            if ssrc is not None and self._fu_ssrc is not None and ssrc != self._fu_ssrc:
                self._reset_fu()
                return []
            if seq is not None and self._fu_last_seq is not None and ((self._fu_last_seq + 1) & 0xFFFF) != (seq & 0xFFFF):
                self._reset_fu()
                return []
            if len(buf) + len(frag) > self._max_nal_bytes:
                self._reset_fu()
                return []
            buf.extend(frag)
            self._fu_last_seq = seq
            if is_end:
                done = bytes(buf)
                self._reset_fu()
                return [done]
            return []
        self._reset_fu()
        return []


def extract_telemetry_report_ntp_ms(obj: Mapping[str, Any]) -> int | None:
    """Extract the newest sender ``estimated_video_capture_ntp_ms`` from ``telemetry.report``."""
    if not isinstance(obj, Mapping):
        return None
    found: list[int] = []
    v_top = _valid_ntp_ms(obj.get("estimated_video_capture_ntp_ms"))
    if v_top is not None:
        found.append(v_top)
    records = obj.get("records")
    if isinstance(records, list):
        for rec in records:
            if isinstance(rec, Mapping):
                v = _valid_ntp_ms(rec.get("estimated_video_capture_ntp_ms"))
                if v is not None:
                    found.append(v)
    return max(found) if found else None


def summarize_telemetry_report(obj: Mapping[str, Any]) -> str:
    """Return a concise, secret-free summary of a Skydive ``telemetry.report`` payload."""
    records = obj.get("records")
    if not isinstance(records, list):
        return f"keys={sorted(obj.keys())} records=none"
    samples: list[dict[str, Any]] = []
    safe_keys = (
        "event",
        "kind",
        "type",
        "frame_id",
        "command_id",
        "estimated_video_capture_ntp_ms",
        "input_video_capture_ntp_ms",
        "capture_ntp_estimate_basis",
        "source_capture_time_us",
        "webrtc_frame_timestamp_ns",
        "capture_to_ready_ms",
        "ready_to_start_ms",
        "observed_at_ntp_ms",
    )
    for rec in records[:3]:
        if not isinstance(rec, Mapping):
            continue
        item: dict[str, Any] = {}
        for k in safe_keys:
            if k in rec and isinstance(rec[k], (int, float, bool, str)):
                val = rec[k]
                item[k] = val[:48] if isinstance(val, str) else val
        if not item:
            item = {"_keys": sorted(str(k) for k in rec.keys())[:12]}
        samples.append(item)
    return f"count={len(records)} sample={json.dumps(samples, ensure_ascii=False)[:380]}"


def extract_client_ntp_ms(obj: Mapping[str, Any]) -> int | None:
    """Extract the newest valid NTP millisecond timestamp reported by Skydive.app."""
    if not isinstance(obj, Mapping):
        return None
    keys = (
        "observed_at_ntp_ms",
        "input_video_capture_ntp_ms",
        "estimated_video_capture_ntp_ms",
    )
    found: list[int] = []
    for k in keys:
        v = _valid_ntp_ms(obj.get(k))
        if v is not None:
            found.append(v)
    nack = obj.get("nack")
    if isinstance(nack, Mapping):
        for k in keys:
            v = _valid_ntp_ms(nack.get(k))
            if v is not None:
                found.append(v)
    for list_key in ("results", "records", "updates"):
        items = obj.get(list_key)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, Mapping):
                    for k in keys:
                        v = _valid_ntp_ms(item.get(k))
                        if v is not None:
                            found.append(v)
    return max(found) if found else None


def build_skydive_computer_commands(
    batch_seq: int,
    commands: list[tuple[str, Mapping[str, Any]]],
    *,
    input_video_capture_ntp_ms: int | None = None,
) -> dict[str, Any]:
    """Build a Skydive v1 ``computer.commands`` event.

    Skydive.app starts ``nextBatch`` at ``1``, enforces strictly monotonic
    ``batch_seq`` increments, and checks ``input_video_capture_ntp_ms`` inside
    ``UserInputInterruption.State.accepts`` whenever ``revision > 0``.
    """
    ntp_ms = _valid_ntp_ms(input_video_capture_ntp_ms) if input_video_capture_ntp_ms is not None else None
    updates: list[dict[str, Any]] = []
    for cmd_id, cmd in commands:
        upd: dict[str, Any] = {
            "op": "ready",
            "command_id": str(cmd_id),
            "command": dict(cmd),
        }
        if ntp_ms is not None:
            upd["input_video_capture_ntp_ms"] = ntp_ms
        updates.append(upd)
    return {
        "type": "computer.commands",
        "batch_seq": int(batch_seq),
        "updates": updates,
    }


def build_skydive_cancelled_commands(
    batch_seq: int,
    command_ids: list[str],
    *,
    input_video_capture_ntp_ms: int | None = None,
) -> dict[str, Any]:
    """Build a Skydive v1 ``computer.commands`` cancellation batch (``op: 'cancelled'``)."""
    ntp_ms = _valid_ntp_ms(input_video_capture_ntp_ms) if input_video_capture_ntp_ms is not None else None
    updates: list[dict[str, Any]] = []
    for cid in command_ids:
        cs = str(cid).strip()
        if not cs:
            continue
        upd: dict[str, Any] = {"op": "cancelled", "command_id": cs}
        if ntp_ms is not None:
            upd["input_video_capture_ntp_ms"] = ntp_ms
        updates.append(upd)
    return {
        "type": "computer.commands",
        "batch_seq": int(batch_seq),
        "updates": updates,
    }


def build_skydive_begin_command(
    batch_seq: int,
    command_id: str,
    command_type: str,
    *,
    input_video_capture_ntp_ms: int | None = None,
    preview: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a Skydive v1 ``op: 'begin'`` streaming command update."""
    upd: dict[str, Any] = {
        "op": "begin",
        "command_id": str(command_id),
        "command_type": str(command_type),
    }
    ntp_ms = _valid_ntp_ms(input_video_capture_ntp_ms) if input_video_capture_ntp_ms is not None else None
    if ntp_ms is not None:
        upd["input_video_capture_ntp_ms"] = ntp_ms
    if isinstance(preview, Mapping) and preview:
        upd["preview"] = dict(preview)
    return {"type": "computer.commands", "batch_seq": int(batch_seq), "updates": [upd]}


def build_skydive_delta_command(
    batch_seq: int,
    command_id: str,
    field: str,
    *,
    append: str | None = None,
    points: list[str] | None = None,
    input_video_capture_ntp_ms: int | None = None,
) -> dict[str, Any]:
    """Build a Skydive v1 ``op: 'delta'`` streaming command update."""
    upd: dict[str, Any] = {
        "op": "delta",
        "command_id": str(command_id),
        "field": str(field),
    }
    if append is not None:
        upd["append"] = str(append)
    if points is not None:
        upd["points"] = [str(p) for p in points]
    ntp_ms = _valid_ntp_ms(input_video_capture_ntp_ms) if input_video_capture_ntp_ms is not None else None
    if ntp_ms is not None:
        upd["input_video_capture_ntp_ms"] = ntp_ms
    return {"type": "computer.commands", "batch_seq": int(batch_seq), "updates": [upd]}


def build_skydive_task_finish(
    batch_seq: int,
    command_id: str,
    task_id: str | int,
    *,
    input_video_capture_ntp_ms: int | None = None,
) -> dict[str, Any] | None:
    """Build a native ``computer.task.finish`` update when Skydive supplied a positive u64 ``task_id``."""
    if isinstance(task_id, bool):
        return None
    tid_str = str(task_id if task_id is not None else "").strip()
    if not tid_str or not tid_str.isascii() or not tid_str.isdigit():
        return None
    tid_int = int(tid_str)
    if tid_int <= 0 or tid_int > 0xFFFF_FFFF_FFFF_FFFF:
        return None
    return build_skydive_computer_commands(
        batch_seq,
        [(str(command_id), {"type": "computer.task.finish", "task_id": tid_int})],
        input_video_capture_ntp_ms=input_video_capture_ntp_ms,
    )


def parse_skydive_command_results(obj: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Extract per-command results from a Skydive ``computer.command.results`` event."""
    out: list[dict[str, Any]] = []
    ev_type = str(obj.get("type") or "").strip()
    if ev_type == "computer.input.nack":
        cmd_id = str(obj.get("command_id") or "").strip()
        if not cmd_id:
            # Ambient user-input nack heartbeat from Skydive.app carries no command_id.
            return out
        out.append({
            "command_id": cmd_id,
            "ok": False,
            "code": str(obj.get("code") or "input_nack"),
            "message": str(obj.get("message") or "Command rejected by Skydive."),
        })
        return out
    if ev_type != "computer.command.results":
        return out
    items = obj.get("results")
    if not isinstance(items, list):
        items = obj.get("updates")
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, Mapping):
                continue
            cid = str(item.get("command_id") or item.get("id") or "").strip()
            entry = dict(item)
            entry["command_id"] = cid
            if "ok" not in entry:
                status = str(item.get("status") or item.get("outcome") or "").lower()
                err = item.get("error")
                entry["ok"] = (not err) and status not in (
                    "error",
                    "failed",
                    "blocked",
                    "cancelled",
                    "rejected",
                    "skipped",
                    "interrupted",
                    "ignored",
                    "stale",
                )
            out.append(entry)
    elif obj.get("command_id"):
        entry = dict(obj)
        entry["command_id"] = str(obj["command_id"]).strip()
        entry.setdefault("ok", not obj.get("error"))
        out.append(entry)
    # Note: Skydive.app emits ambient {"type":"computer.command.results","event_id":...,"held_modifiers":...,"nack":...}
    # whenever the user moves input; those carry no "results" list and must be ignored.
    return out


def _coerce_planner_done(raw_done: Any, commands: list[dict[str, Any]]) -> bool:
    if isinstance(raw_done, bool):
        return raw_done
    if isinstance(raw_done, str):
        low = raw_done.strip().lower()
        if low in ("false", "0", "no"):
            return False
        if low in ("true", "1", "yes"):
            return True
    return False


def parse_planner_json(text: str) -> dict[str, Any]:
    """Extract ``{"summary": str, "done": bool, "commands": list}`` from a vision planner response."""
    raw = (text or "").strip()
    if not raw:
        return {"summary": "未获取到规划结果。", "done": False, "commands": []}
    candidates = [raw]
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", raw, flags=re.DOTALL | re.IGNORECASE)
    if m:
        candidates.insert(0, m.group(1))
    brace_start = raw.find("{")
    brace_end = raw.rfind("}")
    if brace_start >= 0 and brace_end > brace_start:
        candidates.append(raw[brace_start : brace_end + 1])
    for cand in candidates:
        try:
            obj = json.loads(cand)
        except Exception:
            continue
        if isinstance(obj, dict):
            summary = str(obj.get("summary") or obj.get("description") or "").strip()
            raw_cmds = obj.get("commands")
            cmds = [c for c in raw_cmds if isinstance(c, dict)] if isinstance(raw_cmds, list) else []
            if not isinstance(raw_cmds, list) or len(cmds) != len(raw_cmds):
                return {"summary": "规划结果格式无效。", "done": False, "commands": []}
            return {"summary": summary, "done": _coerce_planner_done(obj.get("done"), cmds), "commands": cmds}
    return {"summary": "无法解析规划结果。", "done": False, "commands": []}


def _should_fallback_to_local_text_only(
    status: int,
    planner_cfg: Mapping[str, Any] | None,
    *,
    upstream_endpoint: str = "",
) -> bool:
    """Return True when voice signaling failed recoverably and a primary planner is configured.

    Never masks missing primary config or HTTP 401/400/404 auth/setup errors.
    """
    if not isinstance((planner_cfg or {}).get("primary"), Mapping):
        return False
    if not (upstream_endpoint or "").strip():
        return True
    return status in LOCAL_TEXT_ONLY_FALLBACK_STATUSES or (500 <= status <= 599)


class _UpstreamQuotaCooldown:
    """Short TTL cache suppressing doomed upstream voice signaling after 402/403 quota exhaustion.

    Keys hash the credential token so plaintext secrets are never retained in memory keys or logs.
    Any change to endpoint, model, or API key misses immediately and retries upstream cleanly.
    """

    def __init__(self, ttl_s: float = QUOTA_COOLDOWN_S) -> None:
        self._ttl_s = float(ttl_s)
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, str, str], tuple[float, int, str]] = {}

    @staticmethod
    def _key(endpoint: str, token: str, model: str) -> tuple[str, str, str]:
        tok_hash = hashlib.sha256((token or "").encode("utf-8")).hexdigest()[:16] if token else ""
        return ((endpoint or "").strip().lower(), tok_hash, (model or "").strip().lower())

    def get(self, endpoint: str, token: str, model: str) -> tuple[int, str, float] | None:
        key = self._key(endpoint, token, model)
        now = time.monotonic()
        with self._lock:
            item = self._entries.get(key)
            if item is None:
                return None
            expires_at, status, detail = item
            rem = expires_at - now
            if rem <= 0:
                self._entries.pop(key, None)
                return None
            return status, detail, rem

    def record(self, endpoint: str, token: str, model: str, status: int, detail: str, *, ttl_s: float | None = None) -> None:
        if status not in (402, 403):
            return
        eff_ttl = self._ttl_s if ttl_s is None else float(ttl_s)
        if eff_ttl <= 0:
            return
        key = self._key(endpoint, token, model)
        with self._lock:
            self._entries[key] = (time.monotonic() + eff_ttl, int(status), (detail or "")[:240])

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


_QUOTA_COOLDOWN = _UpstreamQuotaCooldown()


def _local_text_only_notice(status: int, err_text: str = "") -> str:
    low = (err_text or "").lower()
    if status in (402, 403) or any(tok in low for tok in ("quota", "freetier", "free tier", "exhausted", "insufficient")):
        return "语音额度不足，已切为文字直连模式"
    if status == 429:
        return "语音接口限流，已切为文字直连模式"
    if status == 0:
        return "文字直连模式，未连接语音服务"
    return "语音服务暂不可用，已切为文字直连模式"


def _local_text_only_mic_notice(status: int, err_text: str = "") -> str:
    low = (err_text or "").lower()
    if status in (402, 403) or any(tok in low for tok in ("quota", "freetier", "free tier", "exhausted", "insufficient")):
        return "百炼语音额度已用尽，当前仅支持打字指令"
    if status == 429:
        return "语音接口限流中，当前仅支持打字指令"
    if status == 0:
        return "未配置语音服务，当前仅支持打字指令"
    return "语音服务暂不可用，当前仅支持打字指令"


def _chat_completions_url(base_url: str) -> str:
    clean = clean_url_input(base_url).rstrip("/")
    if not clean:
        return ""
    if clean.endswith("/chat/completions"):
        return clean
    if re.search(r"/v\d+(?:beta|alpha)?$", clean):
        return f"{clean}/chat/completions"
    return f"{clean}/v1/chat/completions"


def _build_slot_planner_entry(
    config: SkydivingConfig,
    slot: Any,
    *,
    role: str,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any] | None:
    prov = config.providers.get(slot.provider)
    if prov is None:
        return None
    base_url = clean_url_input(slot.base_url_override or prov.base_url)
    model = clean_model_input(slot.model or prov.default_model)
    if not base_url or not model or model.lower().startswith("your-"):
        return None
    if prov.kind not in ("openai_compatible", "ollama"):
        return None
    api_key = prov.resolve_api_key(env=env, override_env=slot.api_key_env_override)
    raw_timeout = float(slot.timeout_seconds or DEFAULT_PLANNER_PRIMARY_TIMEOUT_S)
    timeout_s = max(5.0, min(raw_timeout, 90.0))
    return {
        "label": f"{role}:{slot.provider}/{model}",
        "provider": slot.provider,
        "kind": prov.kind,
        "base_url": base_url,
        "model": model,
        "api_key": api_key,
        "thinking_level": slot.thinking_level or "",
        "max_output_tokens": int(slot.max_output_tokens or DEFAULT_MAX_OUTPUT_TOKENS),
        "timeout_s": timeout_s,
    }


def resolve_planner_config(
    config: SkydivingConfig,
    *,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Resolve strictly the user-configured primary (and optional enabled secondary) model.

    Never substitutes or derives unconfigured fallback models.
    """
    primary = _build_slot_planner_entry(config, config.dual_model.primary, role="primary", env=env)
    secondary: dict[str, Any] | None = None
    if config.dual_model.enabled:
        secondary = _build_slot_planner_entry(config, config.dual_model.secondary, role="secondary", env=env)
    return {
        "primary": primary,
        "secondary": secondary,
    }


_PLANNER_ABORT_LOCK = threading.Lock()
_PLANNER_ABORT_HOOKS: dict[int, list[Callable[[], None]]] = {}


def _register_planner_abort(cancel_event: threading.Event | None, abort_fn: Callable[[], None]) -> None:
    if cancel_event is None:
        return
    key = id(cancel_event)
    with _PLANNER_ABORT_LOCK:
        _PLANNER_ABORT_HOOKS.setdefault(key, []).append(abort_fn)
    if cancel_event.is_set():
        try:
            abort_fn()
        except Exception:
            pass


def _unregister_planner_abort(cancel_event: threading.Event | None, abort_fn: Callable[[], None]) -> None:
    if cancel_event is None:
        return
    key = id(cancel_event)
    with _PLANNER_ABORT_LOCK:
        hooks = _PLANNER_ABORT_HOOKS.get(key)
        if not hooks:
            return
        try:
            hooks.remove(abort_fn)
        except ValueError:
            pass
        if not hooks:
            _PLANNER_ABORT_HOOKS.pop(key, None)


def _trigger_planner_cancel(cancel_event: threading.Event | None) -> None:
    if cancel_event is None:
        return
    cancel_event.set()
    key = id(cancel_event)
    with _PLANNER_ABORT_LOCK:
        hooks = list(_PLANNER_ABORT_HOOKS.get(key) or ())
    for fn in hooks:
        try:
            fn()
        except Exception:
            pass


class _KeepAliveConnectionPool:
    """Thread-safe HTTP/HTTPS Keep-Alive connection pool for vision planner requests."""

    def __init__(
        self,
        *,
        idle_ttl_s: float = PLANNER_HTTP_IDLE_TTL_S,
        max_idle_per_host: int = PLANNER_HTTP_MAX_IDLE_PER_HOST,
    ) -> None:
        self._idle_ttl_s = float(idle_ttl_s)
        self._max_idle_per_host = max(1, int(max_idle_per_host))
        self._lock = threading.Lock()
        self._ssl_ctx: ssl.SSLContext | None = None
        self._idle: dict[tuple[str, str, int], list[tuple[float, http.client.HTTPConnection]]] = {}

    def _get_ssl_context(self) -> ssl.SSLContext:
        if self._ssl_ctx is None:
            self._ssl_ctx = ssl.create_default_context()
        return self._ssl_ctx

    def _new_conn(
        self,
        scheme: str,
        host: str,
        port: int,
        timeout_s: float,
    ) -> http.client.HTTPConnection:
        if scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout_s, context=self._get_ssl_context())
        return http.client.HTTPConnection(host, port, timeout=timeout_s)

    def acquire(
        self,
        scheme: str,
        host: str,
        port: int,
        timeout_s: float,
        *,
        force_new: bool = False,
    ) -> tuple[http.client.HTTPConnection, bool]:
        key = (scheme.lower(), host.lower(), int(port))
        now = time.monotonic()
        if not force_new:
            stale: list[http.client.HTTPConnection] = []
            picked: http.client.HTTPConnection | None = None
            with self._lock:
                bucket = self._idle.get(key)
                while bucket:
                    last_used, conn = bucket.pop()
                    if (now - last_used) <= self._idle_ttl_s and getattr(conn, "sock", None) is not None:
                        picked = conn
                        break
                    stale.append(conn)
                if bucket is not None and not bucket:
                    self._idle.pop(key, None)
            for sc in stale:
                try:
                    sc.close()
                except Exception:
                    pass
            if picked is not None:
                picked.timeout = timeout_s
                sock = getattr(picked, "sock", None)
                if sock is not None:
                    try:
                        sock.settimeout(timeout_s)
                    except OSError:
                        try:
                            picked.close()
                        except Exception:
                            pass
                        picked = None
                if picked is not None:
                    return picked, True
        return self._new_conn(key[0], key[1], key[2], timeout_s), False

    def release(
        self,
        scheme: str,
        host: str,
        port: int,
        conn: http.client.HTTPConnection,
        *,
        reusable: bool,
    ) -> None:
        if not reusable or getattr(conn, "sock", None) is None:
            try:
                conn.close()
            except Exception:
                pass
            return
        key = (scheme.lower(), host.lower(), int(port))
        drop: http.client.HTTPConnection | None = None
        with self._lock:
            bucket = self._idle.setdefault(key, [])
            if len(bucket) >= self._max_idle_per_host:
                _, drop = bucket.pop(0)
            bucket.append((time.monotonic(), conn))
        if drop is not None:
            try:
                drop.close()
            except Exception:
                pass

    def close_all(self) -> None:
        with self._lock:
            all_conns = [c for bucket in self._idle.values() for _, c in bucket]
            self._idle.clear()
        for c in all_conns:
            try:
                c.close()
            except Exception:
                pass


_PLANNER_HTTP_POOL = _KeepAliveConnectionPool()


def _abort_http_conn(conn: http.client.HTTPConnection) -> None:
    sock = getattr(conn, "sock", None)
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    try:
        conn.close()
    except Exception:
        pass


def _resp_header(resp: Any, name: str) -> str:
    getheader = getattr(resp, "getheader", None)
    if callable(getheader):
        return str(getheader(name) or "")
    headers = getattr(resp, "headers", None)
    if headers is not None:
        return str(headers.get(name) or "")
    return ""


def _read_openai_chat_response(
    resp: Any,
    *,
    cancel_event: threading.Event | None = None,
) -> tuple[str, float | None]:
    """Read either an SSE ``stream: true`` chat completion or a plain JSON response.

    Always drains trailing bytes after ``data: [DONE]`` so Keep-Alive sockets stay reusable.
    Returns ``(assistant_text, ttft_s)``.
    """
    t0 = time.monotonic()
    ct = _resp_header(resp, "Content-Type").lower()
    if "text/event-stream" in ct:
        parts: list[str] = []
        ttft: float | None = None
        saw_done = False
        while True:
            raw = resp.readline()
            if not raw:
                break
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError("planner cancelled by newer instruction")
            if ttft is None:
                ttft = time.monotonic() - t0
            line = raw.decode("utf-8", errors="replace").strip()
            if not line or not line.startswith("data:"):
                continue
            data_str = line[5:].strip()
            if data_str == "[DONE]":
                saw_done = True
                # Drain trailing CRLF / chunk terminator so the socket stays clean for Keep-Alive reuse.
                try:
                    resp.read()
                except Exception:
                    pass
                break
            try:
                chunk = json.loads(data_str)
            except Exception:
                continue
            choices = chunk.get("choices") or []
            if not choices or not isinstance(choices[0], Mapping):
                continue
            delta = choices[0].get("delta") or choices[0].get("message") or {}
            if not isinstance(delta, Mapping):
                continue
            content = delta.get("content")
            if isinstance(content, str) and content:
                parts.append(content)
            elif isinstance(content, list):
                for p in content:
                    if isinstance(p, Mapping) and p.get("text"):
                        parts.append(str(p["text"]))
        if cancel_event is not None and cancel_event.is_set() and not saw_done:
            raise InterruptedError("planner cancelled by newer instruction")
        return "".join(parts), ttft

    raw_bytes = resp.read()
    ttft = time.monotonic() - t0
    raw_text = raw_bytes.decode("utf-8", errors="replace")
    stripped = raw_text.lstrip()
    if stripped.startswith("data:"):
        parts = []
        for ln in stripped.splitlines():
            s = ln.strip()
            if not s.startswith("data:"):
                continue
            d = s[5:].strip()
            if d == "[DONE]":
                break
            try:
                chunk = json.loads(d)
            except Exception:
                continue
            choices = chunk.get("choices") or []
            if choices and isinstance(choices[0], Mapping):
                delta = choices[0].get("delta") or choices[0].get("message") or {}
                if isinstance(delta, Mapping) and isinstance(delta.get("content"), str):
                    parts.append(delta["content"])
        return "".join(parts), ttft

    data = json.loads(raw_text)
    choices = data.get("choices") or []
    msg = choices[0].get("message", {}) if choices and isinstance(choices[0], Mapping) else {}
    raw_content = msg.get("content", "")
    if isinstance(raw_content, list):
        raw_content = "\n".join(str(p.get("text") or "") for p in raw_content if isinstance(p, Mapping))
    return str(raw_content), ttft


def _scale_pt_to_jpeg(
    x: float,
    y: float,
    frame_size: tuple[int, int] | None,
    jpeg_size: tuple[int, int] | None,
) -> tuple[float, float]:
    if frame_size and jpeg_size and frame_size[0] > 0 and frame_size[1] > 0:
        return x * (jpeg_size[0] / frame_size[0]), y * (jpeg_size[1] / frame_size[1])
    return x, y


def _extract_round_single_clicks(
    planned_cmds: list[Mapping[str, Any]],
    *,
    frame_size: tuple[int, int] | None = None,
    jpeg_size: tuple[int, int] | None = None,
) -> list[tuple[int, int]]:
    """Extract single left-click coords (screenshot space) from normalized commands.

    A ``double_click`` expands to ``move + click(left) + click(left)``, so runs of
    2+ consecutive left clicks are excluded.
    """
    clicks: list[tuple[int, int]] = []
    cur_pos: tuple[float, float] | None = None
    i = 0
    n = len(planned_cmds)
    while i < n:
        cmd = planned_cmds[i]
        ctype = str(cmd.get("type") or "")
        if ctype == "computer.move":
            x_obj = cmd.get("x")
            y_obj = cmd.get("y")
            if isinstance(x_obj, Mapping) and isinstance(y_obj, Mapping) and "absolute" in x_obj and "absolute" in y_obj:
                try:
                    cur_pos = _scale_pt_to_jpeg(float(x_obj["absolute"]), float(y_obj["absolute"]), frame_size, jpeg_size)
                except (TypeError, ValueError):
                    pass
            i += 1
            continue
        if ctype == "computer.click" and str(cmd.get("button") or "left") == "left":
            run = 1
            j = i + 1
            while j < n:
                nxt = planned_cmds[j]
                if str(nxt.get("type") or "") == "computer.click" and str(nxt.get("button") or "left") == "left":
                    run += 1
                    j += 1
                else:
                    break
            if run == 1 and cur_pos is not None:
                clicks.append((int(round(cur_pos[0])), int(round(cur_pos[1]))))
            i = j
            continue
        i += 1
    return clicks


def _canonical_cmd_signature(planned_cmds: list[Mapping[str, Any]]) -> str:
    return json.dumps(planned_cmds, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _format_cmd_brief(
    planned_cmds: list[Mapping[str, Any]],
    *,
    frame_size: tuple[int, int] | None = None,
    jpeg_size: tuple[int, int] | None = None,
    max_items: int = 8,
) -> str:
    parts: list[str] = []
    i = 0
    n = len(planned_cmds)
    while i < n and len(parts) < max_items:
        cmd = planned_cmds[i]
        ctype = str(cmd.get("type") or "?")
        short = ctype.removeprefix("computer.")
        if ctype == "computer.move":
            x_obj = cmd.get("x")
            y_obj = cmd.get("y")
            if isinstance(x_obj, Mapping) and isinstance(y_obj, Mapping) and "absolute" in x_obj and "absolute" in y_obj:
                try:
                    sx, sy = _scale_pt_to_jpeg(float(x_obj["absolute"]), float(y_obj["absolute"]), frame_size, jpeg_size)
                    parts.append(f"move({int(round(sx))},{int(round(sy))})")
                except (TypeError, ValueError):
                    parts.append("move")
            else:
                parts.append("move")
        elif ctype == "computer.click":
            btn = str(cmd.get("button") or "left")
            run = 1
            while i + run < n:
                nxt = planned_cmds[i + run]
                if str(nxt.get("type") or "") == "computer.click" and str(nxt.get("button") or "left") == btn:
                    run += 1
                else:
                    break
            if run == 2 and btn == "left":
                parts.append("double_click")
            elif run > 2:
                parts.append(f"click({btn})x{run}")
            else:
                parts.append(f"click({btn})")
            i += run
            continue
        elif ctype in ("computer.press", "computer.hold"):
            parts.append(f"{short}({cmd.get('key', '')})")
        elif ctype == "computer.hotkey":
            parts.append(f"hotkey({cmd.get('name', '')})")
        elif ctype == "computer.text":
            txt = str(cmd.get("text") or "")
            parts.append(f"text({txt[:16]!r})")
        elif ctype == "computer.sleep":
            parts.append(f"sleep({cmd.get('ms', 0)})")
        elif ctype == "computer.scroll":
            parts.append(f"scroll(dx={cmd.get('dx', 0)},dy={cmd.get('dy', 0)})")
        else:
            parts.append(short)
        i += 1
    if i < n:
        parts.append(f"…(+{n - i})")
    return "+".join(parts) if parts else "none"


def detect_loop_hint(
    action_records: list[Mapping[str, Any]],
    *,
    click_tolerance_px: int = LOOP_CLICK_DISTANCE_PX,
) -> str:
    """Detect repeated single-clicks or identical command batches across consecutive rounds."""
    if len(action_records) < 2:
        return ""
    prev = action_records[-2]
    curr = action_records[-1]
    prev_clicks = prev.get("single_clicks") or []
    curr_clicks = curr.get("single_clicks") or []
    for x2, y2 in curr_clicks:
        for x1, y1 in prev_clicks:
            if abs(x2 - x1) <= click_tolerance_px and abs(y2 - y1) <= click_tolerance_px:
                return (
                    f"你上一轮已在 ({x2},{y2}) 附近单击过但目标尚未生效。"
                    "在 macOS 列表/音乐/Finder 应用中单击通常仅选中，请改用 double_click、"
                    "点击明确的播放按钮（▶/播放全部）或改用快捷键/滚动，切勿重复无效单击！"
                )
    prev_sig = str(prev.get("cmd_sig") or "")
    curr_sig = str(curr.get("cmd_sig") or "")
    if prev_sig and prev_sig == curr_sig:
        return (
            "你已连续两轮发出完全相同的操作序列但目标尚未生效。"
            "请仔细对比操作前后两张截图，改用其他方式（如 double_click、"
            "点击明确的播放按钮 ▶/播放全部、滚动列表或快捷键），切勿重复相同动作！"
        )
    return ""


def _build_multimodal_user_content(text: str, jpeg_bytes: bytes | None) -> list[dict[str, Any]]:
    content: list[dict[str, Any]] = [{"type": "text", "text": text}]
    if jpeg_bytes:
        b64 = base64.b64encode(jpeg_bytes).decode("ascii")
        content.append({
            "type": "image_url",
            "image_url": {"url": f"data:image/jpeg;base64,{b64}", "detail": PLANNER_VIDEO_DETAIL},
        })
    return content


def build_planner_messages(
    *,
    system_prompt: str,
    instruction: str,
    current_jpeg_bytes: bytes | None,
    current_user_text: str,
    turns: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...] = (),
    session_task_memory: list[str] | tuple[str, ...] = (),
    sliding_window_images: int = SLIDING_WINDOW_IMAGES,
) -> list[dict[str, Any]]:
    """Build OpenAI multi-turn messages with a fixed system prompt and image sliding window.

    Keeps full screenshots on at most ``sliding_window_images`` most recent user turns
    (including the current round) so the model can compare before vs. after screenshots,
    and compresses earlier rounds into compact text lines.
    """
    messages: list[dict[str, Any]] = [{"role": "system", "content": system_prompt}]
    keep_history_images = max(0, int(sliding_window_images) - (1 if current_jpeg_bytes else 0))
    prior = list(turns)
    if keep_history_images > 0:
        recent_turns = prior[-keep_history_images:]
        compressed_turns = prior[:-keep_history_images]
    else:
        recent_turns = []
        compressed_turns = prior

    prefix_blocks: list[str] = []
    clean_mem = [str(m).strip() for m in session_task_memory if str(m).strip()]
    if clean_mem:
        prefix_blocks.append(
            "[本会话前序任务记忆]\n"
            + "\n".join(clean_mem[-MAX_SESSION_TASK_MEMORY:])
            + "\n若当前指令是前序任务的追问/延续（如“去我的喜欢里面找一首”“找一首播放啊”），请结合前序记忆与截图完成完整目标。"
        )
    if compressed_turns:
        summary_lines = [
            f"[第 {t.get('step', idx + 1)} 轮: {t.get('result_summary') or '已执行'}]"
            for idx, t in enumerate(compressed_turns)
        ]
        prefix_blocks.append("[更早轮次摘要]\n" + "\n".join(summary_lines))

    if recent_turns:
        for idx, t in enumerate(recent_turns):
            turn_text = str(t.get("user_text") or instruction)
            if idx == 0 and prefix_blocks:
                turn_text = "\n\n".join(prefix_blocks) + "\n\n" + turn_text
            messages.append({
                "role": "user",
                "content": _build_multimodal_user_content(turn_text, t.get("jpeg_bytes")),
            })
            messages.append({
                "role": "assistant",
                "content": str(t.get("assistant_json") or '{"summary":"","done":false,"commands":[]}'),
            })
        messages.append({
            "role": "user",
            "content": _build_multimodal_user_content(current_user_text, current_jpeg_bytes),
        })
    else:
        cur_text = current_user_text
        if prefix_blocks:
            cur_text = "\n\n".join(prefix_blocks) + "\n\n" + cur_text
        messages.append({
            "role": "user",
            "content": _build_multimodal_user_content(cur_text, current_jpeg_bytes),
        })
    return messages


def _post_openai_vision_chat(
    endpoint: Mapping[str, Any],
    *,
    system_prompt: str,
    user_text: str,
    jpeg_bytes: bytes | None,
    timeout_s: float,
    cancel_event: threading.Event | None = None,
    pool: _KeepAliveConnectionPool | None = None,
    messages: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    url = _chat_completions_url(str(endpoint.get("base_url") or ""))
    model = str(endpoint.get("model") or "").strip()
    api_key = str(endpoint.get("api_key") or "").strip()
    thinking_level = str(endpoint.get("thinking_level") or "").strip().lower()
    if not url or not model:
        raise ValueError("Missing planner url or model")
    parsed_url = urllib.parse.urlsplit(url)
    scheme = parsed_url.scheme.lower()
    host = parsed_url.hostname or ""
    if scheme not in ("http", "https") or not host:
        raise ValueError(f"Unsupported planner url: {url}")
    port = parsed_url.port or (443 if scheme == "https" else 80)
    req_path = parsed_url.path or "/v1/chat/completions"
    if parsed_url.query:
        req_path = f"{req_path}?{parsed_url.query}"

    active_pool = _PLANNER_HTTP_POOL if pool is None else pool
    if messages is not None:
        req_messages = list(messages)
        if not req_messages or req_messages[0].get("role") != "system":
            req_messages.insert(0, {"role": "system", "content": system_prompt})
    else:
        req_messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": _build_multimodal_user_content(user_text, jpeg_bytes)},
        ]
    raw_max = int(endpoint.get("max_output_tokens") or 0)
    planner_max_tokens = (
        min(max(2048, raw_max), DEFAULT_PLANNER_MAX_TOKENS)
        if raw_max > 0
        else DEFAULT_PLANNER_MAX_TOKENS
    )
    payload: dict[str, Any] = {
        "model": model,
        "messages": req_messages,
        "max_tokens": planner_max_tokens,
        "temperature": 0.1,
        "stream": True,
    }
    if thinking_level:
        payload["reasoning_effort"] = thinking_level
    headers = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream, application/json",
        "Connection": "keep-alive",
        "User-Agent": "skydiving-bridge/1.0",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    transient_errs = (
        http.client.HTTPException,
        ssl.SSLError,
        ConnectionResetError,
        BrokenPipeError,
        TimeoutError,
        OSError,
    )

    def _do_post(body_dict: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        raw_body = json.dumps(body_dict, ensure_ascii=False).encode("utf-8")
        # Attempt 0 reuses a pooled Keep-Alive connection; attempt 1 always opens a fresh socket.
        for attempt in range(2):
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError("planner cancelled by newer instruction")
            conn, was_reused = active_pool.acquire(scheme, host, port, timeout_s, force_new=(attempt > 0))
            reusable = False
            received_any = False

            def _abort() -> None:
                _abort_http_conn(conn)

            _register_planner_abort(cancel_event, _abort)
            try:
                conn.request("POST", req_path, body=raw_body, headers=headers)
                resp = conn.getresponse()
                status = int(resp.status)
                if status >= 400:
                    err_bytes = resp.read()
                    conn_hdr = _resp_header(resp, "Connection").lower()
                    reusable = (not getattr(resp, "will_close", True)) and ("close" not in conn_hdr)
                    raise urllib.error.HTTPError(
                        url,
                        status,
                        str(resp.reason or f"HTTP {status}"),
                        resp.headers,
                        io.BytesIO(err_bytes),
                    )
                raw_content, _ttft = _read_openai_chat_response(resp, cancel_event=cancel_event)
                received_any = bool(raw_content)
                conn_hdr = _resp_header(resp, "Connection").lower()
                reusable = (not getattr(resp, "will_close", True)) and ("close" not in conn_hdr)
                return raw_content, parse_planner_json(raw_content)
            except InterruptedError:
                reusable = False
                raise
            except urllib.error.HTTPError:
                raise
            except transient_errs:
                reusable = False
                if cancel_event is not None and cancel_event.is_set():
                    raise InterruptedError("planner cancelled by newer instruction")
                if attempt == 0 and not received_any:
                    if not was_reused:
                        time.sleep(0.25)
                    continue
                raise
            finally:
                _unregister_planner_abort(cancel_event, _abort)
                active_pool.release(scheme, host, port, conn, reusable=reusable)
        raise RuntimeError("unreachable")

    try:
        raw_content, parsed = _do_post(payload)
    except urllib.error.HTTPError as exc:
        if exc.code == 400 and "reasoning_effort" in payload:
            detail = (exc.read() if exc.fp else b"").decode("utf-8", errors="replace").lower()
            if "reasoning_effort" in detail or "reasoning effort" in detail:
                retry_payload = dict(payload)
                retry_payload.pop("reasoning_effort", None)
                raw_content, parsed = _do_post(retry_payload)
            else:
                raise urllib.error.HTTPError(exc.url, exc.code, detail[:240], exc.headers, None) from exc
        else:
            raise
    if not raw_content.strip() and not (cancel_event is not None and cancel_event.is_set()):
        retry_payload = dict(payload)
        retry_payload["max_tokens"] = 8192
        retry_payload.pop("reasoning_effort", None)
        _retry_raw, parsed = _do_post(retry_payload)
    return parsed


def call_vision_planner(
    planner_cfg: Mapping[str, Any] | None,
    instruction: str,
    jpeg_bytes: bytes | None,
    *,
    frame_size: tuple[int, int] | None = None,
    jpeg_size: tuple[int, int] | None = None,
    symbolic_hotkeys: tuple[str, ...] | None = (),
    cursor_info: tuple[int, bool, int | None, int | None] | None = None,
    session_context: str = "",
    conversation_turns: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...] = (),
    session_task_memory: list[str] | tuple[str, ...] = (),
    sliding_window_images: int = SLIDING_WINDOW_IMAGES,
    log_fn: Callable[[str], None] | None = None,
    secrets_tuple: tuple[str, ...] = (),
    cancel_event: threading.Event | None = None,
) -> tuple[dict[str, Any], str]:
    """Call strictly the user-configured primary model (and secondary only if dual_model.enabled).

    Never swaps to an unconfigured provider or model.
    """
    if not planner_cfg:
        return {"summary": "未配置主模型，无法执行看屏或电脑操作。", "commands": []}, "none"
    size_note = (
        f"截图 {jpeg_size[0]}x{jpeg_size[1]}（原点左上角 (0,0)）。每步结束后系统会自动回传最新画面，严禁在命令末尾附加 computer.inspect（会触发 3 秒 inspection_timeout）。"
        if jpeg_size
        else "无截图；请直接返回简短说明并设 done=false，勿在常规批次塞入 computer.inspect。"
    )
    cursor_note = ""
    if cursor_info is not None and cursor_info[1] and cursor_info[2] is not None and cursor_info[3] is not None:
        cx, cy = int(cursor_info[2]), int(cursor_info[3])
        if frame_size and jpeg_size and frame_size[0] > 0 and frame_size[1] > 0:
            cx = int(round(cx * (jpeg_size[0] / frame_size[0])))
            cy = int(round(cy * (jpeg_size[1] / frame_size[1])))
        cursor_note = f"当前光标位置：({cx},{cy})。"
    if symbolic_hotkeys is None:
        hk_note = "未上报 symbolic_hotkeys；开 Spotlight 用 hold command→press space→release。"
    elif symbolic_hotkeys:
        joined_hk = ",".join(symbolic_hotkeys)
        if "spotlight" in symbolic_hotkeys:
            hk_note = f"已上报 symbolic_hotkeys：{joined_hk}。"
        else:
            hk_note = f"已上报 symbolic_hotkeys：{joined_hk}（未启用 spotlight，禁发 hotkey spotlight；开 Spotlight 请用 hold command→press space→release）。"
    else:
        hk_note = "已上报 symbolic_hotkeys：无（禁发 hotkey spotlight；开 Spotlight 请用 hold command→press space→release）。"
    ctx_note = ""
    clean_ctx = (session_context or "").strip()
    if clean_ctx:
        compact_ctx = " ".join(clean_ctx.splitlines())[:400]
        ctx_note = f" 主机上下文：{compact_ctx}"
    system_prompt = (
        "你是 macOS 桌面操作规划器。只输出 JSON，不要代码块或解释：\n"
        '{"summary":"简短中文说明","done":true|false,"commands":[...]}\n'
        "commands≤12，格式（Skydive v1）：\n"
        'move:{"type":"computer.move","x":{"absolute":int},"y":{"absolute":int}} | '
        'click:{"type":"computer.click","button":"left"|"right"|"middle"} | '
        'double_click:{"type":"double_click","x":int,"y":int} | '
        'drag:{"type":"drag","from":{"x":int,"y":int},"to":{"x":int,"y":int}} | '
        'scroll:{"type":"computer.scroll","dy":int,"dx":int} | '
        'hold:{"type":"computer.hold","key":"command"|"control"|"option"|"shift"} | '
        'press:{"type":"computer.press","key":"return"|"escape"|"tab"|"space"|"delete"|...} | '
        'release:{"type":"computer.release"} | '
        'hotkey:{"type":"computer.hotkey","name":"已上报hotkey"} | '
        'text:{"type":"computer.text","text":"原生Unicode输入(支持中文)"} | '
        'sleep:{"type":"computer.sleep","ms":600}\n'
        "核心规则：\n"
        "1. 复合目标必须全做完：拆解全部子目标（如打开X→进入Y→播放Z），只要任一子目标未在当前截图明确达成，就必须继续输出下一步 commands 并设 done=false，严禁只完成第一步（如仅打开应用或仅切到列表）就停手。\n"
        "2. 严禁边执行边宣称完成：只要 commands 非空，必须设 done=false；只有下一轮看到操作后新截图确认全部目标已真实生效，才输出 {\"summary\":\"...\",\"done\":true,\"commands\":[]}。\n"
        "3. macOS 交互常识：音乐/视频歌单行、Finder 文件/文件夹、桌面图标单击只会选中高亮，不会播放或打开！播放歌单里的歌优先用 double_click（或点击明确的「播放全部/▶」按钮）；在汽水音乐/QQ音乐/网易云音乐等应用搜索歌手后，若 double_click 某行未开始播放，请直接点击明确的播放按钮（▶/「播放全部」/歌曲行播放图标）或切到「单曲」标签页后再点击播放，切勿停留在搜索结果页；点击普通按钮须先 move 再 click；text/hotkey 前必须 release。\n"
        "4. 禁止错判「正在播放」：不能因为底部播放栏显示了歌名就以为在播放！必须检查底部控制栏是否是暂停图标（⏸/双竖线）以及是否已切到目标页面/歌单；若是播放三角形 ▶，说明仍是暂停状态，必须继续触发播放。若用户指定了具体歌曲，还必须核对当前歌名/歌手确实与请求一致，不能停留在另一首无关的暂停歌曲上；若点击 ▶ 一次后未变成 ⏸（例如窗口未聚焦），请再次点击播放按钮或按 space。\n"
        "5. 合并同界面安全原子步（看到「播放全部」直接 move+click，看到歌单行直接 double_click）；Spotlight 开应用用 8 步：hold command→press space→release→sleep 600→text 应用名→sleep 800→press return→sleep 2000（确保应用完成绘制再看下一帧）。搜索框输入可合并为一次批次：move→click(点击输入框中左部，避开右侧VIP/头像按钮)→sleep 300→release→text 关键词→sleep 600→press return→sleep 1200；遇到VIP/广告弹窗优先点弹窗关闭按钮或按 escape。需等加载请用 sleep，严禁输出 computer.inspect。\n"
        "6. 禁删文件、关机、清空回收站或改系统权限。\n"
        "7. 发送消息/粘贴图片前若屏幕预览不是目标内容，立即停止发送并提示用户，严禁反复盲试复杂系统截图快捷键。"
        f" {hk_note} {size_note}{ctx_note}"
    )
    effective_user_text = f"{instruction}\n{cursor_note}" if cursor_note else instruction
    use_multiturn = bool(conversation_turns or session_task_memory)
    built_messages = (
        build_planner_messages(
            system_prompt=system_prompt,
            instruction=instruction,
            current_jpeg_bytes=jpeg_bytes,
            current_user_text=effective_user_text,
            turns=conversation_turns,
            session_task_memory=session_task_memory,
            sliding_window_images=sliding_window_images,
        )
        if use_multiturn
        else None
    )

    candidates: list[tuple[Mapping[str, Any], float]] = []
    primary = planner_cfg.get("primary")
    if isinstance(primary, Mapping):
        candidates.append((primary, float(primary.get("timeout_s") or DEFAULT_PLANNER_PRIMARY_TIMEOUT_S)))
    secondary = planner_cfg.get("secondary")
    if isinstance(secondary, Mapping):
        candidates.append((secondary, float(secondary.get("timeout_s") or DEFAULT_PLANNER_PRIMARY_TIMEOUT_S)))

    errors: list[str] = []
    for cand, timeout_s in candidates:
        label = str(cand.get("label") or cand.get("model") or "planner")
        t0 = time.monotonic()
        try:
            call_kwargs: dict[str, Any] = {
                "system_prompt": system_prompt,
                "user_text": effective_user_text,
                "jpeg_bytes": jpeg_bytes,
                "timeout_s": timeout_s,
            }
            if cancel_event is not None:
                call_kwargs["cancel_event"] = cancel_event
            if built_messages is not None:
                call_kwargs["messages"] = built_messages
            plan = _post_openai_vision_chat(cand, **call_kwargs)
            raw_cmds = plan.get("commands") or []
            cmd_types = [str(c.get("type") or "?") for c in raw_cmds if isinstance(c, Mapping)]
            _emit_log(
                log_fn,
                f"planner OK model={label} elapsed={time.monotonic() - t0:.2f}s "
                f"cmds={len(raw_cmds)} types={cmd_types} done={plan.get('done')} "
                f"summary={str(plan.get('summary') or '')[:60]!r}",
                secrets=secrets_tuple,
            )
            return plan, label
        except InterruptedError:
            _emit_log(
                log_fn,
                f"planner cancelled model={label} elapsed={time.monotonic() - t0:.2f}s",
                secrets=secrets_tuple,
            )
            return {"summary": "已切换为新指令。", "commands": []}, "cancelled"
        except Exception as exc:
            raw_err = f"{type(exc).__name__}: {exc}"
            if isinstance(exc, urllib.error.HTTPError) and exc.fp is not None:
                try:
                    raw_body = exc.fp.read(1024).decode("utf-8", errors="replace").strip()
                except Exception:
                    raw_body = ""
                if raw_body:
                    detail = ""
                    try:
                        err_obj = json.loads(raw_body)
                    except Exception:
                        err_obj = None
                    if isinstance(err_obj, Mapping):
                        nested = err_obj.get("error")
                        if isinstance(nested, Mapping):
                            e_code = str(nested.get("code") or "").strip()
                            e_msg = " ".join(str(nested.get("message") or "").split())
                            detail = f"{e_code}: {e_msg}" if e_code and e_msg else (e_msg or e_code)
                    if not detail:
                        detail = " ".join(raw_body.split())
                    if detail:
                        raw_err = f"{raw_err} | {detail}"
            safe_err = redact_text(raw_err, extra_secrets=secrets_tuple)[:240]
            errors.append(f"{label} -> {safe_err}")
            _emit_log(
                log_fn,
                f"planner failed model={label} elapsed={time.monotonic() - t0:.2f}s err={safe_err}",
                secrets=secrets_tuple,
            )

    summary = (
        "主模型请求失败，未更换其他模型：" + "；".join(errors[:2])
        if errors
        else "未配置可用的主模型（dual_model.primary）。"
    )
    return {"summary": summary, "commands": []}, "error"


def should_use_builtin_bridge(
    config: SkydivingConfig,
    *,
    path: str = "/realtime/sd",
    dialect: str = "",
) -> bool:
    """Return True when /realtime/sd should be handled by the built-in WebRTC bridge."""
    if path not in ("/realtime/sd", "/v1/connect"):
        return False
    if config.realtime.voice_mode == "off":
        return False
    rt_url = clean_url_input(config.realtime.upstream_url)
    if not rt_url:
        return False
    eff_preset = (config.realtime.preset or "").strip().lower()
    if eff_preset == "skybridge_agent":
        return False
    scheme = urllib.parse.urlsplit(rt_url).scheme.lower()
    if scheme in ("ws", "wss"):
        return True
    eff_dialect = dialect or resolve_realtime_dialect(
        rt_url, preset=config.realtime.preset, dialect=config.realtime.dialect
    )
    return eff_dialect in ("bailian_webrtc", "openai_webrtc")


# ---------------------------------------------------------------------------
# Isolated virtualenv discovery & setup (pure stdlib)
# ---------------------------------------------------------------------------


def bridge_venv_dir(
    config_path: str | Path | None = None,
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Return the isolated bridge virtualenv path (<user_data_root>/.venv)."""
    root = resolve_user_data_root(config_path, platform_name=platform_name, env=env)
    return root / ".venv"


def bridge_venv_python(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _python_has_aiortc(py_exe: str | Path, *, timeout: float = 5.0) -> tuple[bool, str, bool]:
    """Return (has_aiortc, aiortc_version, has_websockets) for a Python executable."""
    p = Path(py_exe)
    if not p.is_file():
        return False, "", False
    code = (
        "import importlib.util, json\n"
        "has_a = importlib.util.find_spec('aiortc') is not None\n"
        "has_w = importlib.util.find_spec('websockets') is not None\n"
        "ver = ''\n"
        "if has_a:\n"
        "  import aiortc\n"
        "  ver = getattr(aiortc, '__version__', '')\n"
        "print(json.dumps({'aiortc': has_a, 'version': ver, 'websockets': has_w}))\n"
    )
    try:
        proc = subprocess.run(
            [str(p), "-c", code],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            return False, "", False
        data = json.loads((proc.stdout or "").strip().splitlines()[-1])
        return bool(data.get("aiortc")), str(data.get("version") or ""), bool(data.get("websockets"))
    except Exception:
        return False, "", False


def _current_has_aiortc() -> tuple[bool, str, bool]:
    has_a = importlib.util.find_spec("aiortc") is not None
    has_w = importlib.util.find_spec("websockets") is not None
    ver = ""
    if has_a:
        try:
            import aiortc  # type: ignore[import-not-found]

            ver = str(getattr(aiortc, "__version__", ""))
        except Exception:
            return False, "", has_w
    return has_a, ver, has_w


def _probe_cache_key(venv_py: Path, explicit_py: str) -> tuple[str, int, int, str]:
    try:
        st = venv_py.stat()
        mtime = st.st_mtime_ns
        size = st.st_size
    except OSError:
        mtime, size = 0, 0
    return (str(venv_py), mtime, size, explicit_py)


_PROBE_CACHE: dict[tuple[str, int, int, str], dict[str, Any]] = {}
_PROBE_CACHE_LOCK = threading.Lock()


def probe_bridge_capabilities(
    config_path: str | Path | None = None,
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Detect whether the built-in Skydive WebRTC bridge is available (in-process or venv)."""
    source_env = os.environ if env is None else env
    has_inproc, inproc_ver, inproc_ws = _current_has_aiortc()
    vdir = bridge_venv_dir(config_path, platform_name=platform_name, env=source_env)
    vpy = bridge_venv_python(vdir)
    if has_inproc:
        return {
            "available": True,
            "mode": "in_process",
            "python_path": sys.executable,
            "venv_dir": str(vdir),
            "venv_python": str(vpy),
            "aiortc_version": inproc_ver,
            "websockets_available": inproc_ws,
            "hint": "",
        }

    explicit_py = str(source_env.get("SKYDIVING_BRIDGE_PYTHON") or "").strip()
    cache_key = _probe_cache_key(vpy, explicit_py)
    if use_cache:
        with _PROBE_CACHE_LOCK:
            cached = _PROBE_CACHE.get(cache_key)
            if cached is not None:
                return dict(cached)

    candidates: list[Path] = []
    if explicit_py:
        candidates.append(Path(explicit_py).expanduser())
    if vpy.is_file():
        candidates.append(vpy)

    result: dict[str, Any] = {
        "available": False,
        "mode": "unavailable",
        "python_path": "",
        "venv_dir": str(vdir),
        "venv_python": str(vpy),
        "aiortc_version": "",
        "websockets_available": inproc_ws,
        "hint": "运行 `skydiving bridge-setup`（或在控制面板语音页点击「启用内置语音桥接」）自动安装 aiortc 至隔离环境，无需外部 SkyBridge。",
    }
    for cand in candidates:
        ok, ver, ws_ok = _python_has_aiortc(cand)
        if ok:
            result = {
                "available": True,
                "mode": "venv_worker",
                "python_path": str(cand),
                "venv_dir": str(vdir),
                "venv_python": str(vpy),
                "aiortc_version": ver,
                "websockets_available": ws_ok,
                "hint": "",
            }
            break

    with _PROBE_CACHE_LOCK:
        _PROBE_CACHE.clear()
        _PROBE_CACHE[cache_key] = dict(result)
    return result


def find_bridge_python(
    config_path: str | Path | None = None,
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    caps = probe_bridge_capabilities(config_path, platform_name=platform_name, env=env)
    return str(caps["python_path"]) if caps.get("available") and caps.get("python_path") else None


def _pick_venv_base_python() -> str:
    """Choose Python 3.11+ executable to create the isolated bridge venv."""
    if sys.version_info >= (3, 11):
        return sys.executable
    for cand in ("python3.12", "python3.13", "python3.11", "python3"):
        found = shutil.which(cand)
        if found:
            return found
    for path in ("/opt/homebrew/bin/python3.12", "/opt/homebrew/bin/python3.11", "/usr/local/bin/python3.12"):
        if Path(path).is_file():
            return path
    return sys.executable


def setup_bridge_venv(
    config_path: str | Path | None = None,
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
    upgrade: bool = False,
) -> dict[str, Any]:
    """Create <user_data_root>/.venv and install aiortc + websockets inside it."""
    source_env = os.environ if env is None else env
    vdir = bridge_venv_dir(config_path, platform_name=platform_name, env=source_env)
    vpy = bridge_venv_python(vdir)
    if not vpy.is_file():
        vdir.parent.mkdir(parents=True, exist_ok=True)
        base_py = _pick_venv_base_python()
        proc = subprocess.run(
            [base_py, "-m", "venv", str(vdir)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            return {
                "ok": False,
                "venv_dir": str(vdir),
                "error": f"Failed to create venv with {base_py}: {(proc.stderr or proc.stdout).strip()[:400]}",
            }
    if not upgrade:
        ok, ver, ws_ok = _python_has_aiortc(vpy)
        if ok and ws_ok:
            with _PROBE_CACHE_LOCK:
                _PROBE_CACHE.clear()
            return {
                "ok": True,
                "status": "already_installed",
                "venv_dir": str(vdir),
                "venv_python": str(vpy),
                "aiortc_version": ver,
                "websockets_available": ws_ok,
            }

    cmd = [str(vpy), "-m", "pip", "install", "--quiet"]
    if upgrade:
        cmd.append("--upgrade")
    cmd.extend(BRIDGE_PACKAGES)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)
    if proc.returncode != 0:
        return {
            "ok": False,
            "venv_dir": str(vdir),
            "venv_python": str(vpy),
            "error": f"pip install failed: {(proc.stderr or proc.stdout).strip()[:500]}",
        }
    with _PROBE_CACHE_LOCK:
        _PROBE_CACHE.clear()
    caps = probe_bridge_capabilities(config_path, platform_name=platform_name, env=source_env, use_cache=False)
    return {
        "ok": bool(caps.get("available")),
        "status": "installed" if caps.get("available") else "failed",
        **caps,
    }


# ---------------------------------------------------------------------------
# Async WebRTC Media & Session Runtime (requires aiortc at runtime)
# ---------------------------------------------------------------------------


def _ensure_loopback_candidate(sdp: str) -> str:
    """Normalize SDP and keep only sha-256 fingerprint lines for compact Skydive answers."""
    norm = normalize_sdp(sdp)
    lines = [
        ln for ln in norm.replace("\r\n", "\n").splitlines()
        if not ln.startswith(("a=fingerprint:sha-384", "a=fingerprint:sha-512"))
    ]
    return ("\r\n".join(lines) + "\r\n") if lines else ""


def preserve_offer_opus_fmtp(offer_sdp: str, answer_sdp: str) -> str:
    """Restore Opus ``a=fmtp:<pt>`` parameters from the client offer when aiortc strips them.

    LiveKitWebRTC / Skydive.app offers ``a=fmtp:111 minptime=10;useinbandfec=1``;
    aiortc 1.17 answers with ``a=rtpmap:111 opus/48000/2`` and omits ``a=fmtp:111``.
    Preserving the negotiated fmtp line keeps the answer aligned with the offer.
    """
    offer_opus_pts: set[str] = set()
    offer_fmtps: dict[str, str] = {}
    in_audio = False
    for raw in (offer_sdp or "").replace("\r\n", "\n").splitlines():
        ln = raw.strip()
        if ln.startswith("m="):
            in_audio = ln.lower().startswith("m=audio ")
            continue
        if not in_audio:
            continue
        if ln.startswith("a=rtpmap:") and " " in ln:
            rest = ln[len("a=rtpmap:"):]
            pt, codec = rest.split(" ", 1)
            if codec.strip().lower().startswith("opus/48000"):
                offer_opus_pts.add(pt.strip())
        elif ln.startswith("a=fmtp:") and " " in ln:
            rest = ln[len("a=fmtp:"):]
            pt, params = rest.split(" ", 1)
            if params.strip():
                offer_fmtps[pt.strip()] = params.strip()

    ans_lines = (answer_sdp or "").replace("\r\n", "\n").splitlines()
    existing_fmtp_pts: set[str] = set()
    in_audio = False
    for raw in ans_lines:
        ln = raw.strip()
        if ln.startswith("m="):
            in_audio = ln.lower().startswith("m=audio ")
            continue
        if in_audio and ln.startswith("a=fmtp:") and " " in ln:
            existing_fmtp_pts.add(ln[len("a=fmtp:"):].split(" ", 1)[0].strip())

    out: list[str] = []
    in_audio = False
    for raw in ans_lines:
        out.append(raw)
        ln = raw.strip()
        if ln.startswith("m="):
            in_audio = ln.lower().startswith("m=audio ")
            continue
        if in_audio and ln.startswith("a=rtpmap:") and " " in ln:
            pt, codec = ln[len("a=rtpmap:"):].split(" ", 1)
            pt = pt.strip()
            if codec.strip().lower().startswith("opus/48000") and pt not in existing_fmtp_pts:
                fmtp = offer_fmtps.get(pt) or ("minptime=10;useinbandfec=1" if pt in offer_opus_pts or pt == "111" else "")
                if fmtp:
                    out.append(f"a=fmtp:{pt} {fmtp}")
                    existing_fmtp_pts.add(pt)
    return ("\r\n".join(out) + "\r\n") if out else ""


_STANDARD_VIDEO_RTCP_FB = (
    "goog-remb",
    "ccm fir",
    "nack",
    "nack pli",
)


def preserve_offer_video_sdp_params(offer_sdp: str, answer_sdp: str) -> str:
    """Ensure H.264 ``a=fmtp:<pt>`` and standard ``a=rtcp-fb:<pt>`` lines survive aiortc answering."""
    offer_fmtps: dict[str, str] = {}
    offer_rtcp_fbs: dict[str, list[str]] = {}
    in_video = False
    for raw in (offer_sdp or "").replace("\r\n", "\n").splitlines():
        ln = raw.strip()
        if ln.startswith("m="):
            in_video = ln.lower().startswith("m=video ")
            continue
        if not in_video:
            continue
        if ln.startswith("a=fmtp:") and " " in ln:
            pt, params = ln[len("a=fmtp:"):].split(" ", 1)
            if params.strip():
                offer_fmtps[pt.strip()] = params.strip()
        elif ln.startswith("a=rtcp-fb:") and " " in ln:
            pt, fb = ln[len("a=rtcp-fb:"):].split(" ", 1)
            fb_val = fb.strip()
            if fb_val:
                bucket = offer_rtcp_fbs.setdefault(pt.strip(), [])
                if fb_val not in bucket:
                    bucket.append(fb_val)

    ans_lines = (answer_sdp or "").replace("\r\n", "\n").splitlines()
    existing_fmtps: set[str] = set()
    existing_fbs: dict[str, set[str]] = {}
    in_video = False
    for raw in ans_lines:
        ln = raw.strip()
        if ln.startswith("m="):
            in_video = ln.lower().startswith("m=video ")
            continue
        if not in_video:
            continue
        if ln.startswith("a=fmtp:") and " " in ln:
            existing_fmtps.add(ln[len("a=fmtp:"):].split(" ", 1)[0].strip())
        elif ln.startswith("a=rtcp-fb:") and " " in ln:
            pt, fb = ln[len("a=rtcp-fb:"):].split(" ", 1)
            existing_fbs.setdefault(pt.strip(), set()).add(fb.strip().lower())

    out: list[str] = []
    in_video = False
    for raw in ans_lines:
        out.append(raw)
        ln = raw.strip()
        if ln.startswith("m="):
            in_video = ln.lower().startswith("m=video ")
            continue
        if in_video and ln.startswith("a=rtpmap:") and " " in ln:
            pt, codec = ln[len("a=rtpmap:"):].split(" ", 1)
            pt = pt.strip()
            if not codec.strip().lower().startswith("h264/90000"):
                continue
            if pt not in existing_fmtps:
                fmtp = offer_fmtps.get(pt) or "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"
                out.append(f"a=fmtp:{pt} {fmtp}")
                existing_fmtps.add(pt)
            seen_fb = existing_fbs.setdefault(pt, set())
            desired = list(offer_rtcp_fbs.get(pt) or ())
            for std_fb in _STANDARD_VIDEO_RTCP_FB:
                if std_fb not in desired:
                    desired.append(std_fb)
            for fb_val in desired:
                if fb_val.lower() not in seen_fb:
                    out.append(f"a=rtcp-fb:{pt} {fb_val}")
                    seen_fb.add(fb_val.lower())
    return ("\r\n".join(out) + "\r\n") if out else ""


def summarize_video_answer_sdp(answer_sdp: str) -> str:
    """Return a concise secret-free summary of the m=video section in an SDP answer."""
    parts: list[str] = []
    in_video = False
    for raw in (answer_sdp or "").replace("\r\n", "\n").splitlines():
        ln = raw.strip()
        if ln.startswith("m="):
            if in_video:
                break
            if ln.lower().startswith("m=video "):
                in_video = True
                parts.append(ln)
            continue
        if in_video and ln.startswith(("a=mid:", "a=extmap:", "a=send", "a=recv", "a=inactive", "a=fmtp:", "a=rtcp-fb:")):
            parts.append(ln)
    return " | ".join(parts[:16]) or "-"


def summarize_audio_answer_sdp(answer_sdp: str) -> str:
    """Return a concise secret-free summary of the m=audio section in an SDP answer."""
    parts: list[str] = []
    in_audio = False
    for raw in (answer_sdp or "").replace("\r\n", "\n").splitlines():
        ln = raw.strip()
        if ln.startswith("m="):
            in_audio = ln.lower().startswith("m=audio ")
            if in_audio:
                parts.append(ln)
            continue
        if in_audio and ln.startswith(("a=mid:", "a=send", "a=recv", "a=inactive", "a=rtpmap:", "a=fmtp:", "a=msid:", "a=ssrc:")):
            parts.append(ln if not ln.startswith("a=ssrc:") else ln.split(" ", 1)[0])
    return " | ".join(parts[:10]) or "no_audio"


def extract_packed_pcm16_bytes(frame: Any) -> bytes:
    """Extract only valid packed PCM sample bytes, excluding FFmpeg/libopus padding.

    PyAV 19 + libopus allocates a 23,040-byte plane buffer (120 ms max Opus frame)
    even when ``frame.samples == 960`` (20 ms = 3,840 bytes for 48 kHz stereo s16),
    and ``AudioResampler`` may append 128-byte SIMD alignment padding (3,968 bytes).
    Reading ``bytes(frame.planes[0])`` verbatim stretches audio up to 6x with silence.
    """
    n_samples = int(getattr(frame, "samples", 0) or 0)
    if n_samples <= 0:
        return b""
    layout = getattr(frame, "layout", None)
    n_channels = int(
        getattr(layout, "nb_channels", 0)
        or len(getattr(layout, "channels", ()) or ())
        or 0
    )
    fmt = getattr(frame, "format", None)
    bps = int(getattr(fmt, "bytes", 2) or 2)
    if n_channels <= 0 or bps <= 0:
        return b""
    if bool(getattr(fmt, "is_planar", False)):
        raise ValueError(f"Expected packed audio frame, got planar format {getattr(fmt, 'name', '?')}")
    expected = n_samples * n_channels * bps
    raw = bytes(frame.planes[0])
    return raw[:expected] if len(raw) >= expected else raw


def pcm16_rms(pcm: bytes) -> float:
    """Compute RMS energy of little-endian signed 16-bit PCM bytes."""
    usable = len(pcm) - (len(pcm) % 2)
    if usable <= 0:
        return 0.0
    samples = array.array("h")
    samples.frombytes(pcm[:usable])
    if sys.byteorder != "little":
        samples.byteswap()
    if not samples:
        return 0.0
    total = sum(s * s for s in samples)
    return math.sqrt(total / len(samples))


def encode_video_frame_jpeg(
    frame: Any,
    *,
    max_width: int = VIDEO_MAX_SEND_WIDTH,
) -> tuple[bytes, tuple[int, int], tuple[int, int]] | None:
    """Encode a PyAV VideoFrame to JPEG bytes without Pillow/numpy.

    Returns ``(jpeg_bytes, (src_w, src_h), (sent_w, sent_h))``.
    """
    try:
        import av  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        src_w = int(getattr(frame, "width", 0) or 0)
        src_h = int(getattr(frame, "height", 0) or 0)
        if src_w <= 0 or src_h <= 0:
            return None
        if max_width > 0 and src_w > max_width:
            sent_w = max_width - (max_width % 2)
            sent_h = max(2, int(round(src_h * (sent_w / src_w))))
            if sent_h % 2:
                sent_h += 1
        else:
            sent_w = src_w - (src_w % 2)
            sent_h = src_h - (src_h % 2)
        if sent_w < 2 or sent_h < 2:
            return None
        reformatted = frame.reformat(width=sent_w, height=sent_h, format="yuvj420p")
        ctx = av.CodecContext.create("mjpeg", "w")
        ctx.width = sent_w
        ctx.height = sent_h
        ctx.pix_fmt = "yuvj420p"
        ctx.time_base = fractions.Fraction(1, 25)
        ctx.qmin = VIDEO_JPEG_QMIN
        ctx.qmax = VIDEO_JPEG_QMAX
        ctx.open()
        packets = list(ctx.encode(reformatted) or []) + list(ctx.encode(None) or [])
        jpg = b"".join(bytes(p) for p in packets)
        if not jpg:
            return None
        return jpg, (src_w, src_h), (sent_w, sent_h)
    except Exception:
        return None


def _resample_to_pcm_frame(frame: Any, resampler: Any) -> list[Any]:
    """Convert an incoming av.AudioFrame to 48 kHz stereo s16 frames."""
    try:
        sr = int(getattr(frame, "sample_rate", 0) or 0)
        layout_name = getattr(getattr(frame, "layout", None), "name", "")
        fmt_name = getattr(getattr(frame, "format", None), "name", "")
        if sr == TARGET_SAMPLE_RATE and layout_name == "stereo" and fmt_name == "s16":
            return [frame]
        return list(resampler.resample(frame) or [])
    except Exception:
        return []


def _pcm16_bytes_to_frames(pcm_bytes: bytes, *, sample_rate: int, channels: int, AudioFrameCls: Any, resampler: Any) -> list[Any]:
    """Wrap raw PCM16 LE bytes (e.g. from Gemini Live WS) into 48kHz stereo AudioFrames."""
    if not pcm_bytes:
        return []
    frame_bytes = 2 * channels
    n_samples = len(pcm_bytes) // frame_bytes
    if n_samples <= 0:
        return []
    raw = pcm_bytes[: n_samples * frame_bytes]
    layout = "mono" if channels == 1 else "stereo"
    frame = AudioFrameCls(format="s16", layout=layout, samples=n_samples)
    frame.planes[0].update(raw)
    frame.sample_rate = sample_rate
    return _resample_to_pcm_frame(frame, resampler)


def _extract_nack_scope(payload: Mapping[str, Any] | None) -> str:
    """Extract normalized scope (e.g. ``pointer``, ``keyboard``, ``click``) from a Skydive nack event."""
    if not isinstance(payload, Mapping):
        return ""
    raw_nack = payload.get("nack")
    if isinstance(raw_nack, str):
        m = re.search(r"\bscope=([a-zA-Z0-9_-]+)", raw_nack)
        if m:
            return m.group(1).strip().lower()
    elif isinstance(raw_nack, Mapping) and raw_nack.get("scope"):
        return str(raw_nack["scope"]).strip().lower()
    if payload.get("scope"):
        return str(payload["scope"]).strip().lower()
    return ""


class _BridgeSession:
    """One live bidirectional Skydive.app <-> upstream realtime session."""

    def __init__(
        self,
        session_id: str,
        *,
        offer_env: SkydiveOfferEnvelope,
        upstream_endpoint: str,
        upstream_dialect: str,
        upstream_scheme: str,
        upstream_token: str,
        upstream_model: str,
        planner_cfg: dict[str, Any] | None = None,
        log_fn: Callable[[str], None] | None,
        seen_submission_ids: set[str] | None = None,
    ) -> None:
        self.session_id = session_id
        self.offer_env = offer_env
        self.upstream_endpoint = upstream_endpoint
        self.upstream_dialect = upstream_dialect
        self.upstream_scheme = upstream_scheme
        self.upstream_token = upstream_token
        self.upstream_model = upstream_model
        self.planner_cfg = planner_cfg or {}
        self.log_fn = log_fn
        secret_vals: list[str] = []
        if upstream_token:
            secret_vals.append(upstream_token)
        prim = self.planner_cfg.get("primary")
        if isinstance(prim, Mapping) and prim.get("api_key"):
            secret_vals.append(str(prim["api_key"]))
        sec = self.planner_cfg.get("secondary")
        if isinstance(sec, Mapping) and sec.get("api_key"):
            secret_vals.append(str(sec["api_key"]))
        self._secrets = tuple(dict.fromkeys(secret_vals))

        self.downstream_pc: Any = None
        self.downstream_dc: Any = None
        self.upstream_pc: Any = None
        self.upstream_dc: Any = None
        self._upstream_dc_locked = False
        self.upstream_ws: Any = None
        self.downstream_audio: Any = None
        self.upstream_audio: Any = None
        self.upstream_ready = False
        self.local_text_only = False
        self._local_text_only_reason = ""
        self._local_text_only_notice = ""
        self._local_text_only_status = 0
        self._local_text_only_detail = ""
        self._local_mic_active_frames = 0
        self._local_mic_notice_sent = False
        self._max_action_steps = DEFAULT_MAX_ACTION_STEPS
        self._step_refresh_delay_s = STEP_FRAME_REFRESH_DELAY_S
        self.closed = False
        self.state: dict[str, Any] = {"upstream_ready": False, "transcripts": {}}
        self._task_store = TaskStateStore(
            snapshot=offer_env.state_snapshot,
            checkpoint=offer_env.state_checkpoint,
        )
        self._in_flight_begins: set[str] = set()
        self._last_held_modifiers: list[str] = []
        self._batch_has_hold: bool = False
        self._peer_errors: list[str] = []
        self._seen_submission_ids: set[str] = seen_submission_ids if seen_submission_ids is not None else set()
        self._session_seen_submissions: set[str] = set()
        self._pending_memory_update_id: str = ""
        self._pending_memory_update_sent_at: float = 0.0
        self._pending_memory_ack_event: asyncio.Event | None = None
        self._recent_bootstrap_text: tuple[str, float] | None = None
        self._bootstrap_input_dispatched = False
        self._remote_video_ssrc = parse_offer_video_ssrc(offer_env.offer_sdp)
        self._fir_seq = 1
        self._video_receiver: Any = None
        self._video_transport: Any = None
        self._tasks: list[asyncio.Task[Any]] = []
        self._session_created_sent = False
        self._pending_upstream_events: list[dict[str, Any]] = []
        self._latest_video_frame: Any = None
        self._latest_video_size: tuple[int, int] | None = None
        self._latest_video_ntp_ms: int = 0
        self._video_abs_capture_ext_id: int | None = None
        self._sei_depacketizer = H264RtpSeiDepacketizer()
        self._latest_sei_capture_ntp_ms: int = 0
        self._sei_packets: int = 0
        self._video_rtp_logged: bool = False
        self._rtp_hook_err_logged: bool = False
        self._latest_sei_view: tuple[int, bool, int | None, int | None] | None = None
        self._min_fresh_sei_ntp_ms: int = 0
        self._pre_accept_sei_ntp_ms: int = 0
        self._nack_logs_emitted: int = 0
        self._latest_abs_capture_ntp_ms: int = 0
        self._abs_capture_packets: int = 0
        self._latest_telemetry_ntp_ms: int = 0
        self._telemetry_reports_logged: int = 0
        self._rtcp_sr_logged: bool = False
        self._video_pts: set[int] = set()
        self._video_h264_pts: set[int] = set()
        self._video_ssrcs: set[int] = set()
        self._last_client_ntp_ms: int = 0
        self._client_ntp_offset_ms: float = 0.0
        self._last_input_event_ntp_ms: int = 0
        self._observation: Observation | None = None
        self._input_revision = 0
        self._takeover_revision = 0
        self._frame_event = asyncio.Event()
        self.video_frames = 0
        self._cached_video_frame_seq = 0
        self._last_mutating_end_seq: int = 0
        self._last_mutating_end_sei_ntp: int = 0
        self._last_mutating_end_ntp: int = 0
        self._last_scene_diff: tuple[int, int, int] = (0, 0, 0)
        self._session_task_memory: list[str] = []
        self._session_task_seq = 0
        self._next_batch_seq = SKYDIVE_BATCH_SEQ_START
        self._cmd_seq = 0
        self._pending_cmd_results: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._action_lock = asyncio.Lock()
        self._active_action_id = ""
        self._active_task_id = ""
        self._action_gen = 0
        self._action_stage = "idle"  # "idle" | "planning" | "executing"
        self._active_planner_cancel: threading.Event | None = None
        self._active_action_task: asyncio.Task[Any] | None = None
        self._queued_steering: list[tuple[str, str, str, str, str, str]] = []
        self._bailian_call_id = ""
        self._tool_call_response_done = False
        self._action_running = False
        self._response_in_flight = False
        self._label_seq = 0
        self._active_label_id = ""
        self._label_clear_handle: asyncio.TimerHandle | None = None
        self._rtp_probe_scheduled = False
        self._ambient_nacks = 0
        self.commands_sent = 0
        self.results_received = 0
        self.created_at = time.monotonic()

    def _current_ntp_ms(self) -> int:
        return int(round(unix_to_ntp_ms() + self._client_ntp_offset_ms))

    def _observe_client_ntp(
        self,
        obj: Mapping[str, Any],
        *,
        is_user_input: bool = False,
        update_clock_offset: bool = True,
    ) -> int | None:
        client_ntp = extract_client_ntp_ms(obj)
        if client_ntp is not None:
            ev_type = str(obj.get("type") or "").strip()
            if update_clock_offset and ev_type != "telemetry.report":
                local_ntp = unix_to_ntp_ms()
                offset = float(client_ntp - local_ntp)
                if abs(offset) <= NTP_CLOCK_OFFSET_MAX_MS:
                    self._client_ntp_offset_ms = offset
            if client_ntp > self._last_client_ntp_ms:
                self._last_client_ntp_ms = client_ntp
            if is_user_input and client_ntp > self._last_input_event_ntp_ms:
                self._last_input_event_ntp_ms = client_ntp
            return client_ntp
        if is_user_input:
            now_ntp = self._current_ntp_ms()
            if now_ntp > self._last_input_event_ntp_ms:
                self._last_input_event_ntp_ms = now_ntp
        return None

    def mark_nack_fence(self, *, reason: str = "nack", payload: Mapping[str, Any] | None = None) -> None:
        """Advance the freshness fence by ``+51 ms`` past the latest ``STIME\\x03`` capture NTP."""
        self._input_revision += 1
        scope = _extract_nack_scope(payload)
        if scope != "pointer" or bool(self._in_flight_begins) or reason == "command_interrupted":
            self._takeover_revision += 1
        if self._latest_sei_capture_ntp_ms > 0:
            candidate = self._latest_sei_capture_ntp_ms + NACK_FRESHNESS_LEAD_MS
            if candidate > self._min_fresh_sei_ntp_ms:
                self._min_fresh_sei_ntp_ms = candidate
        if self._nack_logs_emitted < 12:
            self._nack_logs_emitted += 1
            payload_part = (
                f" payload={redact_text(json.dumps(dict(payload), ensure_ascii=False)[:300], extra_secrets=self._secrets)}"
                if isinstance(payload, Mapping)
                else ""
            )
            self._log(
                f"nack fence updated reason={reason} scope={scope or '-'} sei_ntp_ms={self._latest_sei_capture_ntp_ms} "
                f"min_fresh_ntp_ms={self._min_fresh_sei_ntp_ms} input_rev={self._input_revision} "
                f"takeover_rev={self._takeover_revision} nacks={self._ambient_nacks}{payload_part}"
            )

    def _mark_post_accept_fence(self) -> None:
        """Require a ``STIME\\x03`` frame newer than the snapshot active at ``input.accepted``."""
        if self._latest_sei_capture_ntp_ms > self._pre_accept_sei_ntp_ms:
            self._pre_accept_sei_ntp_ms = self._latest_sei_capture_ntp_ms

    def _sei_satisfies_fence(self, sei_ntp_ms: int) -> bool:
        if sei_ntp_ms <= 0:
            return False
        if self._pre_accept_sei_ntp_ms > 0 and sei_ntp_ms <= self._pre_accept_sei_ntp_ms:
            return False
        if self._min_fresh_sei_ntp_ms > 0 and sei_ntp_ms < self._min_fresh_sei_ntp_ms:
            return False
        return True

    def _resolve_capture_ntp_with_source(self, explicit_ntp_ms: int | None = None) -> tuple[int, str]:
        if explicit_ntp_ms is not None:
            v = _valid_ntp_ms(explicit_ntp_ms)
            if v is not None:
                return v, "explicit"
        if self._latest_sei_capture_ntp_ms > 0:
            return self._latest_sei_capture_ntp_ms, "stime_sei"
        if self._latest_abs_capture_ntp_ms > 0:
            return self._latest_abs_capture_ntp_ms, "abs_capture_time"
        if self._latest_telemetry_ntp_ms > 0:
            return self._latest_telemetry_ntp_ms, "telemetry_report"
        if self._latest_video_ntp_ms > 0:
            return self._latest_video_ntp_ms, "video_arrival"
        return self._current_ntp_ms(), "wall_clock"

    def _resolve_capture_ntp_ms(self, explicit_ntp_ms: int | None = None) -> int:
        val, _src = self._resolve_capture_ntp_with_source(explicit_ntp_ms)
        return val

    def _log(self, msg: str) -> None:
        _emit_log(self.log_fn, f"[{self.session_id[:12]}] {msg}", secrets=self._secrets)

    def _cancel_label_clear(self) -> None:
        handle = self._label_clear_handle
        self._label_clear_handle = None
        if handle is not None:
            try:
                handle.cancel()
            except Exception:
                pass

    def _set_status_label(
        self,
        label_id: str,
        title: str | None,
        *,
        auto_clear_after: float | None = None,
    ) -> None:
        """Send a native ``computer.label.updated`` event and optionally auto-clear it."""
        self._cancel_label_clear()
        self._label_seq += 1
        seq = self._label_seq
        lid = str(label_id or "assistant")[:128]
        self._active_label_id = "" if title is None else lid
        self._send_to_skydive(build_skydive_label_update(lid, title))
        if title is not None and auto_clear_after is not None and auto_clear_after > 0 and not self.closed:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                return

            def _clear_if_current() -> None:
                self._label_clear_handle = None
                if not self.closed and self._label_seq == seq and self._active_label_id == lid:
                    self._active_label_id = ""
                    self._send_to_skydive(build_skydive_label_update(lid, None))

            self._label_clear_handle = loop.call_later(auto_clear_after, _clear_if_current)

    def _forward_translated_events(self, ev_type: str, sk_evs: list[dict[str, Any]]) -> None:
        is_transcript_done = ev_type in (
            "response.audio_transcript.done",
            "response.output_audio_transcript.done",
            "response.text.done",
            "response.output_text.done",
        )
        for sev in sk_evs:
            if sev.get("type") == "computer.label.updated":
                if self._action_running and ev_type == "response.created":
                    continue
                lid = str(sev.get("label_id") or "assistant")
                title = sev.get("title")
                auto_clear = LABEL_AUTO_CLEAR_DELAY_S if (is_transcript_done and title is not None) else None
                self._set_status_label(lid, title, auto_clear_after=auto_clear)
            else:
                self._send_to_skydive(sev)

    def _send_to_skydive(self, event: Mapping[str, Any]) -> None:
        dc = self.downstream_dc
        if dc is None or getattr(dc, "readyState", "") != "open":
            return
        try:
            dc.send(encode_skydive_event(event))
        except Exception as exc:
            self._log(f"downstream dc send failed: {exc}")

    def _send_to_upstream(self, event: Mapping[str, Any]) -> None:
        if self.local_text_only:
            return
        if self.upstream_ws is not None:
            asyncio.create_task(self._send_ws_event(event))
            return
        dc = self.upstream_dc
        if dc is None or getattr(dc, "readyState", "") != "open":
            if len(self._pending_upstream_events) < 32:
                self._pending_upstream_events.append(dict(event))
            return
        try:
            dc.send(json.dumps(event, ensure_ascii=False))
        except Exception as exc:
            self._log(f"upstream dc send failed: {exc}")

    async def _send_ws_event(self, event: Mapping[str, Any]) -> None:
        ws = self.upstream_ws
        if ws is None or self.closed:
            return
        ev_type = str(event.get("type") or "")
        if "generativelanguage.googleapis.com" in self.upstream_endpoint.lower():
            if ev_type == "conversation.item.create":
                item = event.get("item") if isinstance(event.get("item"), Mapping) else {}
                content = item.get("content") if isinstance(item.get("content"), list) else []
                texts = [str(c.get("text") or "") for c in content if isinstance(c, Mapping) and c.get("type") == "input_text"]
                text = "\n".join(t for t in texts if t).strip()
                if text:
                    payload = {
                        "clientContent": {
                            "turns": [{"role": "user", "parts": [{"text": text}]}],
                            "turnComplete": True,
                        }
                    }
                    try:
                        await ws.send(json.dumps(payload))
                    except Exception as exc:
                        self._log(f"gemini ws send failed: {exc}")
            return
        try:
            await ws.send(json.dumps(event, ensure_ascii=False))
        except Exception as exc:
            self._log(f"upstream ws send failed: {exc}")

    def _flush_pending_upstream(self) -> None:
        dc = self.upstream_dc
        if dc is None or getattr(dc, "readyState", "") != "open":
            return
        pending = self._pending_upstream_events
        self._pending_upstream_events = []
        for ev in pending:
            try:
                dc.send(json.dumps(ev, ensure_ascii=False))
            except Exception:
                break

    def _make_queued_audio_track(self, MediaStreamTrackCls: Any, AudioFrameCls: Any, *, name: str) -> Any:
        session = self

        class _QueuedAudioTrack(MediaStreamTrackCls):
            kind = "audio"

            def __init__(self) -> None:
                super().__init__()
                self._queue: asyncio.Queue[Any] = asyncio.Queue(maxsize=MAX_AUDIO_QUEUE_FRAMES)
                self._ts = 0
                self._next_time: float | None = None
                self._sample_buf = bytearray()
                self._chunk_bytes = TARGET_SAMPLES_PER_FRAME * TARGET_CHANNELS * 2
                self.gated = False
                self.frames_in = 0
                self.frames_out = 0
                self.active_frames = 0
                self.dropped_frames = 0
                self.max_rms = 0.0
                self.first_pts: int | None = None
                self.last_pts: int | None = None
                self._active_logged = False

            def stats_summary(self) -> str:
                return (
                    f"in={self.frames_in}/out={self.frames_out}/active={self.active_frames}/"
                    f"drop={self.dropped_frames}/max_rms={self.max_rms:.0f}"
                )

            def clear(self) -> None:
                self._sample_buf.clear()
                while not self._queue.empty():
                    try:
                        self._queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break

            def push_frame(self, frame: Any) -> None:
                if self.gated or session.closed:
                    return
                try:
                    raw = extract_packed_pcm16_bytes(frame)
                except Exception:
                    return
                if not raw:
                    return
                self._sample_buf.extend(raw)
                while len(self._sample_buf) >= self._chunk_bytes:
                    chunk = bytes(self._sample_buf[: self._chunk_bytes])
                    del self._sample_buf[: self._chunk_bytes]
                    rms = pcm16_rms(chunk)
                    if rms > self.max_rms:
                        self.max_rms = rms
                    if rms >= AUDIO_ACTIVE_RMS_THRESHOLD:
                        self.active_frames += 1
                        if not self._active_logged:
                            self._active_logged = True
                            session._log(f"active audio ({name}): rms={rms:.0f} chunk_bytes={len(chunk)}")
                            if name == "to_skydive" and not session._rtp_probe_scheduled:
                                session._rtp_probe_scheduled = True
                                asyncio.get_running_loop().call_later(
                                    2.0,
                                    lambda: asyncio.create_task(session._log_rtp_stats("after_active_2s"))
                                    if not session.closed else None,
                                )
                    if self._queue.full():
                        try:
                            self._queue.get_nowait()
                            self.dropped_frames += 1
                        except asyncio.QueueEmpty:
                            pass
                    try:
                        self._queue.put_nowait(chunk)
                        self.frames_in += 1
                    except asyncio.QueueFull:
                        self.dropped_frames += 1

            async def recv(self) -> Any:
                loop = asyncio.get_running_loop()
                now = loop.time()
                if self._next_time is None:
                    self._next_time = now
                else:
                    self._next_time += FRAME_DURATION_S
                    delay = self._next_time - now
                    if delay > 0:
                        await asyncio.sleep(delay)
                    elif delay < -0.2:
                        self._next_time = now
                try:
                    pcm = self._queue.get_nowait()
                except asyncio.QueueEmpty:
                    pcm = bytes(self._chunk_bytes)
                out = AudioFrameCls(format="s16", layout="stereo", samples=TARGET_SAMPLES_PER_FRAME)
                out.planes[0].update(pcm)
                out.sample_rate = TARGET_SAMPLE_RATE
                out.pts = self._ts
                out.time_base = fractions.Fraction(1, TARGET_SAMPLE_RATE)
                if self.first_pts is None:
                    self.first_pts = self._ts
                self.last_pts = self._ts
                self._ts += TARGET_SAMPLES_PER_FRAME
                self.frames_out += 1
                return out

        track = _QueuedAudioTrack()
        track._bridge_name = name
        return track

    async def start(self) -> tuple[int, str, str]:
        """Establish upstream signaling first (so auth errors fail honestly), then build downstream answer.

        Returns ``(http_status, answer_sdp_or_error_json, content_type)``.
        """
        from aiortc import RTCConfiguration, RTCPeerConnection, RTCSessionDescription, MediaStreamTrack  # type: ignore[import-not-found]
        from av import AudioFrame, AudioResampler  # type: ignore[import-not-found]

        self.downstream_audio = self._make_queued_audio_track(MediaStreamTrack, AudioFrame, name="to_skydive")
        self.upstream_audio = self._make_queued_audio_track(MediaStreamTrack, AudioFrame, name="to_upstream")
        # Gate mic frames until upstream confirms session.created (required by Bailian WebRTC docs)
        self.upstream_audio.gated = True

        # 1. Start upstream signaling before answering Skydive; fall back to local_text_only on
        # quota/rate-limit/5xx/unreachable/missing endpoint when primary planner is configured.
        cooldown_hit = (
            _QUOTA_COOLDOWN.get(self.upstream_endpoint, self.upstream_token, self.upstream_model)
            if (self.upstream_endpoint or "").strip()
            else None
        )
        if not (self.upstream_endpoint or "").strip():
            if _should_fallback_to_local_text_only(0, self.planner_cfg, upstream_endpoint=""):
                self.local_text_only = True
                self.upstream_ready = False
                self._local_text_only_status = 0
                self._local_text_only_detail = ""
                self._local_text_only_reason = "empty_upstream_endpoint"
                self._local_text_only_notice = _local_text_only_notice(0)
                prim_label = str((self.planner_cfg.get("primary") or {}).get("label") or "primary")
                self._log(f"entering local_text_only mode (primary={prim_label}, reason=empty_upstream_endpoint)")
            else:
                await self.close()
                payload = json.dumps({"error": {"code": "realtime_voice_not_configured", "message": "Missing upstream endpoint and primary model."}})
                return 501, payload, "application/json"
        elif cooldown_hit is not None and _should_fallback_to_local_text_only(
            cooldown_hit[0], self.planner_cfg, upstream_endpoint=self.upstream_endpoint
        ):
            cd_status, cd_detail, cd_rem = cooldown_hit
            self.local_text_only = True
            self.upstream_ready = False
            self._local_text_only_status = cd_status
            self._local_text_only_detail = cd_detail
            self._local_text_only_reason = f"HTTP {cd_status} (cooldown)"
            self._local_text_only_notice = _local_text_only_notice(cd_status, cd_detail)
            prim_label = str((self.planner_cfg.get("primary") or {}).get("label") or "primary")
            self._log(
                f"skipping upstream signaling during quota cooldown ({cd_rem:.0f}s left); "
                f"entering local_text_only (primary={prim_label}, status={cd_status})"
            )
        elif self.upstream_scheme in ("ws", "wss"):
            ok, status, err_body, err_ct = await self._start_ws_upstream(AudioFrame, AudioResampler)
            if not ok:
                if _should_fallback_to_local_text_only(status, self.planner_cfg, upstream_endpoint=self.upstream_endpoint):
                    await self._close_upstream_only()
                    self.local_text_only = True
                    self.upstream_ready = False
                    safe_snippet = redact_text(err_body[:200], extra_secrets=self._secrets)
                    self._local_text_only_status = status
                    self._local_text_only_detail = safe_snippet
                    self._local_text_only_reason = f"HTTP {status}"
                    self._local_text_only_notice = _local_text_only_notice(status, err_body)
                    _QUOTA_COOLDOWN.record(self.upstream_endpoint, self.upstream_token, self.upstream_model, status, safe_snippet)
                    prim_label = str((self.planner_cfg.get("primary") or {}).get("label") or "primary")
                    self._log(
                        f"upstream WS failed HTTP {status}; falling back to local_text_only "
                        f"(primary={prim_label}, notice={self._local_text_only_notice!r}, detail={safe_snippet})"
                    )
                else:
                    await self.close()
                    return status, err_body, err_ct
        else:
            ok, status, err_body, err_ct = await self._start_webrtc_upstream(
                RTCPeerConnection, RTCConfiguration, RTCSessionDescription, AudioResampler
            )
            if not ok:
                if _should_fallback_to_local_text_only(status, self.planner_cfg, upstream_endpoint=self.upstream_endpoint):
                    await self._close_upstream_only()
                    self.local_text_only = True
                    self.upstream_ready = False
                    safe_snippet = redact_text(err_body[:200], extra_secrets=self._secrets)
                    self._local_text_only_status = status
                    self._local_text_only_detail = safe_snippet
                    self._local_text_only_reason = f"HTTP {status}"
                    self._local_text_only_notice = _local_text_only_notice(status, err_body)
                    _QUOTA_COOLDOWN.record(self.upstream_endpoint, self.upstream_token, self.upstream_model, status, safe_snippet)
                    prim_label = str((self.planner_cfg.get("primary") or {}).get("label") or "primary")
                    self._log(
                        f"upstream signaling HTTP {status}; falling back to local_text_only "
                        f"(primary={prim_label}, notice={self._local_text_only_notice!r}, detail={safe_snippet})"
                    )
                else:
                    await self.close()
                    return status, err_body, err_ct

        # 2. Build downstream RTCPeerConnection for unmodified Skydive.app
        ds_pc = RTCPeerConnection(RTCConfiguration(iceServers=[]))
        self.downstream_pc = ds_pc
        dcid = self.offer_env.dcid if self.offer_env.dcid is not None else SKYDIVE_DATACHANNEL_ID
        ds_dc = ds_pc.createDataChannel(
            SKYDIVE_DATACHANNEL_LABEL,
            negotiated=True,
            id=dcid,
            ordered=True,
        )
        self.downstream_dc = ds_dc

        @ds_dc.on("open")
        def _on_ds_open() -> None:
            self._log(f"downstream DataChannel OPEN id={ds_dc.id} label={ds_dc.label!r}")
            if not self._session_created_sent:
                self._session_created_sent = True
                ev = build_skydive_session_created(
                    self.session_id,
                    state_revision=self.offer_env.requested_state_revision,
                    history=self.offer_env.requested_history,
                )
                self._send_to_skydive(ev)
                self._log(
                    f"sent session.created matching WebRTC answer (local_text_only={self.local_text_only}, "
                    f"state_rev={self._task_store.revision}, next_task_id={self._task_store.next_task_id}, "
                    f"has_history={self.offer_env.requested_history is not None}, "
                    f"input_texts={len(self.offer_env.input_texts)})"
                )
                if self.local_text_only and self._local_text_only_notice:
                    self._set_status_label(
                        "assistant_status",
                        self._local_text_only_notice,
                        auto_clear_after=LOCAL_TEXT_ONLY_NOTICE_CLEAR_S,
                    )
                if not self._bootstrap_input_dispatched:
                    self._bootstrap_input_dispatched = True
                    joined_input = "\n".join(p.strip() for p in self.offer_env.input_texts if p.strip()).strip()
                    sub_id = self.offer_env.submission_id
                    snapshot_subs = {
                        str(rec.get("submission_id")).strip()
                        for rec in self._task_store.tasks.values()
                        if rec.get("submission_id")
                        and rec.get("state") == "done"
                        and str(rec.get("reason") or "completed") == "completed"
                    }
                    already_seen = bool(
                        sub_id and (
                            sub_id in self._seen_submission_ids
                            or sub_id in self._session_seen_submissions
                            or sub_id in snapshot_subs
                        )
                    )
                    if joined_input and already_seen:
                        self._log(f"skipping stale cold-start offer input (already seen sub={sub_id})")
                    elif joined_input and isinstance(self.planner_cfg.get("primary"), Mapping):
                        if sub_id:
                            self._session_seen_submissions.add(sub_id)
                        self._recent_bootstrap_text = (joined_input, time.monotonic())
                        call_id = f"boot_{uuid.uuid4().hex[:10]}"
                        self._log(f"dispatching cold-start offer input len={len(joined_input)} sub={sub_id or '-'}")
                        self._submit_steering_action(
                            source="typed",
                            call_id=call_id,
                            instruction=joined_input,
                            task_id="",
                            submission_id=sub_id,
                            origin_event_id="",
                        )
                    else:
                        orphan_tid = self._task_store.active_task_id()
                        if orphan_tid is not None:
                            self._finish_store_task(orphan_tid, reason="session_reconnected")
                if self._latest_video_frame is None:
                    self._send_rtcp_pli()

        @ds_dc.on("message")
        def _on_ds_message(msg: Any) -> None:
            text = msg.decode("utf-8", errors="replace") if isinstance(msg, (bytes, bytearray)) else str(msg)
            try:
                parsed = json.loads(text)
            except Exception:
                parsed = None
            if isinstance(parsed, Mapping):
                ev_type = str(parsed.get("type") or "").strip()
                is_input_nack = ev_type == "computer.input.nack" or (
                    ev_type == "computer.command.results" and isinstance(parsed.get("nack"), Mapping)
                )
                seen_ntp = self._observe_client_ntp(
                    parsed,
                    is_user_input=(ev_type == "input.text.append"),
                    update_clock_offset=(ev_type != "telemetry.report"),
                )
                if isinstance(parsed.get("held_modifiers"), list):
                    self._last_held_modifiers = [str(m) for m in parsed["held_modifiers"] if isinstance(m, str)]
                if is_input_nack:
                    self.mark_nack_fence(reason=ev_type, payload=parsed)
                    if self._in_flight_begins:
                        self._abort_in_flight(send_stop=False)
                if ev_type == "telemetry.report":
                    tel_ntp = extract_telemetry_report_ntp_ms(parsed)
                    if tel_ntp is not None and tel_ntp > self._latest_telemetry_ntp_ms:
                        self._latest_telemetry_ntp_ms = tel_ntp
                    if self._telemetry_reports_logged < 8:
                        self._telemetry_reports_logged += 1
                        self._log(
                            f"telemetry.report #{self._telemetry_reports_logged} ntp={seen_ntp} "
                            f"tel_ntp={tel_ntp} {summarize_telemetry_report(parsed)}"
                        )
                    return
                if ev_type == "computer.inspect.started":
                    self._log(f"received computer.inspect.started event_id={parsed.get('event_id') or '-'}")
                    self._send_rtcp_pli()
                    return
                if ev_type == "memory.updated":
                    ack_upd_id = str(parsed.get("update_id") or "")
                    ack_rev = parsed.get("revision")
                    status_ack = self._task_store.handle_ack(
                        update_id=ack_upd_id,
                        revision=ack_rev,
                        outcome=str(parsed.get("outcome") or ""),
                    )
                    if self._pending_memory_update_id and (
                        (ack_upd_id and ack_upd_id == self._pending_memory_update_id)
                        or (
                            isinstance(ack_rev, int)
                            and not isinstance(ack_rev, bool)
                            and ack_rev >= self._task_store.revision
                        )
                        or status_ack == "conflict"
                    ):
                        self._pending_memory_update_id = ""
                        ev_ack = self._pending_memory_ack_event
                        self._pending_memory_ack_event = None
                        if ev_ack is not None:
                            ev_ack.set()
                    self._log(
                        f"memory.updated ack status={status_ack} rev={ack_rev} "
                        f"outcome={parsed.get('outcome') or '-'} upd={ack_upd_id or '-'}"
                    )
                    return
                if ev_type in ("error", "client.error"):
                    err_code = str(parsed.get("code") or "client_error")
                    err_cid = str(parsed.get("command_id") or "")
                    err_msg = redact_text(str(parsed.get("message") or ""), extra_secrets=self._secrets)[:200]
                    detail = f"{err_code} ({err_cid}): {err_msg}" if err_cid and err_msg else (f"{err_code}: {err_msg}" if err_msg else err_code)
                    if len(self._peer_errors) < 8 and detail not in self._peer_errors:
                        self._peer_errors.append(detail)
                    if err_code in ("task_state_conflict", "state_resync_required"):
                        self._task_store.needs_resync = True
                        self._task_store.last_conflict_outcome = err_code
                    self._log(f"Skydive client PeerError: {detail} ntp={seen_ntp}")
                    return
                if ev_type == "session.close":
                    self._log(f"Skydive client sent session.close event_id={parsed.get('event_id') or '-'}")
                    self._send_to_skydive({"type": "session.closed", "reason": "client_closed"})
                    if not self.closed:
                        asyncio.create_task(self.close())
                    return
                if ev_type in ("computer.command.results", "computer.input.nack"):
                    self._handle_command_results(parsed)
                    return
                if ev_type == "input.text.append":
                    raw_txt = str(parsed.get("text") or "").strip()
                    client_event_id = parsed.get("event_id")
                    submission_id = parsed.get("submission_id")
                    sub_str = str(submission_id).strip() if submission_id is not None else ""
                    task_id = str(parsed.get("task_id") or "").strip()
                    src = str(parsed.get("source") or "typed").strip()
                    if client_event_id is not None:
                        accepted: dict[str, Any] = {
                            "type": "input.accepted",
                            "delivery": "inference_transport",
                            "client_event_id": str(client_event_id),
                        }
                        if submission_id is not None:
                            accepted["submission_id"] = str(submission_id)
                        self._send_to_skydive(accepted)
                    if not raw_txt:
                        return
                    if sub_str and (sub_str in self._session_seen_submissions or sub_str in self._seen_submission_ids):
                        self._log(f"deduplicated input.text.append matching seen sub={sub_str}")
                        return
                    if self._recent_bootstrap_text is not None:
                        b_txt, b_ts = self._recent_bootstrap_text
                        self._recent_bootstrap_text = None
                        if raw_txt == b_txt and (time.monotonic() - b_ts) < 5.0:
                            self._log("deduplicated input.text.append matching cold-start offer input")
                            return
                    if sub_str:
                        self._session_seen_submissions.add(sub_str)
                    self._mark_post_accept_fence()
                    self._input_revision += 1
                    self._log(
                        f"received input.text.append src={src} sub={submission_id or '-'} "
                        f"task={task_id or '-'} keys={sorted(parsed.keys())} len={len(raw_txt)}"
                    )
                    if self._response_in_flight:
                        self._response_in_flight = False
                        self._send_to_upstream({"type": "response.cancel"})
                        self._log("cancelled in-flight upstream response before direct input.text.append")
                    self._bailian_call_id = ""
                    self._tool_call_response_done = False
                    # Direct path: bypass Bailian tool-call round-trip when primary planner is configured!
                    if isinstance(self.planner_cfg.get("primary"), Mapping):
                        call_id = f"typed_{uuid.uuid4().hex[:10]}"
                        self._submit_steering_action(
                            source="typed",
                            call_id=call_id,
                            instruction=raw_txt,
                            task_id=task_id,
                            submission_id=sub_str,
                            origin_event_id=str(client_event_id or ""),
                        )
                        return
            replies, upstream_evs, clear_audio = translate_skydive_client_event(text)
            if clear_audio:
                self.downstream_audio.clear()
                self._abort_in_flight(send_stop=False)
                if self._response_in_flight:
                    self._response_in_flight = False
                    self._send_to_upstream({"type": "response.cancel"})
                    self._log("audio_clear received from Skydive; flushed outbound audio queue and sent response.cancel")
                else:
                    self._log("audio_clear received from Skydive; flushed outbound audio queue (no active response)")
            for rep in replies:
                self._send_to_skydive(rep)
            for uev in upstream_evs:
                self._send_to_upstream(uev)

        @ds_dc.on("close")
        def _on_ds_close() -> None:
            self._log("downstream DataChannel closed")
            if not self.closed:
                asyncio.create_task(self.close())

        @ds_pc.on("connectionstatechange")
        def _on_ds_state() -> None:
            st = ds_pc.connectionState
            self._log(f"downstream pc state={st}")
            if st in ("failed", "closed") and not self.closed:
                asyncio.create_task(self.close())

        @ds_pc.on("track")
        def _on_ds_track(track: Any) -> None:
            self._log(f"downstream incoming track: kind={track.kind}")
            if track.kind == "audio":
                self._tasks.append(asyncio.create_task(self._pump_downstream_audio(track, AudioResampler)))
            elif track.kind == "video":
                self._tasks.append(asyncio.create_task(self._capture_downstream_video(track)))

        remote_offer = RTCSessionDescription(sdp=self.offer_env.offer_sdp, type="offer")
        await ds_pc.setRemoteDescription(remote_offer)
        # aiortc 1.17 omits abs-capture-time from HEADER_EXTENSIONS; negotiate it on this
        # session's video transceiver so Skydive.app emits exact Q32.32 capture NTP stamps.
        abs_ext_id = extract_offer_video_extmap_id(self.offer_env.offer_sdp, ABS_CAPTURE_TIME_URI)
        self._video_abs_capture_ext_id = abs_ext_id
        if abs_ext_id is not None:
            from aiortc.rtcrtpparameters import RTCRtpHeaderExtensionParameters  # type: ignore[import-not-found]
            for tr in ds_pc.getTransceivers():
                if getattr(tr, "kind", "") == "video":
                    exts = list(getattr(tr, "_headerExtensions", []) or [])
                    if not any(getattr(e, "uri", "").lower() == ABS_CAPTURE_TIME_URI for e in exts):
                        exts.append(RTCRtpHeaderExtensionParameters(id=abs_ext_id, uri=ABS_CAPTURE_TIME_URI))
                        tr._headerExtensions = exts
        if self.offer_env.raw_has_audio:
            ds_pc.addTrack(self.downstream_audio)
        answer = await ds_pc.createAnswer()
        await ds_pc.setLocalDescription(answer)
        answer_sdp = preserve_offer_video_sdp_params(
            self.offer_env.offer_sdp,
            preserve_offer_opus_fmtp(
                self.offer_env.offer_sdp,
                _ensure_loopback_candidate(ds_pc.localDescription.sdp),
            ),
        )
        self._install_downstream_video_rtp_hooks(ds_pc, answer_sdp=answer_sdp)
        self._log(
            f"downstream answer ready bytes={len(answer_sdp)} "
            f"candidates={answer_sdp.count('a=candidate:')} "
            f"audio={_sdp_has_active_media(answer_sdp, 'audio')} "
            f"video={_sdp_has_active_media(answer_sdp, 'video')} "
            f"dc={_sdp_has_active_media(answer_sdp, 'application')} "
            f"abs_ext_id={abs_ext_id}"
        )
        self._log(f"downstream answer audio sdp: {summarize_audio_answer_sdp(answer_sdp)}")
        self._log(f"downstream answer video sdp: {summarize_video_answer_sdp(answer_sdp)}")
        return 201, answer_sdp, "application/sdp"

    def _install_downstream_video_rtp_hooks(self, ds_pc: Any, *, answer_sdp: str = "") -> None:
        """Hook this session's video RTP/RTCP handlers to capture exact sender NTP timestamps."""
        abs_ext_id = self._video_abs_capture_ext_id
        # aiortc 1.17 RTCRtpReceiver has no getParameters(); parse negotiated PTs straight from SDP.
        ans_all, ans_h264 = extract_sdp_video_payload_types(answer_sdp)
        off_all, off_h264 = extract_sdp_video_payload_types(self.offer_env.offer_sdp)
        self._video_pts = ans_all or off_all
        self._video_h264_pts = ans_h264 or off_h264
        hooked_rtcp = False
        hooked_rtp = False
        for tr in ds_pc.getTransceivers():
            if getattr(tr, "kind", "") != "video":
                continue
            receiver = getattr(tr, "receiver", None)
            if receiver is None:
                continue
            self._video_receiver = receiver
            if not getattr(receiver, "_skydiving_rtcp_hooked", False):
                orig_rtcp = getattr(receiver, "_handle_rtcp_packet", None)
                if callable(orig_rtcp):
                    receiver._skydiving_rtcp_hooked = True
                    hooked_rtcp = True

                    async def _wrapped_rtcp(pkt: Any, _orig: Any = orig_rtcp) -> Any:
                        if not self._rtcp_sr_logged and hasattr(pkt, "sender_info"):
                            si = pkt.sender_info
                            ntp_raw = getattr(si, "ntp_timestamp", None)
                            rtp_ts = getattr(si, "rtp_timestamp", None)
                            if isinstance(ntp_raw, int) and ntp_raw > 0:
                                self._rtcp_sr_logged = True
                                sr_ms = ntp_q32_32_to_ms(ntp_raw)
                                self._log(
                                    f"first video RTCP SR ntp_raw={ntp_raw:#x} sr_ntp_ms={sr_ms} "
                                    f"rtp_ts={rtp_ts} sei_pkts={self._sei_packets} abs_pkts={self._abs_capture_packets}"
                                )
                        return await _orig(pkt)

                    receiver._handle_rtcp_packet = _wrapped_rtcp
            transport = getattr(receiver, "transport", None)
            if transport is None or getattr(transport, "_skydiving_rtp_hooked", False):
                continue
            self._video_transport = transport
            orig_rtp = getattr(transport, "_handle_rtp_data", None)
            if not callable(orig_rtp):
                continue
            transport._skydiving_rtp_hooked = True
            hooked_rtp = True

            async def _wrapped_rtp(data: bytes, arrival_time_ms: int, _orig: Any = orig_rtp, _ext_id: int | None = abs_ext_id) -> Any:
                try:
                    parsed_rtp = extract_rtp_payload(data)
                    if parsed_rtp is not None:
                        pt, ssrc, seq, payload = parsed_rtp
                        is_video = (ssrc in self._video_ssrcs) if self._video_ssrcs else (pt in self._video_pts)
                        if is_video or (pt in self._video_pts):
                            if not self._video_rtp_logged:
                                self._video_rtp_logged = True
                                if ssrc > 0:
                                    self._remote_video_ssrc = ssrc
                                    self._video_ssrcs.add(ssrc)
                                self._log(
                                    f"first video RTP pkt pt={pt} ssrc={ssrc} seq={seq} "
                                    f"len={len(payload)} nal_type={payload[0] & 0x1F}"
                                )
                            if _ext_id is not None and (data[0] & 0x10):
                                cap_ntp = parse_rtp_abs_capture_ntp_ms(data, _ext_id)
                                if cap_ntp is not None:
                                    if self._abs_capture_packets == 0:
                                        delta_local = self._current_ntp_ms() - cap_ntp
                                        self._log(
                                            f"first video abs-capture-time ext_id={_ext_id} ntp_ms={cap_ntp} "
                                            f"delta_local_ms={delta_local} pt={pt} ssrc={ssrc}"
                                        )
                                    self._abs_capture_packets += 1
                                    if cap_ntp >= self._latest_abs_capture_ntp_ms:
                                        self._latest_abs_capture_ntp_ms = cap_ntp
                        if pt in self._video_h264_pts:
                            for sei_nal in self._sei_depacketizer.feed_payload(payload, seq=seq, ssrc=ssrc):
                                meta = parse_h264_sei_nal(sei_nal)
                                if meta is None:
                                    continue
                                if meta.view_id is not None:
                                    self._latest_sei_view = (meta.view_id, meta.cursor_present, meta.cursor_x, meta.cursor_y)
                                if meta.capture_ntp_ms is not None:
                                    if self._sei_packets == 0:
                                        delta_local = self._current_ntp_ms() - meta.capture_ntp_ms
                                        cursor_info = (
                                            f"({meta.cursor_x},{meta.cursor_y})"
                                            if meta.cursor_present
                                            else "none"
                                        )
                                        self._log(
                                            f"first video STIME SEI capture_ntp_ms={meta.capture_ntp_ms} "
                                            f"delta_local_ms={delta_local} cursor={cursor_info} pt={pt} ssrc={ssrc}"
                                        )
                                    self._sei_packets += 1
                                    if meta.capture_ntp_ms >= self._latest_sei_capture_ntp_ms:
                                        self._latest_sei_capture_ntp_ms = meta.capture_ntp_ms
                except Exception as exc:
                    if not self._rtp_hook_err_logged:
                        self._rtp_hook_err_logged = True
                        self._log(f"video RTP SEI hook error: {type(exc).__name__}: {exc}")
                return await _orig(data, arrival_time_ms)

            transport._handle_rtp_data = _wrapped_rtp
        self._log(
            f"video RTP hooks installed: rtcp={hooked_rtcp} rtp={hooked_rtp} "
            f"video_pts={sorted(self._video_pts)} h264_pts={sorted(self._video_h264_pts)} abs_ext_id={abs_ext_id}"
        )

    async def _start_webrtc_upstream(
        self,
        RTCPeerConnectionCls: Any,
        RTCConfigurationCls: Any,
        RTCSessionDescriptionCls: Any,
        AudioResamplerCls: Any,
    ) -> tuple[bool, int, str, str]:
        up_pc = RTCPeerConnectionCls(RTCConfigurationCls(iceServers=[]))
        self.upstream_pc = up_pc

        def _attach_upstream_dc(ch: Any, origin: str) -> None:
            label = getattr(ch, "label", "")
            ch_id = getattr(ch, "id", None)
            self._log(f"upstream DataChannel attached ({origin}): label={label!r} id={ch_id} state={ch.readyState}")

            def _mark_active() -> None:
                if not self._upstream_dc_locked and (self.upstream_dc is None or label in ("oai-events", "txt")):
                    self.upstream_dc = ch
                    self._flush_pending_upstream()

            @ch.on("open")
            def _on_up_open() -> None:
                self._log(f"upstream DataChannel OPEN ({origin}): label={label!r} id={ch.id}")
                _mark_active()

            @ch.on("message")
            def _on_up_msg(msg: Any) -> None:
                text = msg.decode("utf-8", errors="replace") if isinstance(msg, (bytes, bytearray)) else str(msg)
                try:
                    obj = json.loads(text)
                except Exception:
                    return
                if not isinstance(obj, dict):
                    return
                ev_type = str(obj.get("type") or "")
                if ev_type == "session.created":
                    self.upstream_dc = ch
                    self._upstream_dc_locked = True
                    self.upstream_ready = True
                    self.upstream_audio.gated = False
                    sess_obj = obj.get("session") if isinstance(obj.get("session"), Mapping) else {}
                    self._log(
                        f"upstream event: session.created on label={label!r} "
                        f"modalities={sess_obj.get('modalities')} voice={sess_obj.get('voice')}"
                    )
                    self._flush_pending_upstream()
                    self._send_to_upstream(
                        build_skydive_session_update(
                            session_context=self.offer_env.session_context,
                            include_tools=bool(self.planner_cfg),
                        )
                    )
                elif ev_type == "session.updated":
                    sess_obj = obj.get("session") if isinstance(obj.get("session"), Mapping) else {}
                    tools_n = len(sess_obj.get("tools") or []) if isinstance(sess_obj.get("tools"), list) else 0
                    self._log(
                        f"upstream event: session.updated modalities={sess_obj.get('modalities')} "
                        f"voice={sess_obj.get('voice')} tools={tools_n}"
                    )
                elif ev_type in ("error", "session.closed", "response.created", "response.done"):
                    if ev_type == "response.created":
                        if self._bailian_call_id and self._tool_call_response_done:
                            self._log(
                                f"bailian tool call_id={self._bailian_call_id} superseded by new response "
                                "(action execution continues)"
                            )
                            self._bailian_call_id = ""
                            self._tool_call_response_done = False
                        self._response_in_flight = True
                    elif ev_type == "response.done":
                        self._response_in_flight = False
                        if self._bailian_call_id:
                            self._tool_call_response_done = True
                    elif ev_type in ("error", "session.closed"):
                        self._response_in_flight = False
                    if ev_type == "error":
                        err_obj = obj.get("error") if isinstance(obj.get("error"), Mapping) else {}
                        self._log(
                            f"upstream event: error code={err_obj.get('code')} "
                            f"msg={redact_text(str(err_obj.get('message') or ''), extra_secrets=self._secrets)[:180]}"
                        )
                    else:
                        self._log(f"upstream event: {ev_type}")
                elif ev_type in (
                    "response.audio_transcript.done",
                    "response.output_audio_transcript.done",
                    "response.text.done",
                    "response.output_text.done",
                ):
                    tr = str(obj.get("transcript") or obj.get("text") or "").strip()
                    if tr:
                        self._log(f"upstream transcript: {tr[:120]}")
                elif ev_type == "response.function_call_arguments.done":
                    call_id = str(obj.get("call_id") or "").strip()
                    fn_name = str(obj.get("name") or "").strip()
                    args_str = str(obj.get("arguments") or "{}")
                    self._log(f"upstream tool call: name={fn_name} call_id={call_id}")
                    if call_id and fn_name == "computer_action":
                        self._bailian_call_id = call_id
                        self._tool_call_response_done = False
                        self._submit_steering_action(
                            source="bailian",
                            call_id=call_id,
                            instruction=self._parse_action_instruction(args_str),
                            task_id="",
                        )
                elif not self._upstream_dc_locked and self.upstream_dc is None:
                    self.upstream_dc = ch

                sk_evs, clear_audio = translate_upstream_event(obj, self.state)
                if clear_audio:
                    self.downstream_audio.clear()
                self._forward_translated_events(ev_type, sk_evs)

            @ch.on("close")
            def _on_up_close() -> None:
                self._log(f"upstream DataChannel closed ({origin}): label={label!r}")

            if getattr(ch, "readyState", "") == "open":
                _mark_active()

        # Create standard oai-events DC (OpenAI Realtime) AND accept server-initiated DC (Bailian opens label='txt', id=1).
        local_dc = up_pc.createDataChannel("oai-events")
        _attach_upstream_dc(local_dc, "local")

        @up_pc.on("datachannel")
        def _on_remote_dc(ch: Any) -> None:
            _attach_upstream_dc(ch, "remote")

        @up_pc.on("connectionstatechange")
        def _on_up_state() -> None:
            self._log(f"upstream pc state={up_pc.connectionState}")

        @up_pc.on("track")
        def _on_up_track(track: Any) -> None:
            self._log(f"upstream incoming track: kind={track.kind}")
            if track.kind == "audio":
                self._tasks.append(asyncio.create_task(self._pump_upstream_audio(track, AudioResamplerCls)))

        up_pc.addTrack(self.upstream_audio)
        offer = await up_pc.createOffer()
        await up_pc.setLocalDescription(offer)
        sdp_offer = normalize_sdp(up_pc.localDescription.sdp)

        hdrs = {
            "Content-Type": "application/sdp",
            "Accept": "application/sdp, application/json",
        }
        if self.upstream_dialect == "openai_webrtc":
            hdrs["OpenAI-Beta"] = "realtime=v1"
        if self.upstream_token:
            hdrs["Authorization"] = f"Bearer {self.upstream_token}"

        def _post_offer() -> tuple[int, str, bytes]:
            req = urllib.request.Request(
                self.upstream_endpoint,
                data=sdp_offer.encode("utf-8"),
                headers=hdrs,
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    return int(resp.status), resp.headers.get("Content-Type", "application/sdp"), resp.read()
            except urllib.error.HTTPError as exc:
                err_b = exc.read() if exc.fp else str(exc).encode("utf-8")
                return int(exc.code), (exc.headers.get("Content-Type", "application/json") if exc.headers else "application/json"), err_b

        try:
            st, ct, resp_body = await asyncio.to_thread(_post_offer)
        except Exception as exc:
            msg = redact_text(str(exc), extra_secrets=self._secrets)
            self._log(f"upstream signaling error: {msg}")
            payload = json.dumps({"error": {"code": "realtime_upstream_unreachable", "message": msg}}).encode("utf-8")
            return False, 502, payload.decode("utf-8"), "application/json"

        if st >= 400:
            safe_err = redact_text(resp_body.decode("utf-8", errors="replace"), extra_secrets=self._secrets)
            self._log(f"upstream signaling rejected HTTP {st}: {safe_err[:240]}")
            return False, st, safe_err, ct or "application/json"

        ans_sdp = ""
        text_body = resp_body.decode("utf-8", errors="replace")
        if text_body.lstrip().startswith("v=0") or "application/sdp" in (ct or "").lower():
            ans_sdp = normalize_sdp(text_body)
        else:
            try:
                parsed = json.loads(text_body)
                if isinstance(parsed, dict):
                    cand = parsed.get("sdp") or (parsed.get("transport", {}) if isinstance(parsed.get("transport"), dict) else {}).get("sdp")
                    if isinstance(cand, str) and cand.lstrip().startswith("v=0"):
                        ans_sdp = normalize_sdp(cand)
            except Exception:
                pass

        if not ans_sdp:
            payload = json.dumps({"error": {"code": "invalid_upstream_sdp", "message": "Upstream did not return a valid SDP answer."}})
            return False, 502, payload, "application/json"

        self._log(f"upstream signaling OK HTTP {st} ans_bytes={len(ans_sdp)} candidates={ans_sdp.count('a=candidate:')}")
        # Complete remote description asynchronously so Skydive gets its SDP answer quickly.
        async def _finish_upstream() -> None:
            try:
                await up_pc.setRemoteDescription(RTCSessionDescriptionCls(sdp=ans_sdp, type="answer"))
            except Exception as exc:
                self._log(f"upstream setRemoteDescription failed: {exc}")
                self._send_to_skydive({
                    "type": "error",
                    "error": {"code": "upstream_webrtc_error", "message": str(exc)[:300]},
                })

        self._tasks.append(asyncio.create_task(_finish_upstream()))
        return True, st, "", ""

    async def _start_ws_upstream(self, AudioFrameCls: Any, AudioResamplerCls: Any) -> tuple[bool, int, str, str]:
        try:
            import websockets  # type: ignore[import-not-found]
        except ImportError:
            payload = json.dumps({
                "error": {
                    "code": "websockets_not_installed",
                    "message": "Run `skydiving bridge-setup` to install websockets for WS/Gemini Live bridging.",
                }
            })
            return False, 501, payload, "application/json"

        ep_host = (urllib.parse.urlsplit(self.upstream_endpoint).hostname or "").lower()
        is_gemini = ep_host == "generativelanguage.googleapis.com"
        extra_headers: dict[str, str] = {}
        if self.upstream_token:
            if is_gemini:
                extra_headers["x-goog-api-key"] = self.upstream_token
            else:
                extra_headers["Authorization"] = f"Bearer {self.upstream_token}"
                extra_headers["OpenAI-Beta"] = "realtime=v1"

        try:
            ws = await asyncio.wait_for(
                websockets.connect(self.upstream_endpoint, additional_headers=extra_headers, open_timeout=10),
                timeout=12.0,
            )
        except Exception as exc:
            msg = redact_text(str(exc), extra_secrets=self._secrets)
            resp_obj = getattr(exc, "response", None)
            err_status = getattr(resp_obj, "status_code", None) or getattr(exc, "status_code", None)
            status_code = int(err_status) if isinstance(err_status, int) and 400 <= err_status <= 599 else 502
            self._log(f"upstream WS connect failed (HTTP {status_code}): {msg}")
            payload = json.dumps({"error": {"code": "upstream_ws_failed", "message": msg}})
            return False, status_code, payload, "application/json"

        self.upstream_ws = ws
        if is_gemini:
            model_name = self.upstream_model or "models/gemini-live-1"
            if not model_name.startswith("models/"):
                model_name = f"models/{model_name}"
            setup_msg = {"setup": {"model": model_name, "generationConfig": {"responseModalities": ["AUDIO"]}}}
            await ws.send(json.dumps(setup_msg))
        self.upstream_ready = True
        self.upstream_audio.gated = False
        self._tasks.append(asyncio.create_task(self._pump_ws_upstream(ws, is_gemini, AudioFrameCls, AudioResamplerCls)))
        self._log(f"upstream WS connected (gemini={is_gemini})")
        return True, 200, "", ""

    async def _pump_ws_upstream(self, ws: Any, is_gemini: bool, AudioFrameCls: Any, AudioResamplerCls: Any) -> None:
        resampler = AudioResamplerCls(format="s16", layout="stereo", rate=TARGET_SAMPLE_RATE)
        try:
            async for raw in ws:
                if self.closed:
                    break
                try:
                    obj = json.loads(raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else raw)
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue
                if is_gemini:
                    sc = obj.get("serverContent")
                    if isinstance(sc, dict):
                        if sc.get("interrupted"):
                            self.downstream_audio.clear()
                            self._send_to_skydive({"type": "audio_clear"})
                        mt = sc.get("modelTurn")
                        if isinstance(mt, dict):
                            for part in mt.get("parts") or []:
                                if not isinstance(part, dict):
                                    continue
                                inl = part.get("inlineData")
                                if isinstance(inl, dict) and str(inl.get("mimeType") or "").startswith("audio/pcm"):
                                    pcm = base64.b64decode(inl.get("data") or "")
                                    for f in _pcm16_bytes_to_frames(
                                        pcm,
                                        sample_rate=GEMINI_OUTPUT_SAMPLE_RATE,
                                        channels=1,
                                        AudioFrameCls=AudioFrameCls,
                                        resampler=resampler,
                                    ):
                                        self.downstream_audio.push_frame(f)
                else:
                    ev_type = str(obj.get("type") or "")
                    if ev_type == "response.created":
                        if self._bailian_call_id and self._tool_call_response_done:
                            self._bailian_call_id = ""
                            self._tool_call_response_done = False
                        self._response_in_flight = True
                    elif ev_type == "response.done":
                        self._response_in_flight = False
                        if self._bailian_call_id:
                            self._tool_call_response_done = True
                    elif ev_type in ("error", "session.closed"):
                        self._response_in_flight = False
                    if ev_type in ("response.audio.delta", "response.output_audio.delta"):
                        b64 = obj.get("delta") or ""
                        if isinstance(b64, str) and b64:
                            pcm = base64.b64decode(b64)
                            for f in _pcm16_bytes_to_frames(
                                pcm,
                                sample_rate=GEMINI_OUTPUT_SAMPLE_RATE,
                                channels=1,
                                AudioFrameCls=AudioFrameCls,
                                resampler=resampler,
                            ):
                                self.downstream_audio.push_frame(f)
                    elif ev_type == "response.function_call_arguments.done":
                        call_id = str(obj.get("call_id") or "").strip()
                        fn_name = str(obj.get("name") or "").strip()
                        args_str = str(obj.get("arguments") or "{}")
                        if call_id and fn_name == "computer_action":
                            self._bailian_call_id = call_id
                            self._tool_call_response_done = False
                            self._submit_steering_action(
                                source="bailian",
                                call_id=call_id,
                                instruction=self._parse_action_instruction(args_str),
                                task_id="",
                            )
                        sk_evs, clear_audio = translate_upstream_event(obj, self.state)
                        if clear_audio:
                            self.downstream_audio.clear()
                        self._forward_translated_events(ev_type, sk_evs)
                    else:
                        sk_evs, clear_audio = translate_upstream_event(obj, self.state)
                        if clear_audio:
                            self.downstream_audio.clear()
                        self._forward_translated_events(ev_type, sk_evs)
        except Exception as exc:
            if not self.closed:
                self._log(f"upstream WS pump ended: {type(exc).__name__}: {exc}")

    async def _pump_upstream_audio(self, track: Any, AudioResamplerCls: Any) -> None:
        resampler = AudioResamplerCls(format="s16", layout="stereo", rate=TARGET_SAMPLE_RATE)
        first = True
        try:
            while not self.closed:
                frame = await track.recv()
                if first:
                    first = False
                    self._log(
                        f"upstream audio streaming: sr={frame.sample_rate} "
                        f"layout={getattr(frame.layout, 'name', '?')} samples={frame.samples}"
                    )
                for out_frame in _resample_to_pcm_frame(frame, resampler):
                    self.downstream_audio.push_frame(out_frame)
        except Exception:
            pass

    async def _pump_downstream_audio(self, track: Any, AudioResamplerCls: Any) -> None:
        ws_mode = self.upstream_ws is not None
        is_gemini = ws_mode and "generativelanguage.googleapis.com" in self.upstream_endpoint.lower()
        target_sr = GEMINI_INPUT_SAMPLE_RATE if is_gemini else (GEMINI_OUTPUT_SAMPLE_RATE if ws_mode else TARGET_SAMPLE_RATE)
        target_layout = "mono" if ws_mode else "stereo"
        resampler = AudioResamplerCls(format="s16", layout=target_layout, rate=target_sr)
        first = True
        try:
            while not self.closed:
                frame = await track.recv()
                if first:
                    first = False
                    self._log(
                        f"downstream mic audio received: sr={frame.sample_rate} "
                        f"layout={getattr(frame.layout, 'name', '?')} samples={frame.samples}"
                    )
                if not self.upstream_ready:
                    if self.local_text_only and not self._local_mic_notice_sent:
                        try:
                            raw_mic = extract_packed_pcm16_bytes(frame)
                            rms = pcm16_rms(raw_mic) if raw_mic else 0.0
                        except Exception:
                            rms = 0.0
                        if rms >= LOCAL_TEXT_ONLY_MIC_RMS_THRESHOLD:
                            self._local_mic_active_frames += 1
                            if self._local_mic_active_frames >= LOCAL_TEXT_ONLY_MIC_MIN_FRAMES:
                                self._local_mic_notice_sent = True
                                mic_notice = _local_text_only_mic_notice(
                                    self._local_text_only_status, self._local_text_only_detail
                                )
                                self._set_status_label(
                                    "assistant_status",
                                    mic_notice,
                                    auto_clear_after=LOCAL_TEXT_ONLY_MIC_NOTICE_CLEAR_S,
                                )
                                self._log(
                                    f"local_text_only mic speech detected (rms={rms:.0f}, "
                                    f"frames={self._local_mic_active_frames}); notified user once"
                                )
                        elif self._local_mic_active_frames > 0:
                            self._local_mic_active_frames -= 1
                    continue
                if ws_mode:
                    if self._action_running:
                        continue
                    frames = resampler.resample(frame) or []
                    for out_frame in frames:
                        try:
                            pcm = extract_packed_pcm16_bytes(out_frame)
                        except Exception:
                            continue
                        if not pcm:
                            continue
                        b64 = base64.b64encode(pcm).decode("ascii")
                        if is_gemini:
                            msg = {"realtimeInput": {"mediaChunks": [{"mimeType": "audio/pcm;rate=16000", "data": b64}]}}
                        else:
                            msg = {"type": "input_audio_buffer.append", "audio": b64}
                        try:
                            await self.upstream_ws.send(json.dumps(msg))
                        except Exception:
                            return
                else:
                    for out_frame in _resample_to_pcm_frame(frame, resampler):
                        self.upstream_audio.push_frame(out_frame)
        except Exception:
            pass

    def _handle_command_results(self, obj: Mapping[str, Any]) -> None:
        if isinstance(obj.get("held_modifiers"), list):
            self._last_held_modifiers = [str(m) for m in obj["held_modifiers"] if isinstance(m, str)]
        results = parse_skydive_command_results(obj)
        if not results:
            # Ambient user-input nack heartbeat from Skydive.app: count silently, never resolve pending waiters.
            self._ambient_nacks += 1
            return
        saw_interrupted = False
        for entry in results:
            cid = str(entry.get("command_id") or "")
            if str(entry.get("status") or "").lower() == "interrupted":
                saw_interrupted = True
            self.results_received += 1
            if cid:
                fut = self._pending_cmd_results.pop(cid, None)
                if fut is not None and not fut.done():
                    fut.set_result(entry)
        if saw_interrupted:
            self.mark_nack_fence(reason="command_interrupted")
            self._abort_in_flight(send_stop=False)
        ok_count = sum(1 for r in results if r.get("ok"))
        statuses = [str(r.get("status") or ("ok" if r.get("ok") else "failed")) for r in results]
        first_sample = results[0] if results else {}
        if ok_count < len(results):
            first_sample = next((r for r in results if not r.get("ok")), first_sample)
        sample_json = redact_text(json.dumps(first_sample, ensure_ascii=False)[:220], extra_secrets=self._secrets)
        self._log(
            f"command results received: keys={sorted(obj.keys())} count={len(results)} "
            f"ok={ok_count} statuses={statuses} sample={sample_json}"
        )

    def _emit_memory_updates(self, events: list[dict[str, Any]]) -> None:
        for ev in events:
            self._send_to_skydive(ev)
        if events and self._task_store.last_update_id:
            self._pending_memory_update_id = self._task_store.last_update_id
            self._pending_memory_update_sent_at = time.monotonic()
            self._pending_memory_ack_event = None

    async def _await_pending_memory_ack(self, timeout_s: float = MEMORY_ACK_WAIT_TIMEOUT_S) -> None:
        if (
            not self._pending_memory_update_id
            or self.closed
            or self.offer_env.shape != "skydive_envelope"
            or self.downstream_dc is None
            or getattr(self.downstream_dc, "readyState", "") != "open"
        ):
            return
        elapsed = time.monotonic() - self._pending_memory_update_sent_at
        remaining = float(timeout_s) - elapsed
        if remaining <= 0.0:
            self._pending_memory_update_id = ""
            self._pending_memory_ack_event = None
            return
        ev = asyncio.Event()
        self._pending_memory_ack_event = ev
        try:
            await asyncio.wait_for(ev.wait(), timeout=remaining)
        except asyncio.TimeoutError:
            self._log(
                f"memory.update ack wait timed out after {timeout_s:.2f}s "
                f"(upd={self._pending_memory_update_id}, rev={self._task_store.revision}); proceeding"
            )
            self._pending_memory_update_id = ""
            self._pending_memory_ack_event = None

    def _start_store_task(
        self,
        *,
        source: str,
        instruction: str,
        explicit_task_id: str = "",
        submission_id: str = "",
        origin_event_id: str = "",
        old_reason: str = "preempted",
    ) -> int | None:
        if self.offer_env.shape != "skydive_envelope" or self._task_store.needs_resync:
            return None
        tid_override: int | None = None
        tid_s = str(explicit_task_id or "").strip()
        if tid_s and tid_s.isascii() and tid_s.isdigit():
            val = int(tid_s)
            if val > 0:
                tid_override = val
        task_source = "spoken_summary" if source == "bailian" else "typed"
        title = derive_task_title(instruction)
        active_old_id = self._task_store.active_task_id()
        if active_old_id is not None and active_old_id != tid_override:
            tid, new_rev, events = self._task_store.transition_task(
                active_old_id,
                title=title,
                request=instruction,
                source=task_source,
                submission_id=submission_id or None,
                origin_event_id=origin_event_id or None,
                task_id=tid_override,
                old_reason=old_reason or "preempted",
            )
            self._emit_memory_updates(events)
            self._log(
                f"memory.update task transitioned old_id={active_old_id} -> new_id={tid} "
                f"rev={new_rev} src={task_source} old_reason={old_reason or 'preempted'} events={len(events)}"
            )
            return tid
        tid, new_rev, events = self._task_store.start_task(
            title=title,
            request=instruction,
            source=task_source,
            submission_id=submission_id or None,
            origin_event_id=origin_event_id or None,
            task_id=tid_override,
        )
        self._emit_memory_updates(events)
        self._log(f"memory.update task started id={tid} rev={new_rev} src={task_source} events={len(events)}")
        return tid

    def _finish_store_task(
        self,
        task_id: int | None,
        *,
        origin_event_id: str = "",
        reason: str = "",
    ) -> None:
        if task_id is None or self.offer_env.shape != "skydive_envelope" or self._task_store.needs_resync:
            return
        res = self._task_store.finish_task(
            int(task_id),
            origin_event_id=origin_event_id or None,
            reason=reason or None,
        )
        if res is None:
            return
        new_rev, events = res
        self._emit_memory_updates(events)
        self._log(f"memory.update task finished id={task_id} rev={new_rev} reason={reason or 'done'}")

    def _send_rtcp_pli(self) -> None:
        ssrc = int(self._remote_video_ssrc or 0)
        if ssrc <= 0 or self.closed:
            return
        transport = self._video_transport
        if transport is None:
            return
        try:
            from aiortc import rtcp  # type: ignore[import-not-found]
        except Exception:
            return
        try:
            send_rtcp = getattr(transport, "_send_rtcp", None)
            if callable(send_rtcp):
                pli = rtcp.RtcpPsfbPacket(fmt=rtcp.RTCP_PSFB_PLI, ssrc=0, media_ssrc=ssrc)
                fir_payload = struct.pack("!IBxxx", ssrc, self._fir_seq & 0xFF)
                self._fir_seq = (self._fir_seq + 1) & 0xFF
                fir = rtcp.RtcpPsfbPacket(fmt=rtcp.RTCP_PSFB_FIR, ssrc=0, media_ssrc=ssrc, fci=fir_payload)
                asyncio.create_task(send_rtcp(pli))
                asyncio.create_task(send_rtcp(fir))
        except Exception as exc:
            self._log(f"RTCP PLI/FIR send skipped: {type(exc).__name__}: {exc}")

    def _request_screen_inspect(self, *, omit_ntp: bool = False) -> None:
        """Fire-and-forget screen inspection wake-up ONLY when no video frame has arrived yet."""
        self._send_rtcp_pli()
        if self.closed or self.downstream_dc is None or getattr(self.downstream_dc, "readyState", "") != "open":
            return
        self._cmd_seq += 1
        batch_seq = self._next_batch_seq
        self._next_batch_seq += 1
        cid = f"cmd_inspect_{self._cmd_seq}"
        if omit_ntp:
            capture_ntp: int | None = None
        elif self._sei_packets == 0 and self._latest_video_ntp_ms == 0:
            capture_ntp = max(
                self._resolve_capture_ntp_ms(),
                int(unix_to_ntp_ms() + NACK_FRESHNESS_LEAD_MS + 50),
            )
        else:
            capture_ntp = self._resolve_capture_ntp_ms()
        payload = build_skydive_computer_commands(
            batch_seq,
            [(cid, {"type": "computer.inspect"})],
            input_video_capture_ntp_ms=capture_ntp,
        )
        self._send_to_skydive(payload)
        self.commands_sent += 1
        ntp_label = "none" if capture_ntp is None else str(capture_ntp)
        self._log(
            f"sent fire-and-forget computer.inspect ({cid}) batch_seq={batch_seq} "
            f"ntp_ms={ntp_label} nacks={self._ambient_nacks} (waiting for first video frame)"
        )

    def _abort_in_flight(self, *, send_stop: bool = False) -> None:
        """Cancel unfinished 3-phase begin commands and release any held modifiers."""
        unfinished = sorted(self._in_flight_begins)
        self._in_flight_begins.clear()
        need_release = bool(self._last_held_modifiers or self._batch_has_hold)
        self._last_held_modifiers.clear()
        self._batch_has_hold = False
        dc = self.downstream_dc
        if dc is None or getattr(dc, "readyState", "") != "open":
            return
        if unfinished:
            batch_seq = self._next_batch_seq
            self._next_batch_seq += 1
            self._send_to_skydive(
                build_skydive_cancelled_commands(
                    batch_seq,
                    unfinished,
                    input_video_capture_ntp_ms=self._resolve_capture_ntp_ms(),
                )
            )
            self._log(f"aborted {len(unfinished)} in-flight begin command(s) batch_seq={batch_seq}")
        extra_cmds: list[tuple[str, dict[str, Any]]] = []
        if need_release:
            self._cmd_seq += 1
            extra_cmds.append((f"cmd_release_{self._cmd_seq}", {"type": "computer.release"}))
        if send_stop:
            self._cmd_seq += 1
            extra_cmds.append((f"cmd_stop_{self._cmd_seq}", {"type": "computer.stop"}))
        if extra_cmds:
            batch_seq = self._next_batch_seq
            self._next_batch_seq += 1
            self._send_to_skydive(
                build_skydive_computer_commands(
                    batch_seq,
                    extra_cmds,
                    input_video_capture_ntp_ms=self._resolve_capture_ntp_ms(),
                )
            )
            self._log(
                f"sent abort cleanup cmds={[c['type'] for _, c in extra_cmds]} batch_seq={batch_seq}"
            )

    def _parse_action_instruction(self, args_str: str) -> str:
        try:
            args_obj = json.loads(args_str) if args_str else {}
        except Exception:
            args_obj = {}
        instruction = str((args_obj if isinstance(args_obj, Mapping) else {}).get("instruction") or args_str or "").strip()
        return instruction or "查看当前屏幕内容"

    def _submit_steering_action(
        self,
        *,
        source: str,
        call_id: str,
        instruction: str,
        task_id: str = "",
        submission_id: str = "",
        origin_event_id: str = "",
    ) -> None:
        """Accept a new desktop instruction immediately, supporting mid-flight steering.

        - If idle: starts immediately.
        - If planning: cancels the stale planner call immediately and switches to the new instruction.
        - If executing commands: never drops the new instruction; queues it to run immediately after
          the current atomic batch finishes (preventing stuck modifier keys).
        """
        if self.closed:
            return
        clean_inst = (instruction or "").strip() or "查看当前屏幕内容"
        stage = self._action_stage
        if stage == "executing":
            if len(self._queued_steering) >= 5:
                self._queued_steering.pop(0)
            self._queued_steering.append((source, call_id, clean_inst, task_id, submission_id, origin_event_id))
            cancelled_waiters = 0
            for cid, fut in list(self._pending_cmd_results.items()):
                self._pending_cmd_results.pop(cid, None)
                if not fut.done():
                    cancelled_waiters += 1
                    fut.set_result({
                        "command_id": cid,
                        "ok": False,
                        "status": "cancelled",
                        "code": "preempted",
                        "message": "Preempted by newer user instruction.",
                    })
            self._abort_in_flight(send_stop=True)
            self._set_status_label("assistant_status", f"已收到新指令，正在接续：{clean_inst[:32]}")
            self._log(
                f"steering preempted execution: src={source} id={call_id} "
                f"qlen={len(self._queued_steering)} cancelled_waiters={cancelled_waiters}"
            )
            return

        # Idle or planning: supersede any in-flight planning immediately!
        if stage == "planning":
            cancel_ev = self._active_planner_cancel
            _trigger_planner_cancel(cancel_ev)
            self._abort_in_flight(send_stop=False)
            prev_task = self._active_action_task
            if prev_task is not None and not prev_task.done():
                prev_task.cancel()
            self._set_status_label("assistant_status", f"已切换新指令：{clean_inst[:36]}")
            self._log(f"steering superseded in-flight planner: src={source} id={call_id}")

        self._action_gen += 1
        gen = self._action_gen
        self._active_action_id = call_id
        self._active_task_id = task_id
        task = asyncio.create_task(
            self._run_action_with_steering_drain(
                gen=gen,
                source=source,
                call_id=call_id,
                instruction=clean_inst,
                task_id=task_id,
                submission_id=submission_id,
                origin_event_id=origin_event_id,
            )
        )
        self._active_action_task = task
        self._tasks.append(task)

    async def send_skydive_commands(
        self,
        commands: list[dict[str, Any]],
        *,
        timeout_s: float = DEFAULT_COMMAND_RESULT_TIMEOUT_S,
        input_video_capture_ntp_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        """Send a validated ``computer.commands`` batch with NTP context and await results."""
        dc = self.downstream_dc
        if not commands or dc is None or getattr(dc, "readyState", "") != "open":
            return []
        loop = asyncio.get_running_loop()
        batch_seq = self._next_batch_seq
        self._next_batch_seq += 1
        capture_ntp_ms, ntp_source = self._resolve_capture_ntp_with_source(input_video_capture_ntp_ms)
        self._last_mutating_end_seq = 0
        self._last_mutating_end_sei_ntp = 0
        self._last_mutating_end_ntp = 0
        pairs: list[tuple[str, dict[str, Any]]] = []
        waiters: list[tuple[str, asyncio.Future[dict[str, Any]]]] = []
        for cmd in commands[:DEFAULT_MAX_COMMANDS_PER_BATCH]:
            self._cmd_seq += 1
            cid = f"cmd_{self._cmd_seq}"
            fut: asyncio.Future[dict[str, Any]] = loop.create_future()
            self._pending_cmd_results[cid] = fut
            pairs.append((cid, cmd))
            waiters.append((cid, fut))
        last_non_sleep_idx = -1
        for idx, (_cid, cmd) in enumerate(pairs):
            if str(cmd.get("type") or "") != "computer.sleep":
                last_non_sleep_idx = idx
        payload = build_skydive_computer_commands(
            batch_seq,
            pairs,
            input_video_capture_ntp_ms=capture_ntp_ms,
        )
        self._batch_has_hold = any(str(c.get("type") or "") == "computer.hold" for _, c in pairs)
        self._send_to_skydive(payload)
        self.commands_sent += len(pairs)
        now_ntp = self._current_ntp_ms()
        self._log(
            f"sent computer.commands batch_seq={batch_seq} ntp_ms={capture_ntp_ms} "
            f"ntp_source={ntp_source} sei_pkts={self._sei_packets} "
            f"sei_ntp_ms={self._latest_sei_capture_ntp_ms} min_fresh_ntp_ms={self._min_fresh_sei_ntp_ms} "
            f"pre_accept_ntp_ms={self._pre_accept_sei_ntp_ms} abs_pkts={self._abs_capture_packets} "
            f"abs_ntp_ms={self._latest_abs_capture_ntp_ms} tel_ntp_ms={self._latest_telemetry_ntp_ms} "
            f"delta_now_ms={now_ntp - capture_ntp_ms} frame_ntp_ms={self._latest_video_ntp_ms} "
            f"last_input_ntp_ms={self._last_input_event_ntp_ms} "
            f"types={[c.get('type') for _, c in pairs]}"
        )
        results: list[dict[str, Any]] = []
        deadline = loop.time() + timeout_s
        try:
            for idx, (cid, fut) in enumerate(waiters):
                remaining = max(0.05, deadline - loop.time())
                try:
                    res = await asyncio.wait_for(asyncio.shield(fut), timeout=remaining)
                    results.append(res)
                except asyncio.TimeoutError:
                    self._pending_cmd_results.pop(cid, None)
                    results.append({"command_id": cid, "ok": False, "code": "timeout", "message": "Timed out waiting for Skydive result."})
                if idx == last_non_sleep_idx:
                    self._last_mutating_end_seq = self._cached_video_frame_seq
                    self._last_mutating_end_sei_ntp = self._latest_sei_capture_ntp_ms
                    self._last_mutating_end_ntp = self._current_ntp_ms()
        finally:
            self._batch_has_hold = False
        return results

    def _emit_task_finish_if_known(self, task_id: str) -> None:
        tid = str(task_id or "").strip()
        if not tid:
            return
        self._cmd_seq += 1
        batch_seq = self._next_batch_seq
        self._next_batch_seq += 1
        ev = build_skydive_task_finish(
            batch_seq,
            f"cmd_{self._cmd_seq}",
            tid,
            input_video_capture_ntp_ms=self._resolve_capture_ntp_ms(),
        )
        if ev is not None:
            self._send_to_skydive(ev)
            self._log(f"sent computer.task.finish task_id={tid} batch_seq={batch_seq}")

    async def _planning_observation(
        self,
        revision: int,
        gen: int,
        *,
        allow_input_settle: bool = False,
    ) -> Observation | None:
        base_delay = max(0.0, float(self._step_refresh_delay_s))
        wait_s = (
            max(base_delay, STEP1_OBSERVATION_WAIT_TIMEOUT_S)
            if (allow_input_settle and base_delay >= 0.5 and self._observation is not None)
            else base_delay
        )
        t_start = time.monotonic()
        deadline = t_start + wait_s
        next_pli = 0.0
        abort_reason = "timeout"
        while not self.closed and gen == self._action_gen and not self._queued_steering:
            self._frame_event.clear()
            if allow_input_settle:
                target_rev = self._input_revision
            else:
                target_rev = revision
                if target_rev != self._input_revision:
                    abort_reason = "input_revision_changed"
                    break
            obs = self._observation
            if (
                obs is not None
                and obs.input_revision == target_rev
                and (not self._sei_packets or self._sei_satisfies_fence(obs.captured_ms))
            ):
                return obs
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                abort_reason = "timeout"
                break
            if now >= next_pli:
                self._send_rtcp_pli()
                next_pli = now + 0.5
            try:
                await asyncio.wait_for(self._frame_event.wait(), min(remaining, 0.25))
            except asyncio.TimeoutError:
                pass
        else:
            abort_reason = "closed_or_preempted"
        obs = self._observation
        obs_rev = obs.input_revision if obs is not None else -1
        obs_age_ms = round((time.monotonic() - obs.received_at) * 1000) if obs is not None else -1
        obs_cap = obs.captured_ms if obs is not None else 0
        self._log(
            f"planning observation unavailable reason={abort_reason} settle={allow_input_settle} "
            f"waited={time.monotonic() - t_start:.2f}s req_rev={revision} cur_rev={self._input_revision} "
            f"obs_rev={obs_rev} obs_age_ms={obs_age_ms} obs_cap_ms={obs_cap} "
            f"sei_pkts={self._sei_packets} sei_ntp_ms={self._latest_sei_capture_ntp_ms} "
            f"pre_accept_ntp_ms={self._pre_accept_sei_ntp_ms} min_fresh_ntp_ms={self._min_fresh_sei_ntp_ms} "
            f"video_frames={self.video_frames}"
        )
        return None

    async def _check_scene(
        self,
        observed: Observation,
        *,
        planned_cmds: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        frame_size: tuple[int, int] | None = None,
    ) -> str:
        # The stream can advance while sampling. Never look up a newer timestamp
        # to make an old action appear current.
        for _ in range(3):
            latest = self._observation
            if not latest:
                return "unavailable"
            if self._input_revision != observed.input_revision:
                return "interrupted"
            if latest.seq == observed.seq:
                self._last_scene_diff = (0, 0, 0)
                return "current"
            try:
                invalidated, changed_px, max_tile_px, hot_count = await asyncio.to_thread(
                    scene_invalidates_plan,
                    observed.frame,
                    latest.frame,
                    planned_cmds,
                    frame_size=frame_size,
                )
            except Exception as exc:
                self._log(f"scene comparison unavailable: {type(exc).__name__}")
                return "unavailable"
            self._last_scene_diff = (changed_px, max_tile_px, hot_count)
            if invalidated:
                return "changed"
            if latest is self._observation:
                return "current"
        return "changed"

    async def _run_action_with_steering_drain(
        self,
        *,
        gen: int,
        source: str,
        call_id: str,
        instruction: str,
        task_id: str,
        submission_id: str = "",
        origin_event_id: str = "",
    ) -> None:
        cur_gen, cur_src, cur_id, cur_inst, cur_tid, cur_sub, cur_ev = (
            gen, source, call_id, instruction, task_id, submission_id, origin_event_id
        )
        while not self.closed:
            try:
                await self._execute_single_action(
                    gen=cur_gen,
                    source=cur_src,
                    call_id=cur_id,
                    instruction=cur_inst,
                    task_id=cur_tid,
                    submission_id=cur_sub,
                    origin_event_id=cur_ev,
                )
            except asyncio.CancelledError:
                # Superseded while planning: exit quietly so the new task owns the session.
                return
            if not self._queued_steering or self.closed:
                return
            next_src, next_id, next_inst, next_tid, next_sub, next_ev = self._queued_steering.pop(0)
            self._action_gen += 1
            cur_gen = self._action_gen
            self._active_action_id = next_id
            self._active_task_id = next_tid
            cur_src, cur_id, cur_inst, cur_tid, cur_sub, cur_ev = (
                next_src, next_id, next_inst, next_tid, next_sub, next_ev
            )
            self._log(f"steering dequeued next instruction: src={cur_src} id={cur_id}")

    async def _handle_computer_action(self, call_id: str, args_str: str) -> None:
        """Backwards-compatible entry point for Bailian tool calls and direct tests."""
        instruction = self._parse_action_instruction(args_str)
        self._action_gen += 1
        gen = self._action_gen
        await self._execute_single_action(
            gen=gen,
            source="bailian",
            call_id=call_id,
            instruction=instruction,
            task_id="",
        )

    async def _close_upstream_only(self) -> None:
        if self.upstream_ws is not None:
            try:
                await self.upstream_ws.close()
            except Exception:
                pass
            self.upstream_ws = None
        if self.upstream_pc is not None:
            try:
                await self.upstream_pc.close()
            except Exception:
                pass
            self.upstream_pc = None
        self.upstream_dc = None
        self._upstream_dc_locked = False

    def _record_session_task_memory(self, instruction: str, outcome_summary: str) -> None:
        self._session_task_seq += 1
        clean_inst = redact_text(" ".join((instruction or "").split())[:120], extra_secrets=self._secrets)
        clean_out = redact_text(" ".join((outcome_summary or "").split())[:120], extra_secrets=self._secrets)
        self._session_task_memory.append(f'任务{self._session_task_seq}: "{clean_inst}" -> {clean_out}')
        if len(self._session_task_memory) > MAX_SESSION_TASK_MEMORY:
            self._session_task_memory = self._session_task_memory[-MAX_SESSION_TASK_MEMORY:]

    async def _wait_between_steps(
        self,
        *,
        action_gen: int,
        after_ntp_ms: int,
        after_sei_ntp_ms: int = 0,
        after_video_frames: int = 0,
        after_cached_frame_seq: int = 0,
        already_slept_ms: int = 0,
        frames_refreshed_during_batch: bool = False,
        after_mutating_seq: int = 0,
        after_mutating_sei_ntp_ms: int = 0,
        after_mutating_ntp_ms: int = 0,
        after_batch_start_seq: int = 0,
        after_batch_start_sei_ntp_ms: int = 0,
        after_batch_start_ntp_ms: int = 0,
    ) -> bool:
        delay_s = max(0.0, float(self._step_refresh_delay_s))
        if delay_s <= 0:
            return False
        t_start = time.monotonic()
        wait_s = max(delay_s, POST_ACTION_FRAME_WAIT_TIMEOUT_S) if delay_s >= 0.5 else delay_s
        fast = already_slept_ms >= FAST_STEP_SLEEP_THRESHOLD_MS and frames_refreshed_during_batch
        deadline = t_start + wait_s
        settle = FAST_STEP_SETTLE_DELAY_S if fast else 0.25
        # Require a decoded observation after the command receipt, after the last mutating
        # command during trailing sleep, or after batch start if macOS rendered before the receipt.
        got_fresh = False
        settle_at = t_start + min(settle, delay_s / 2)
        batch_fallback_at = (t_start + min(0.6, wait_s)) if delay_s >= 0.5 else settle_at
        next_pli_at = settle_at
        while not self.closed and self._action_gen == action_gen and not self._queued_steering:
            self._frame_event.clear()
            obs = self._observation
            now = time.monotonic()
            if obs and obs.seq > after_cached_frame_seq and obs.received_at >= settle_at:
                if self._sei_packets:
                    got_fresh = obs.captured_ms > after_sei_ntp_ms and self._sei_satisfies_fence(obs.captured_ms)
                else:
                    got_fresh = obs.captured_ms > after_ntp_ms
                if got_fresh:
                    break
            if (
                not got_fresh
                and already_slept_ms >= 200
                and after_mutating_seq > 0
                and obs is not None
                and obs.seq > after_mutating_seq
                and now >= settle_at
            ):
                if self._sei_packets:
                    got_fresh = obs.captured_ms > after_mutating_sei_ntp_ms and self._sei_satisfies_fence(obs.captured_ms)
                else:
                    got_fresh = obs.captured_ms > after_mutating_ntp_ms
                if got_fresh:
                    break
            if (
                not got_fresh
                and after_batch_start_seq > 0
                and obs is not None
                and obs.seq > after_batch_start_seq
                and now >= batch_fallback_at
            ):
                if self._sei_packets:
                    got_fresh = obs.captured_ms > after_batch_start_sei_ntp_ms and self._sei_satisfies_fence(obs.captured_ms)
                else:
                    got_fresh = obs.captured_ms > after_batch_start_ntp_ms
                if got_fresh:
                    break
            remaining = deadline - now
            if remaining <= 0:
                break
            if now >= next_pli_at:
                self._send_rtcp_pli()
                next_pli_at = now + 0.5
            try:
                await asyncio.wait_for(self._frame_event.wait(), min(remaining, 0.2))
            except asyncio.TimeoutError:
                pass
        mut_part = (
            f" mutating_seq_delta=+{self._cached_video_frame_seq - after_mutating_seq}"
            if after_mutating_seq > 0
            else ""
        )
        self._log(
            f"post-action frame wait waited={time.monotonic() - t_start:.2f}s fresh={got_fresh} "
            f"cached_seq_delta=+{self._cached_video_frame_seq - after_cached_frame_seq}{mut_part} "
            f"start_seq={after_batch_start_seq} mut_seq={after_mutating_seq} "
            f"end_seq={after_cached_frame_seq} cur_seq={self._cached_video_frame_seq}"
        )
        return got_fresh

    async def _execute_single_action(
        self,
        *,
        gen: int,
        source: str,
        call_id: str,
        instruction: str,
        task_id: str,
        submission_id: str = "",
        origin_event_id: str = "",
    ) -> None:
        async with self._action_lock:
            if self.closed or self._action_gen != gen or self._active_action_id != call_id:
                return
            self._action_running = True
            self._action_stage = "planning"
            self._peer_errors.clear()
            cancel_ev = threading.Event()
            self._active_planner_cancel = cancel_ev
            if self.upstream_audio is not None:
                self.upstream_audio.gated = True
                self.upstream_audio.clear()
            await self._await_pending_memory_ack()
            store_task_id = self._start_store_task(
                source=source,
                instruction=instruction,
                explicit_task_id=task_id,
                submission_id=submission_id,
                origin_event_id=origin_event_id,
            )
            store_finished = False
            settled_label = False
            max_steps = max(1, int(getattr(self, "_max_action_steps", DEFAULT_MAX_ACTION_STEPS)))
            history: list[str] = []
            conversation_turns: list[dict[str, Any]] = []
            action_records: list[dict[str, Any]] = []
            last_round_receipt = ""
            all_cmds: list[dict[str, Any]] = []
            all_results: list[dict[str, Any]] = []
            last_frame_size: tuple[int, int] | None = self._latest_video_size
            summary = "已完成查看。"
            used_model = "none"
            step_done = True
            all_stale = False
            partial_stale = False
            steps_run = 0
            replans = 0
            stop_reason = ""
            task_input_revision = self._input_revision
            task_takeover_revision = self._takeover_revision
            pointer_nack_retry = False
            try:
                for step in range(1, max_steps + 1):
                    if self.closed or self._action_gen != gen or self._active_action_id != call_id:
                        return
                    if step > 1 and self._queued_steering:
                        self._log(f"steering interrupting multi-step loop before step {step}")
                        store_finished = True
                        settled_label = True
                        return
                    steps_run = step
                    self._action_stage = "planning"
                    if step == 1:
                        self._set_status_label("assistant_status", f"正在处理：{instruction[:40]}")
                    else:
                        self._set_status_label("assistant_status", f"第{step}/{max_steps}步，正在查看屏幕并确认…")
                    jpeg_bytes: bytes | None = None
                    frame_size: tuple[int, int] | None = self._latest_video_size
                    jpeg_size: tuple[int, int] | None = None
                    frame = self._latest_video_frame
                    if (
                        frame is None
                        and step == 1
                        and self._latest_video_ntp_ms == 0
                        and self._sei_packets == 0
                        and self.downstream_dc is not None
                        and getattr(self.downstream_dc, "readyState", "") == "open"
                    ):
                        # Match SkyBridge AdaptiveFrameSampler: wait up to 5.0s for ScreenCaptureKit
                        # cold start, nudging with RTCP PLI+FIR and fire-and-forget computer.inspect every 0.5s.
                        loop_t = asyncio.get_running_loop()
                        deadline = loop_t.time() + max(0.05, float(INITIAL_FRAME_WAIT_TIMEOUT_S))
                        next_kick = 0.0
                        inspect_attempt = 0
                        while (
                            not self.closed
                            and not cancel_ev.is_set()
                            and self._action_gen == gen
                            and self._active_action_id == call_id
                            and self._latest_video_frame is None
                        ):
                            now_t = loop_t.time()
                            if now_t >= deadline:
                                break
                            if now_t >= next_kick:
                                self._request_screen_inspect(omit_ntp=(inspect_attempt % 2 == 1))
                                inspect_attempt += 1
                                next_kick = now_t + max(0.05, float(INSPECT_RETRY_SLICE_S))
                            await asyncio.sleep(min(0.05, max(0.01, deadline - now_t)))
                        if self.closed or cancel_ev.is_set() or self._action_gen != gen or self._active_action_id != call_id:
                            return
                        frame = self._latest_video_frame
                        frame_size = self._latest_video_size
                        if (
                            call_id.startswith("boot_")
                            and frame is None
                            and self._sei_packets == 0
                            and self._latest_video_ntp_ms == 0
                        ):
                            if submission_id:
                                self._session_seen_submissions.discard(submission_id)
                                self._seen_submission_ids.discard(submission_id)
                            self._recent_bootstrap_text = None
                            self._log("skipping cold-start offer input: no video frame arrived after 5s PLI/inspect")
                            await self._await_pending_memory_ack()
                            self._finish_store_task(store_task_id, origin_event_id=origin_event_id, reason="no_video_frame")
                            store_finished = True
                            settled_label = True
                            self._set_status_label(
                                "assistant_status",
                                "未收到屏幕画面（请移动一下鼠标或重新发送指令）",
                                auto_clear_after=LABEL_AUTO_CLEAR_DELAY_S,
                            )
                            return
                    allow_settle = (step == 1 and replans == 0) or pointer_nack_retry
                    observed = await self._planning_observation(
                        task_input_revision,
                        gen,
                        allow_input_settle=allow_settle,
                    )
                    if not observed:
                        stop_reason = "没有当前任务可用的画面，已暂停。"
                        step_done = False
                        break
                    if allow_settle:
                        task_input_revision = observed.input_revision
                        if not pointer_nack_retry:
                            task_takeover_revision = self._takeover_revision
                        pointer_nack_retry = False
                    frame = observed.frame
                    enc = await asyncio.to_thread(encode_video_frame_jpeg, frame)
                    if enc is not None:
                        jpeg_bytes, frame_size, jpeg_size = enc
                    if not jpeg_bytes:
                        stop_reason = "画面编码失败，已暂停。"
                        step_done = False
                        break
                    last_frame_size = frame_size

                    if self.closed or self._action_gen != gen or self._active_action_id != call_id:
                        return
                    if task_takeover_revision != self._takeover_revision:
                        step_done = False
                        stop_reason = "用户已接管，已暂停。"
                        break
                    if task_input_revision != self._input_revision:
                        if replans < 2 and step < max_steps:
                            pointer_nack_retry = True
                            replans += 1
                            continue
                        step_done = False
                        stop_reason = "用户指针持续移动，已暂停。"
                        break
                    loop_hint = detect_loop_hint(action_records)
                    if loop_hint:
                        self._log(f"loop breaker hint injected at step={step}: {loop_hint[:90]}")
                    if history:
                        hint_block = f"\n[防僵局提示] {loop_hint}" if loop_hint else ""
                        receipt_block = f"\n{last_round_receipt}" if last_round_receipt else ""
                        step_instruction = (
                            f"{instruction}\n\n已完成步骤：\n{history[-1]}{receipt_block}{hint_block}\n"
                            "请对比操作前后截图决定下一步；仅当全部子目标已在最新画面真实生效时才返回 done=true 且 commands=[]。"
                        )
                    else:
                        step_instruction = f"当前目标：{instruction}"

                    if replans:
                        step_instruction += "（先前规划因画面变化丢弃，未执行。请以最新截图为准。）"
                    plan_started = time.monotonic()
                    try:
                        plan, used_model = await asyncio.to_thread(
                            call_vision_planner,
                            self.planner_cfg,
                            step_instruction,
                            jpeg_bytes,
                            frame_size=frame_size,
                            jpeg_size=jpeg_size,
                            symbolic_hotkeys=self.offer_env.symbolic_hotkeys,
                            cursor_info=self._latest_sei_view,
                            session_context=self.offer_env.session_context,
                            conversation_turns=tuple(conversation_turns),
                            session_task_memory=tuple(self._session_task_memory),
                            sliding_window_images=SLIDING_WINDOW_IMAGES,
                            log_fn=self.log_fn,
                            secrets_tuple=self._secrets,
                            cancel_event=cancel_ev,
                        )
                    except TypeError:
                        # Compatibility with unit-test mocks using older signatures.
                        try:
                            plan, used_model = await asyncio.to_thread(
                                call_vision_planner,
                                self.planner_cfg,
                                step_instruction,
                                jpeg_bytes,
                                frame_size=frame_size,
                                jpeg_size=jpeg_size,
                                symbolic_hotkeys=self.offer_env.symbolic_hotkeys,
                                log_fn=self.log_fn,
                                secrets_tuple=self._secrets,
                                cancel_event=cancel_ev,
                            )
                        except TypeError:
                            plan, used_model = await asyncio.to_thread(
                                call_vision_planner,
                                self.planner_cfg,
                                step_instruction,
                                jpeg_bytes,
                                frame_size=frame_size,
                                jpeg_size=jpeg_size,
                                symbolic_hotkeys=self.offer_env.symbolic_hotkeys,
                                log_fn=self.log_fn,
                                secrets_tuple=self._secrets,
                            )
                    if used_model == "cancelled" or self.closed or self._action_gen != gen or self._active_action_id != call_id:
                        return

                    planner_ms = round((time.monotonic() - plan_started) * 1000)
                    raw_plan_cmds = [c for c in (plan.get("commands") or []) if isinstance(c, Mapping)]
                    planned_cmds = build_skydive_commands(
                        list(raw_plan_cmds),
                        frame_size=frame_size,
                        jpeg_size=jpeg_size,
                        max_commands=DEFAULT_MAX_COMMANDS_PER_BATCH,
                    )
                    scene = await self._check_scene(
                        observed,
                        planned_cmds=planned_cmds,
                        frame_size=frame_size,
                    )
                    takeover_changed = bool(self._queued_steering) or (task_takeover_revision != self._takeover_revision)
                    fence_stale = (task_input_revision != self._input_revision) or (
                        bool(self._sei_packets) and not self._sei_satisfies_fence(observed.captured_ms)
                    )
                    if takeover_changed:
                        scene = "interrupted"
                    elif scene == "interrupted" or fence_stale:
                        scene = "pointer_nack_retry"
                    diff_px, diff_tile, diff_hot = self._last_scene_diff
                    diff_part = (
                        f" changed_px={diff_px} max_tile={diff_tile} hot_tiles={diff_hot}"
                        if diff_px > 0
                        else ""
                    )
                    rev_part = (
                        f" obs_rev={observed.input_revision} cur_rev={self._input_revision} "
                        f"takeover_rev={self._takeover_revision} nacks={self._ambient_nacks}"
                        if scene != "current"
                        else ""
                    )
                    self._log(
                        f"visual decision seq={observed.seq} scene={scene} "
                        f"planner_ms={planner_ms} "
                        f"frame_age_ms={round((time.monotonic() - observed.received_at) * 1000)}{diff_part}{rev_part}"
                    )
                    if self.closed or self._action_gen != gen or self._active_action_id != call_id or cancel_ev.is_set():
                        return
                    if scene == "pointer_nack_retry" and replans < 2 and step < max_steps and used_model != "error":
                        pointer_nack_retry = True
                        replans += 1
                        continue
                    if scene == "changed" and replans < 2 and step < max_steps and used_model != "error":
                        replans += 1
                        continue
                    if scene == "unavailable":
                        stop_reason = "视频流停止更新，已暂停。"
                        step_done = False
                        break
                    if scene != "current":
                        stop_reason = "画面变化或用户接管，未执行旧计划。"
                        step_done = False
                        break
                    replans = 0
                    summary = str(plan.get("summary") or "").strip() or "未提供结果说明。"
                    if raw_plan_cmds and not planned_cmds:
                        step_done = False
                        stop_reason = "没有可执行的有效指令。"
                        break
                    if any(c.get("type") == "computer.inspect" for c in planned_cmds):
                        before_n = len(planned_cmds)
                        planned_cmds = [c for c in planned_cmds if c.get("type") != "computer.inspect"]
                        self._log(
                            f"stripped {before_n - len(planned_cmds)} redundant computer.inspect "
                            f"(live video active; avoids 3s inspection_timeout)"
                        )
                    raw_step_done = _coerce_planner_done(plan.get("done") if "done" in plan else None, planned_cmds)
                    forced_verify = False
                    if raw_step_done and raw_plan_cmds:
                        step_done = False
                        forced_verify = True
                        self._log(
                            f"forcing post-action visual verification turn "
                            f"(step={step}, model_done=True, mutating_cmds={len(planned_cmds)})"
                        )
                    else:
                        step_done = raw_step_done

                    assistant_json = json.dumps(
                        {"summary": summary, "done": step_done, "commands": raw_plan_cmds},
                        ensure_ascii=False,
                        separators=(",", ":"),
                    )

                    step_results: list[dict[str, Any]] = []
                    step_ok = 0
                    batch_start_video_frames = self.video_frames
                    batch_start_cached_seq = self._cached_video_frame_seq
                    batch_start_sei_ntp = self._latest_sei_capture_ntp_ms
                    batch_start_ntp = self._current_ntp_ms()
                    batch_end_ntp = self._current_ntp_ms()
                    batch_end_sei_ntp = self._latest_sei_capture_ntp_ms
                    batch_end_video_frames = self.video_frames
                    batch_end_cached_seq = self._cached_video_frame_seq
                    mutating_end_seq = 0
                    mutating_end_sei_ntp = 0
                    mutating_end_ntp = 0
                    trailing_sleep_ms = 0
                    for _pc in reversed(planned_cmds):
                        if str(_pc.get("type") or "") == "computer.sleep":
                            trailing_sleep_ms += int(_pc.get("ms") or 0)
                        else:
                            break
                    cmd_brief = _format_cmd_brief(planned_cmds, frame_size=frame_size, jpeg_size=jpeg_size)
                    if planned_cmds:
                        self._action_stage = "executing"
                        prefix = "正在执行：" if step == 1 else f"第{step}/{max_steps}步："
                        self._set_status_label("assistant_status", f"{prefix}{summary[:44]}")
                        self._last_mutating_end_seq = 0
                        self._last_mutating_end_sei_ntp = 0
                        self._last_mutating_end_ntp = 0
                        self._log(
                            f"executing step={step} brief={redact_text(cmd_brief[:200], extra_secrets=self._secrets)}"
                        )
                        step_results = await self.send_skydive_commands(
                            planned_cmds, input_video_capture_ntp_ms=observed.captured_ms,
                        )
                        batch_end_ntp = self._current_ntp_ms()
                        batch_end_sei_ntp = self._latest_sei_capture_ntp_ms
                        batch_end_video_frames = self.video_frames
                        batch_end_cached_seq = self._cached_video_frame_seq
                        mutating_end_seq = self._last_mutating_end_seq
                        mutating_end_sei_ntp = self._last_mutating_end_sei_ntp
                        mutating_end_ntp = self._last_mutating_end_ntp
                        if self.closed or self._action_gen != gen or self._active_action_id != call_id:
                            return
                        if self._queued_steering:
                            # Hand active store_task_id straight to the incoming instruction for atomic transition_task.
                            store_finished = True
                            settled_label = True
                            self._log(f"steering preempted remaining steps after batch {step}")
                            return
                        all_cmds.extend(planned_cmds)
                        all_results.extend(step_results)
                        if len(step_results) != len(planned_cmds) or any(
                            r.get("code") in ("timeout", "session_closed") for r in step_results
                        ):
                            stop_reason = "执行回执不完整，已暂停，不自动重发。"
                            step_done = False
                            break
                        step_ok = sum(1 for r in step_results if r.get("ok"))
                        all_stale = bool(step_results) and step_ok == 0 and all(
                            str(r.get("code") or "") == "stale_context" for r in step_results
                        )
                        partial_stale = 0 < step_ok < len(step_results) and any(
                            str(r.get("code") or "") == "stale_context" for r in step_results
                        )
                        result_summary = receipt(step, step_results, len(planned_cmds)) + cmd_brief[:120]
                        if forced_verify:
                            result_summary += " [已强制复验]"
                        history.append(result_summary)
                        if forced_verify:
                            last_round_receipt = (
                                f"[第{step}轮执行回执] 已执行 {step_ok}/{len(step_results)} 条命令（{cmd_brief}）。\n"
                                "[系统验收门禁] 上一轮包含修改桌面状态的动作，已强制忽略 done=true 进入操作后视觉验收。"
                                "请严格对比操作前截图与当前操作后截图：检查目标是否真的已生效（如底部控制栏是⏸而非▶、目标页面已切换）；"
                                "未生效请继续操作，全部子目标达成后才返回 done=true 且 commands=[]。"
                            )
                        else:
                            last_round_receipt = (
                                f"[第{step}轮执行回执] 已执行 {step_ok}/{len(step_results)} 条命令（{cmd_brief}）。"
                                "请对比操作前截图与当前操作后截图决定下一步。"
                            )
                        if not all_stale and not partial_stale and step_ok > 0:
                            action_records.append({
                                "step": step,
                                "single_clicks": _extract_round_single_clicks(
                                    planned_cmds, frame_size=frame_size, jpeg_size=jpeg_size
                                ),
                                "cmd_sig": _canonical_cmd_signature(planned_cmds),
                            })
                        if all_stale or partial_stale:
                            step_done = False
                            break
                    else:
                        result_summary = f"{summary[:60]} -> 无命令"
                        history.append(f"- 第{step}步: {result_summary}")
                        last_round_receipt = ""

                    will_continue = not (used_model == "error" or step_done or not planned_cmds or step >= max_steps)
                    hist_jpeg_bytes = jpeg_bytes
                    if (
                        will_continue
                        and frame is not None
                        and jpeg_bytes is not None
                        and SLIDING_WINDOW_IMAGES > 1
                        and jpeg_size
                        and jpeg_size[0] > HISTORY_FRAME_MAX_WIDTH
                    ):
                        try:
                            hist_enc = await asyncio.to_thread(
                                encode_video_frame_jpeg,
                                frame,
                                max_width=HISTORY_FRAME_MAX_WIDTH,
                            )
                            if hist_enc is not None:
                                hist_jpeg_bytes = hist_enc[0]
                        except TypeError:
                            hist_jpeg_bytes = jpeg_bytes

                    conversation_turns.append({
                        "step": step,
                        "user_text": instruction,
                        "jpeg_bytes": hist_jpeg_bytes,
                        "assistant_json": assistant_json,
                        "result_summary": result_summary,
                    })
                    # Drop old screenshot payloads outside the sliding window to keep RAM flat.
                    keep_hist = max(0, SLIDING_WINDOW_IMAGES - 1)
                    if len(conversation_turns) > keep_hist:
                        for old_turn in conversation_turns[:-keep_hist]:
                            old_turn["jpeg_bytes"] = None

                    if not will_continue:
                        break
                    fresh = await self._wait_between_steps(
                        action_gen=gen,
                        after_ntp_ms=batch_end_ntp,
                        after_sei_ntp_ms=batch_end_sei_ntp,
                        after_video_frames=batch_end_video_frames,
                        after_cached_frame_seq=batch_end_cached_seq,
                        already_slept_ms=trailing_sleep_ms,
                        frames_refreshed_during_batch=(batch_end_video_frames > batch_start_video_frames),
                        after_mutating_seq=mutating_end_seq,
                        after_mutating_sei_ntp_ms=mutating_end_sei_ntp,
                        after_mutating_ntp_ms=mutating_end_ntp,
                        after_batch_start_seq=batch_start_cached_seq,
                        after_batch_start_sei_ntp_ms=batch_start_sei_ntp,
                        after_batch_start_ntp_ms=batch_start_ntp,
                    )
                    if self.closed or self._action_gen != gen or self._queued_steering:
                        return
                    if not fresh:
                        stop_reason = "未收到操作后的新画面，效果尚未确认，已暂停。"
                        step_done = False
                        break

                    if self._takeover_revision != task_takeover_revision:
                        step_done = False
                        stop_reason = "用户接管或输入已变更，已暂停。"
                        break
                    if self._input_revision != task_input_revision:
                        pointer_nack_retry = True

                if self.closed or self._action_gen != gen or self._active_action_id != call_id:
                    return
                if self._takeover_revision != task_takeover_revision:
                    step_done = False
                    stop_reason = "用户接管或输入已变更，已暂停。"
                total_ok = sum(1 for r in all_results if r.get("ok"))
                if all_results:
                    if all_stale:
                        status_text = "操作被中断：检测到鼠标或键盘正在操作，请松开后再试。"
                    elif partial_stale:
                        status_text = f"{summary}（已执行 {total_ok}/{len(all_results)} 步，后续因输入中断）"
                    elif not step_done and steps_run >= max_steps:
                        status_text = f"{summary}（已执行 {steps_run} 轮 / {total_ok}/{len(all_results)} 步，达到上限）"
                    elif steps_run > 1:
                        status_text = f"{summary}（共 {steps_run} 轮，已执行 {total_ok}/{len(all_results)} 步）"
                    else:
                        status_text = f"{summary}（已执行 {total_ok}/{len(all_results)} 步）"
                else:
                    status_text = summary

                if used_model == "error":
                    step_done = False
                if not step_done and not stop_reason and not all_stale and not partial_stale and steps_run < max_steps:
                    stop_reason = "尚未确认完成：" + summary
                if stop_reason:
                    summary = status_text = stop_reason
                if used_model != "error" and step_done and ((not all_results) or total_ok == len(all_results)):
                    self._emit_task_finish_if_known(task_id)
                finish_reason = "completed"
                if used_model == "error":
                    finish_reason = "error"
                elif all_stale:
                    finish_reason = "stale_context"
                elif partial_stale or (all_results and total_ok < len(all_results)):
                    finish_reason = "partial"
                elif stop_reason or (not step_done and steps_run < max_steps):
                    finish_reason = "partial"
                elif not step_done:
                    finish_reason = "max_steps"
                await self._await_pending_memory_ack()
                self._finish_store_task(store_task_id, origin_event_id=origin_event_id, reason=finish_reason)
                store_finished = True
                if submission_id and finish_reason == "completed":
                    self._seen_submission_ids.add(submission_id)
                if finish_reason == "completed":
                    self._record_session_task_memory(instruction, summary)
                elif finish_reason == "max_steps":
                    self._record_session_task_memory(instruction, f"未完全确认（达到{steps_run}轮上限）：{summary}")
                elif finish_reason == "stale_context":
                    self._record_session_task_memory(instruction, "被用户鼠标/键盘操作中断")
                elif finish_reason == "partial":
                    self._record_session_task_memory(instruction, f"未确认完成（{total_ok}/{len(all_results)}）：{summary}")
                elif finish_reason == "error":
                    self._record_session_task_memory(instruction, f"失败：{summary}")
                self._set_status_label(
                    "assistant_status",
                    status_text[:200],
                    auto_clear_after=LABEL_AUTO_CLEAR_DELAY_S,
                )
                settled_label = True

                # Direct typed instructions bypass Bailian completely for low latency.
                if source != "bailian":
                    reason_suffix = f" stop_reason={stop_reason!r}" if stop_reason else ""
                    self._log(
                        f"direct action finished src={source} model={used_model} "
                        f"rounds={steps_run} done={step_done} cmds={len(all_cmds)} ok={total_ok}{reason_suffix}"
                    )
                    return

                # Only return function_call_output to Bailian if Bailian's call_id is still active;
                # desktop commands above have already been executed regardless of background VAD turns.
                if self._bailian_call_id != call_id:
                    self._log(
                        f"action executed (rounds={steps_run}, cmds={len(all_cmds)}, ok={total_ok}); "
                        f"skipped stale Bailian function_call_output for call_id={call_id}"
                    )
                    return

                self._bailian_call_id = ""
                self._tool_call_response_done = False
                has_ui_action = any(
                    c.get("type") not in ("computer.inspect", "computer.sleep", "computer.label", "computer.box", "computer.ink")
                    for c in all_cmds
                )
                all_ok = used_model != "error" and ((not all_results) or all(r.get("ok") for r in all_results))
                if stop_reason or not step_done and not all_results:
                    all_ok = False
                    verif_note = stop_reason or "未确认完成"
                elif all_stale:
                    verif_note = "所有指令因检测到用户正在操作鼠标或键盘而被跳过，请如实告知用户并未执行，请其松开后再试。"
                elif has_ui_action and all_ok and step_done:
                    verif_note = "多步操作已完成并在画面确认。" if steps_run > 1 else "指令已执行成功，但尚未通过二次截图确认目标应用/界面是否真的生效；回复时请说“已发送操作指令，正在等待启动/响应”，切勿断言已完成。"
                elif has_ui_action and all_ok:
                    verif_note = f"已执行 {steps_run} 轮操作，达到步数上限，请如实告知用户当前进度。"
                elif has_ui_action:
                    verif_note = f"仅成功执行 {total_ok}/{len(all_results)} 步，请如实告知用户部分步骤未成功。"
                else:
                    verif_note = ""
                tool_output = json.dumps(
                    {
                        "ok": all_ok,
                        "done": step_done,
                        "rounds": steps_run,
                        "model": used_model,
                        "summary": summary,
                        "verification_note": verif_note,
                        "frame_size": list(last_frame_size) if last_frame_size else None,
                        "commands": all_cmds,
                        "results": all_results,
                        "peer_errors": list(self._peer_errors),
                    },
                    ensure_ascii=False,
                )
                self._send_to_upstream({
                    "type": "conversation.item.create",
                    "item": {
                        "type": "function_call_output",
                        "call_id": call_id,
                        "output": tool_output,
                    },
                })
                self._send_to_upstream({"type": "response.create"})
            except asyncio.CancelledError:
                _trigger_planner_cancel(cancel_ev)
                raise
            finally:
                cancel_ev.set()
                if (
                    not store_finished
                    and store_task_id is not None
                    and not self.closed
                    and self._action_gen == gen
                    and not self._queued_steering
                ):
                    self._finish_store_task(store_task_id, origin_event_id=origin_event_id, reason="superseded")
                if self._active_planner_cancel is cancel_ev:
                    self._active_planner_cancel = None
                if self._action_gen == gen and not self._queued_steering:
                    self._action_running = False
                    self._action_stage = "idle"
                    if self.upstream_audio is not None and self.upstream_ready and not self.closed:
                        self.upstream_audio.clear()
                        self.upstream_audio.gated = False
                    if not settled_label and not self.closed and self._active_action_id == call_id:
                        self._set_status_label("assistant_status", None)

    async def _capture_downstream_video(self, track: Any) -> None:
        """Continuously consume Skydive's H.264 screen frames and cache the latest frame + NTP."""
        try:
            while not self.closed:
                frame = await track.recv()
                self.video_frames += 1
                now = time.monotonic()
                now_ntp = self._current_ntp_ms()
                self._latest_video_ntp_ms = now_ntp
                w = int(getattr(frame, "width", 0) or 0)
                h = int(getattr(frame, "height", 0) or 0)
                if self.video_frames == 1:
                    self._log(f"downstream video track active ({w}x{h}) ntp={now_ntp}")
                # Publish one immutable observation per decoded frame. No growing queue.
                self._latest_video_frame = frame
                self._cached_video_frame_seq += 1
                self._latest_video_size = (w, h)
                self._observation = Observation(
                    frame, self._cached_video_frame_seq,
                    self._latest_sei_capture_ntp_ms or self._latest_abs_capture_ntp_ms or now_ntp,
                    self._input_revision, now,
                )
                self._frame_event.set()
        except Exception as exc:
            self._log(f"screen track ended: {type(exc).__name__}")
        finally:
            self._observation = None
            self._latest_video_frame = None
            self._frame_event.set()

    async def _log_rtp_stats(self, stage: str) -> None:
        pc = self.downstream_pc
        if pc is None:
            return
        try:
            stats = await pc.getStats()
        except Exception as exc:
            self._log(f"rtp stats ({stage}) failed: {exc}")
            return
        out_a_pkts = out_a_bytes = 0
        in_a_pkts = in_v_pkts = 0
        rr_lost = None
        rr_rtt = None
        for st in stats.values():
            stype = getattr(st, "type", "")
            kind = getattr(st, "kind", "") or getattr(st, "mediaType", "")
            if stype == "outbound-rtp" and kind == "audio":
                out_a_pkts += int(getattr(st, "packetsSent", 0) or 0)
                out_a_bytes += int(getattr(st, "bytesSent", 0) or 0)
            elif stype == "inbound-rtp" and kind == "audio":
                in_a_pkts += int(getattr(st, "packetsReceived", 0) or 0)
            elif stype == "inbound-rtp" and kind == "video":
                in_v_pkts += int(getattr(st, "packetsReceived", 0) or 0)
            elif stype == "remote-inbound-rtp" and kind == "audio":
                rr_lost = getattr(st, "packetsLost", None)
                rr_rtt = getattr(st, "roundTripTime", None)
        self._log(
            f"rtp stats ({stage}): out_audio_pkts={out_a_pkts} out_audio_bytes={out_a_bytes} "
            f"rr_lost={rr_lost} rr_rtt={rr_rtt} in_audio_pkts={in_a_pkts} in_video_pkts={in_v_pkts}"
        )

    async def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self._observation = None
        self._latest_video_frame = None
        self._frame_event.set()
        self._session_task_memory.clear()
        self._cancel_label_clear()
        self._queued_steering.clear()
        self._pending_memory_update_id = ""
        ev_ack = self._pending_memory_ack_event
        self._pending_memory_ack_event = None
        if ev_ack is not None:
            ev_ack.set()
        if self._active_planner_cancel is not None:
            _trigger_planner_cancel(self._active_planner_cancel)
        await self._log_rtp_stats("close")
        ds_stats = self.downstream_audio.stats_summary() if self.downstream_audio is not None else "none"
        up_stats = self.upstream_audio.stats_summary() if self.upstream_audio is not None else "none"
        self._log(
            f"closing session (to_skydive={ds_stats}, to_upstream={up_stats}, "
            f"video_frames={self.video_frames}, cmds={self.commands_sent}, results={self.results_received}, "
            f"ambient_nacks={self._ambient_nacks})"
        )
        for cid, fut in list(self._pending_cmd_results.items()):
            self._pending_cmd_results.pop(cid, None)
            if not fut.done():
                fut.set_result({"command_id": cid, "ok": False, "code": "session_closed", "message": "Session closed."})
        cur = asyncio.current_task()
        for t in self._tasks:
            if t is not cur and not t.done():
                t.cancel()
        if self.upstream_ws is not None:
            try:
                await self.upstream_ws.close()
            except Exception:
                pass
            self.upstream_ws = None
        for pc in (self.upstream_pc, self.downstream_pc):
            if pc is not None:
                try:
                    await pc.close()
                except Exception:
                    pass
        self.upstream_pc = None
        self.downstream_pc = None


class _InProcessBridgeRuntime:
    """Runs aiortc sessions inside a dedicated daemon asyncio event loop thread."""

    def __init__(self, log_fn: Callable[[str], None] | None = None) -> None:
        self.log_fn = log_fn
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._lock = threading.Lock()
        self._sessions: dict[str, _BridgeSession] = {}
        self._seen_submission_ids: set[str] = set()

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            if self._loop is not None and self._thread is not None and self._thread.is_alive():
                return self._loop
            self._ready.clear()

            def _runner() -> None:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                self._loop = loop
                self._ready.set()
                try:
                    loop.run_forever()
                finally:
                    pending = asyncio.all_tasks(loop)
                    for task in pending:
                        task.cancel()
                    if pending:
                        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                    loop.close()

            self._thread = threading.Thread(target=_runner, name="skydiving-webrtc-bridge", daemon=True)
            self._thread.start()
        self._ready.wait(timeout=5.0)
        assert self._loop is not None
        return self._loop

    async def _create_and_start(
        self,
        *,
        offer_env: SkydiveOfferEnvelope,
        upstream_endpoint: str,
        upstream_dialect: str,
        upstream_scheme: str,
        upstream_token: str,
        upstream_model: str,
        planner_cfg: dict[str, Any] | None = None,
    ) -> tuple[int, str, bytes, str]:
        # Replace any lingering session so reconnects do not leak UDP sockets or double-bill upstream voice.
        old_sessions = list(self._sessions.values())
        self._sessions.clear()
        for old in old_sessions:
            await old.close()

        session_id = f"sess_{uuid.uuid4().hex[:16]}"
        sess = _BridgeSession(
            session_id,
            offer_env=offer_env,
            upstream_endpoint=upstream_endpoint,
            upstream_dialect=upstream_dialect,
            upstream_scheme=upstream_scheme,
            upstream_token=upstream_token,
            upstream_model=upstream_model,
            planner_cfg=planner_cfg,
            log_fn=self.log_fn,
            seen_submission_ids=self._seen_submission_ids,
        )
        st, payload_or_sdp, ct = await sess.start()
        if st >= 400:
            return st, "Upstream Error", payload_or_sdp.encode("utf-8"), ct
        self._sessions[session_id] = sess
        ans = build_skydive_answer_response(session_id, payload_or_sdp)
        return 201, "Created", json.dumps(ans, ensure_ascii=False).encode("utf-8"), "application/json"

    def handle_offer_dict(self, req: Mapping[str, Any], *, timeout: float = 25.0) -> tuple[int, str, bytes, str]:
        loop = self._ensure_loop()
        body = base64.b64decode(req["body_b64"])
        offer_env = parse_skydive_offer_envelope(body, str(req.get("content_type") or ""))
        if offer_env is None:
            return (
                400,
                "Bad Request",
                json.dumps({"error": {"code": "invalid_skydive_offer", "message": "Missing valid WebRTC SDP offer."}}).encode("utf-8"),
                "application/json",
            )
        if offer_env.shape == "skydive_envelope" and offer_env.dcid is not None and offer_env.dcid != SKYDIVE_DATACHANNEL_ID:
            return (
                400,
                "Bad Request",
                json.dumps({"error": {"code": "invalid_dcid", "message": f"Expected transport.dcid == 0, got {offer_env.dcid}."}}).encode("utf-8"),
                "application/json",
            )
        _emit_log(self.log_fn, f"incoming offer: {summarize_skydive_offer_sdp(offer_env)}")
        fut = asyncio.run_coroutine_threadsafe(
            self._create_and_start(
                offer_env=offer_env,
                upstream_endpoint=str(req["upstream_endpoint"]),
                upstream_dialect=str(req.get("upstream_dialect") or ""),
                upstream_scheme=str(req.get("upstream_scheme") or "https"),
                upstream_token=str(req.get("upstream_token") or ""),
                upstream_model=str(req.get("upstream_model") or ""),
                planner_cfg=req.get("planner_cfg") if isinstance(req.get("planner_cfg"), dict) else None,
            ),
            loop,
        )
        return fut.result(timeout=timeout)

    def active_session_count(self) -> int:
        return sum(1 for s in list(self._sessions.values()) if not s.closed)

    def stop(self) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return

        async def _shutdown() -> None:
            sessions = list(self._sessions.values())
            self._sessions.clear()
            for s in sessions:
                await s.close()

        try:
            fut = asyncio.run_coroutine_threadsafe(_shutdown(), loop)
            fut.result(timeout=5.0)
        except Exception:
            pass
        try:
            loop.call_soon_threadsafe(loop.stop)
        except Exception:
            pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        self._loop = None


# ---------------------------------------------------------------------------
# Public Bridge Facade (in-process OR isolated .venv subprocess worker)
# ---------------------------------------------------------------------------


class SkydiveWebRTCBridge:
    """Manages built-in Skydive v1 WebRTC bridging (in-process or venv worker)."""

    def __init__(
        self,
        *,
        config_path: str | Path | None = None,
        log_fn: Callable[[str], None] | None = None,
    ) -> None:
        self.config_path = config_path
        self.log_fn = log_fn
        self._lock = threading.Lock()
        self._inproc: _InProcessBridgeRuntime | None = None
        self._worker_proc: subprocess.Popen[str] | None = None
        self._worker_port: int | None = None
        self._worker_token: str = ""
        self._worker_log_thread: threading.Thread | None = None

    def capabilities(self, *, env: Mapping[str, str] | None = None, use_cache: bool = True) -> dict[str, Any]:
        return probe_bridge_capabilities(self.config_path, env=env, use_cache=use_cache)

    def _ensure_worker(self, py_path: str, env: Mapping[str, str] | None) -> tuple[int, str]:
        with self._lock:
            if (
                self._worker_proc is not None
                and self._worker_proc.poll() is None
                and self._worker_port is not None
            ):
                return self._worker_port, self._worker_token
            token = secrets.token_hex(24)
            child_env = dict(os.environ if env is None else env)
            src_dir = str(Path(__file__).resolve().parents[1])
            prev_pp = child_env.get("PYTHONPATH", "")
            child_env["PYTHONPATH"] = f"{src_dir}:{prev_pp}" if prev_pp else src_dir
            child_env["PYTHONUNBUFFERED"] = "1"
            child_env["SKYDIVING_BRIDGE_WORKER_TOKEN"] = token
            proc = subprocess.Popen(
                [py_path, "-m", "skydiving.skydive_bridge", "--worker", "--host", "127.0.0.1", "--port", "0"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=child_env,
            )
            assert proc.stdout is not None
            ready_port: int | None = None
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                s = line.strip()
                if s.startswith("BRIDGE_READY "):
                    try:
                        ready_port = int(s.split(" ", 1)[1].strip())
                        break
                    except ValueError:
                        pass
                elif self.log_fn and s:
                    _emit_log(self.log_fn, f"worker: {s}")
            if ready_port is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
                raise RuntimeError("Skydive WebRTC bridge worker failed to start")

            def _tail_logs() -> None:
                assert proc.stdout is not None
                for ln in proc.stdout:
                    text = ln.strip()
                    if text and self.log_fn:
                        try:
                            self.log_fn(text)
                        except Exception:
                            pass

            self._worker_proc = proc
            self._worker_port = ready_port
            self._worker_token = token
            self._worker_log_thread = threading.Thread(target=_tail_logs, name="skydiving-bridge-log", daemon=True)
            self._worker_log_thread.start()
            _emit_log(self.log_fn, f"started venv bridge worker pid={proc.pid} port={ready_port}")
            return ready_port, token

    def _call_worker(self, port: int, token: str, payload: dict[str, Any], *, timeout: float = 25.0) -> tuple[int, str, bytes, str]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        try:
            raw = json.dumps(payload).encode("utf-8")
            conn.request(
                "POST",
                "/bridge/offer",
                body=raw,
                headers={
                    "Content-Type": "application/json",
                    "X-Skydiving-Bridge-Token": token,
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            data = resp.read()
            ct = resp.headers.get("Content-Type", "application/json")
            return int(resp.status), str(resp.reason or "OK"), data, ct
        finally:
            conn.close()

    def handle_offer(
        self,
        config: SkydivingConfig,
        headers: Mapping[str, str],
        body: bytes,
        *,
        path: str = "/realtime/sd",
        query: str = "",
        env: Mapping[str, str] | None = None,
    ) -> tuple[int, str, bytes, str, list[tuple[str, str]]] | None:
        """Handle a Skydive /realtime/sd offer via built-in WebRTC bridge.

        Returns ``None`` if ``aiortc`` is unavailable in both current Python and bridge venv.
        """
        caps = self.capabilities(env=env)
        if not caps.get("available"):
            return None

        text_only = config.realtime.voice_mode == "off"
        if text_only:
            upstream_endpoint = rt_scheme = rt_token = ""
            dialect = "passthrough"
        else:
            rt_url = clean_url_input(config.realtime.upstream_url)
            rt_scheme = urllib.parse.urlsplit(rt_url).scheme.lower()
            dialect = resolve_realtime_dialect(
                rt_url,
                preset=config.realtime.preset,
                dialect=config.realtime.dialect,
            )
            upstream_endpoint = resolve_realtime_endpoint(
                rt_url,
                path,
                query,
                default_model=clean_model_input(config.realtime.model),
                dialect=dialect,
                preset=config.realtime.preset,
            )
            primary_env = slot_api_key_env(config, config.dual_model.primary)
            rt_token = config.realtime.resolve_api_key(primary_key_env=primary_env, env=env)
        planner_cfg = resolve_planner_config(config, env=env)
        req_payload = {
            "body_b64": base64.b64encode(body).decode("ascii"),
            "content_type": headers.get("content-type", ""),
            "upstream_endpoint": upstream_endpoint,
            "upstream_dialect": dialect,
            "upstream_scheme": rt_scheme,
            "upstream_token": rt_token,
            "upstream_model": "" if text_only else clean_model_input(config.realtime.model),
            "planner_cfg": planner_cfg,
        }
        try:
            if caps["mode"] == "in_process":
                with self._lock:
                    if self._inproc is None:
                        self._inproc = _InProcessBridgeRuntime(log_fn=self.log_fn)
                st, rsn, resp_body, ct = self._inproc.handle_offer_dict(req_payload)
            else:
                port, token = self._ensure_worker(str(caps["python_path"]), env)
                st, rsn, resp_body, ct = self._call_worker(port, token, req_payload)
        except Exception as exc:
            safe_exc = redact_text(str(exc), extra_secrets=(rt_token,) if rt_token else ())
            _emit_log(self.log_fn, f"bridge error: {safe_exc}")
            err = json.dumps({"error": {"code": "skydive_bridge_error", "message": safe_exc}}).encode("utf-8")
            return 502, "Bad Gateway", err, "application/json", []
        extra = [("openai-cache-expires-at", "2099-01-01T00:00:00Z")] if 200 <= st < 300 else []
        return st, rsn, resp_body, ct, extra

    def stop(self) -> None:
        with self._lock:
            inproc = self._inproc
            self._inproc = None
            proc = self._worker_proc
            port = self._worker_port
            token = self._worker_token
            self._worker_proc = None
            self._worker_port = None
            self._worker_token = ""
        if inproc is not None:
            inproc.stop()
        if proc is not None and proc.poll() is None:
            if port is not None and token:
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.5)
                    conn.request("POST", "/bridge/shutdown", body=b"{}", headers={"X-Skydiving-Bridge-Token": token})
                    conn.getresponse().read()
                    conn.close()
                except Exception:
                    pass
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()


# ---------------------------------------------------------------------------
# Subprocess loopback HTTP worker (`python -m skydiving.skydive_bridge --worker`)
# ---------------------------------------------------------------------------


def _run_worker(host: str, port: int) -> int:
    token = os.environ.get("SKYDIVING_BRIDGE_WORKER_TOKEN", "").strip()
    if not token:
        print("missing SKYDIVING_BRIDGE_WORKER_TOKEN", file=sys.stderr, flush=True)
        return 2

    def _print_log(msg: str) -> None:
        print(msg, flush=True)

    runtime = _InProcessBridgeRuntime(log_fn=_print_log)

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _check_auth(self) -> bool:
            got = self.headers.get("X-Skydiving-Bridge-Token", "")
            return bool(got) and secrets.compare_digest(got, token)

        def _send(self, code: int, data: bytes, ct: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_auth():
                self._send(401, b'{"error":"unauthorized"}')
                return
            if self.path == "/bridge/healthz":
                payload = json.dumps({"ok": True, "active_sessions": runtime.active_session_count()}).encode("utf-8")
                self._send(200, payload)
                return
            self._send(404, b'{"error":"not_found"}')

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_auth():
                self._send(401, b'{"error":"unauthorized"}')
                return
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(max(0, min(length, 16 * 1024 * 1024)))
            if self.path == "/bridge/shutdown":
                self._send(200, b'{"ok":true}')
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            if self.path == "/bridge/offer":
                try:
                    req = json.loads(raw.decode("utf-8"))
                    st, _rsn, data, ct = runtime.handle_offer_dict(req)
                    self._send(st, data, ct)
                except Exception as exc:
                    msg = redact_text(str(exc))
                    self._send(502, json.dumps({"error": {"code": "worker_error", "message": msg}}).encode("utf-8"))
                return
            self._send(404, b'{"error":"not_found"}')

    class _ThreadedHTTPServer(http.server.ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = _ThreadedHTTPServer((host, port), _Handler)
    actual_port = int(srv.server_address[1])
    print(f"BRIDGE_READY {actual_port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        runtime.stop()
        srv.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Skydiving built-in Skydive WebRTC bridge worker")
    parser.add_argument("--worker", action="store_true", help="Run loopback bridge worker server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args(argv)
    if args.worker:
        return _run_worker(args.host, args.port)
    print(json.dumps(probe_bridge_capabilities(), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
