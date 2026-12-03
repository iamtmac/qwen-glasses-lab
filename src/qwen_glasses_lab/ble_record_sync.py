"""千问 AI 眼镜蓝牙直拉长录音编排器（免手机 · 免开发者模式 · 免 ADB · 严格只读）。

完整协议链路（对照 com.alibaba.wow_1.14.0.apk 反编译实证）：
1. 通过 macOS 原生 `glasses-ble-bridge --session` 建立 L2CAP PSM 130 明文会话；
2. 监听眼镜推送的 `ns=42 (0x2A), cmd=12 (0x0C, IMPORT_INFO)` 待导入长录音清单
   （若 2.5s 内未收到则自动发送一次只读 `CMD_APP_QUERY_ALL (42, 10)` 探测）；
3. 对本地尚未归档的 `taskLinkId`，发送只读拉取命令 `ns=42, cmd=7 (PULL_LOCAL)`：
   `{"sceneContexts": {"taskLinkId": "<id>"}}`；
4. 收到眼镜 `CMD_DEV_START (42/22, 1)` 立即回包 `{"sessionId": 1}`；
5. 实时接收 `ch=7 (LISTEN_RECORD_RTP)` 音频帧，依次剥离 6B RTPData 头 + 16B RecordPlusRtpHeader，
   用 `OpusPacketSplitter` + 原生 `libopus` 解码为 16kHz 单声道 16-bit PCM；
6. 收到眼镜 `CMD_DEV_STOP (42/22, 2)` 立即回包 `{"code": 0}`，按帧序号重组写入标准 `.wav` 文件；
7. 绝不发送 `CMD_APP_DELETE_LOCAL (0x08)`，100% 只读保护眼镜端原始录音。
"""

from __future__ import annotations

import hashlib
import json
import os
import select
import subprocess
import time
import wave
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import GlassesKitConfig
from .gcsp_protocol import (
    ChannelId,
    NameSpace,
    PayloadDataType,
    RequestType,
    build_command_frame_v1,
    parse_frame_v1,
)
from .opus_decoder import (
    LibOpusDecoder,
    OpusNotAvailableError,
    extract_task_timestamp,
    parse_record_plus_rtp_header,
    parse_rtp_data,
)
from .safety_guard import assert_safe_ble_command


@dataclass
class BleRecordTaskMeta:
    """眼镜上报的待同步本地长录音元数据。"""

    task_link_id: str
    task_timestamp_ms: int
    import_type: str = "MANUAL"
    stage: str = ""
    expected_frames: int = 0
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class BleRecordSyncSummary:
    """一次蓝牙长录音直拉的完整结构化结果。"""

    ok: bool
    connected: bool = False
    discovered_count: int = 0
    downloaded: List[str] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    failed: List[str] = field(default_factory=list)
    frames_received: int = 0
    error_code: str = ""
    error_message: str = ""


def parse_import_info_payload(raw_json: str) -> List[BleRecordTaskMeta]:
    """解析 ns=42 (0x2A), cmd=12 (IMPORT_INFO) 的 DevicePlusRecordsPayload JSON。"""
    text = (raw_json or "").strip()
    if not text or not text.startswith("{"):
        return []
    try:
        obj = json.loads(text)
    except Exception:
        return []
    if not isinstance(obj, dict):
        return []
    records = obj.get("records")
    if not isinstance(records, list):
        return []

    out: List[BleRecordTaskMeta] = []
    seen: Set[str] = set()
    for item in records:
        if not isinstance(item, dict):
            continue
        sc = item.get("sceneContexts") if isinstance(item.get("sceneContexts"), dict) else {}
        task_link_id = str(sc.get("taskLinkId") or item.get("taskLinkId") or "").strip()
        if not task_link_id or task_link_id in seen:
            continue
        seen.add(task_link_id)
        ranges = item.get("audioLocalIndexes")
        expected_frames = 0
        if isinstance(ranges, list):
            for rg in ranges:
                if isinstance(rg, dict):
                    try:
                        f_idx = int(rg.get("from", 0))
                        t_idx = int(rg.get("to", -1))
                        if t_idx >= f_idx:
                            expected_frames += (t_idx - f_idx) + 1
                    except (TypeError, ValueError):
                        pass
        out.append(
            BleRecordTaskMeta(
                task_link_id=task_link_id,
                task_timestamp_ms=extract_task_timestamp(task_link_id),
                import_type=str(item.get("importType") or "MANUAL").upper(),
                stage=str(item.get("stage") or ""),
                expected_frames=expected_frames,
                raw=item,
            )
        )
    return out


def build_pull_local_frame(
    task_link_id: str,
    *,
    msg_id: int = 1,
    namespace: int = int(NameSpace.LONG_RECORD_PLUS),
) -> bytes:
    """构造 RecordCommands.a(taskLinkId)：ns=42 (0x2A), cmd=7, reqType=0, JSON。"""
    assert_safe_ble_command(namespace, 0x07)
    payload = json.dumps(
        {"sceneContexts": {"taskLinkId": task_link_id}},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return build_command_frame_v1(
        namespace=namespace,
        command_id=0x07,
        payload=payload,
        channel_id=ChannelId.MESSAGE,
        msg_id=msg_id & 0xFF,
        req_type=RequestType.REQUEST,
        payload_type=PayloadDataType.JSON_DATA,
    )


def build_query_all_frame(
    *,
    msg_id: int = 1,
    namespace: int = int(NameSpace.LONG_RECORD_PLUS),
) -> bytes:
    """构造只读查询全部本地长录音列表指令：ns=42/22, cmd=10 (0x0A)。"""
    assert_safe_ble_command(namespace, 0x0A)
    return build_command_frame_v1(
        namespace=namespace,
        command_id=0x0A,
        payload=b"{}",
        channel_id=ChannelId.MESSAGE,
        msg_id=msg_id & 0xFF,
        req_type=RequestType.REQUEST,
        payload_type=PayloadDataType.JSON_DATA,
    )


def build_start_ack_frame(
    msg_id: int,
    *,
    namespace: int = int(NameSpace.LONG_RECORD_PLUS),
    channel_id: int = ChannelId.MESSAGE,
    session_id: int = 1,
) -> bytes:
    """构造 LongRecordCodec.replySessionId(msg, 1)：回复设备 START 指令。"""
    assert_safe_ble_command(namespace, 0x01)
    payload = json.dumps({"sessionId": int(session_id)}, separators=(",", ":")).encode("utf-8")
    return build_command_frame_v1(
        namespace=namespace,
        command_id=0x01,
        payload=payload,
        channel_id=channel_id,
        msg_id=msg_id & 0xFF,
        req_type=RequestType.RESPONSE,
        payload_type=PayloadDataType.JSON_DATA,
    )


def build_stop_ack_frame(
    msg_id: int,
    *,
    namespace: int = int(NameSpace.LONG_RECORD_PLUS),
    channel_id: int = ChannelId.MESSAGE,
    code: int = 0,
) -> bytes:
    """构造 LongRecordCodec.replyCode(msg, 0)：回复设备 STOP 指令。"""
    assert_safe_ble_command(namespace, 0x02)
    payload = json.dumps({"code": int(code)}, separators=(",", ":")).encode("utf-8")
    return build_command_frame_v1(
        namespace=namespace,
        command_id=0x02,
        payload=payload,
        channel_id=channel_id,
        msg_id=msg_id & 0xFF,
        req_type=RequestType.RESPONSE,
        payload_type=PayloadDataType.JSON_DATA,
    )


def build_generic_ack_frame(
    msg_id: int,
    *,
    namespace: int,
    command_id: int,
    channel_id: int,
    body: Dict[str, Any],
) -> bytes:
    assert_safe_ble_command(namespace, command_id)
    payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
    return build_command_frame_v1(
        namespace=namespace,
        command_id=command_id,
        payload=payload,
        channel_id=channel_id,
        msg_id=msg_id & 0xFF,
        req_type=RequestType.RESPONSE,
        payload_type=PayloadDataType.JSON_DATA,
    )


class _BleRecordCursor:
    """本地蓝牙长录音增量游标（按 taskLinkId 幂等去重，防重复拉取）。"""

    def __init__(self, path: Optional[Path]) -> None:
        self.path = path
        self.completed: Dict[str, Dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path or not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("completed"), dict):
                self.completed = dict(raw["completed"])
        except Exception:
            self.completed = {}

    def is_done(self, task_link_id: str) -> bool:
        rec = self.completed.get(task_link_id)
        if not isinstance(rec, dict):
            return False
        local_file = rec.get("local_path")
        if local_file and Path(local_file).is_file():
            return True
        return bool(rec.get("sha256"))

    def mark_done(self, task_link_id: str, wav_path: Path) -> None:
        h = hashlib.sha256(wav_path.read_bytes()).hexdigest()
        self.completed[task_link_id] = {
            "local_path": str(wav_path),
            "sha256": h,
            "size_bytes": wav_path.stat().st_size,
            "synced_at": time.time(),
        }
        self._save()

    def _save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps({"completed": self.completed, "updated_at": time.time()}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp, self.path)


@dataclass
class _ActiveStreamBuffer:
    task_link_id: str
    task_timestamp_ms: int
    namespace: int
    audio_format: str = ".opus"
    sample_rate: int = 16000
    channels: int = 1
    pcm_by_index: Dict[int, bytes] = field(default_factory=dict)
    sequential_index: int = 0
    decoder: Optional[LibOpusDecoder] = None

    def close(self) -> None:
        if self.decoder is not None:
            self.decoder.close()
            self.decoder = None


class BleRecordSessionAssembler:
    """纯 0-Token 确定性长录音蓝牙协议状态机（可脱离真机直接单元测试）。"""

    def __init__(
        self,
        output_dir: Path,
        *,
        cursor_path: Optional[Path] = None,
        limit: int = 20,
    ) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.cursor = _BleRecordCursor(cursor_path)
        self.limit = max(1, int(limit or 20))

        self.discovered: List[BleRecordTaskMeta] = []
        self.pending_queue: List[BleRecordTaskMeta] = []
        self.in_flight_task_id: Optional[str] = None
        self.active_ns: int = int(NameSpace.LONG_RECORD_PLUS)
        self.active_stream: Optional[_ActiveStreamBuffer] = None
        self.streams_by_ts: Dict[int, _ActiveStreamBuffer] = {}

        self.downloaded_files: List[str] = []
        self.skipped_ids: List[str] = []
        self.failed_ids: List[str] = []
        self.frames_received: int = 0
        self.import_info_received: bool = False
        self.last_activity_ts: float = time.time()
        self._msg_seq: int = 0x40

    def _next_msg_id(self) -> int:
        self._msg_seq = (self._msg_seq + 1) & 0xFF
        if self._msg_seq == 0:
            self._msg_seq = 1
        return self._msg_seq

    @property
    def is_all_done(self) -> bool:
        return self.import_info_received and self.in_flight_task_id is None and not self.pending_queue

    def handle_l2cap_frame_bytes(self, raw_frame: bytes) -> List[bytes]:
        """消费一帧完整 GCSP V1 字节流，返回需要立刻回发给眼镜的帧列表。"""
        self.last_activity_ts = time.time()
        frame = parse_frame_v1(raw_frame)
        ch = frame.header.channel_id

        # 1. ch=7 (LISTEN_RECORD_RTP): 音频流数据帧
        if ch == int(ChannelId.LISTEN_RECORD_RTP):
            self._handle_rtp_audio_pdu(frame.pdu)
            return []

        if frame.command_header is None:
            return []

        ns = frame.command_header.namespace
        cmd = frame.command_header.command_id
        mid = frame.command_header.msg_id

        if ns not in (int(NameSpace.LONG_RECORD_PLUS), int(NameSpace.LONG_RECORD)):
            return []

        payload_text = frame.payload.decode("utf-8", errors="ignore").strip()

        # 2. cmd=12 (0x0C, IMPORT_INFO): 眼镜上报本地待导入录音清单
        if cmd == 0x0C:
            return self._handle_import_info(payload_text, ns)

        # 3. cmd=10 (0x0A, QUERY_ALL 响应) 或 cmd=9 (QUERY 响应)
        if cmd in (0x09, 0x0A) and frame.command_header.req_type == RequestType.RESPONSE:
            return self._handle_import_info(payload_text, ns)

        # 4. cmd=1 (CMD_DEV_START): 眼镜开始推流，必须立刻回 {"sessionId": 1}
        if cmd == 0x01 and frame.command_header.req_type != RequestType.RESPONSE:
            self.active_ns = ns
            self._start_stream_from_payload(payload_text, ns)
            return [build_start_ack_frame(mid, namespace=ns, channel_id=ch, session_id=1)]

        # 5. cmd=2 (CMD_DEV_STOP): 眼镜结束当前段/条推流，必须立刻回 {"code": 0}
        if cmd == 0x02 and frame.command_header.req_type != RequestType.RESPONSE:
            out = [build_stop_ack_frame(mid, namespace=ns, channel_id=ch, code=0)]
            next_frames = self._finish_stream_from_payload(payload_text)
            out.extend(next_frames)
            return out

        # 6. cmd=13/14 (CLOUD_RESUME / CLOUD_SUSPEND): 优雅应答防设备超时
        if cmd == 0x0D and frame.command_header.req_type != RequestType.RESPONSE:
            return [build_generic_ack_frame(mid, namespace=ns, command_id=0x0D, channel_id=ch, body={"sessionId": 1})]
        if cmd == 0x0E and frame.command_header.req_type != RequestType.RESPONSE:
            return [build_generic_ack_frame(mid, namespace=ns, command_id=0x0E, channel_id=ch, body={"code": 0})]

        return []

    def _handle_import_info(self, payload_text: str, ns: int) -> List[bytes]:
        self.import_info_received = True
        self.active_ns = ns
        items = parse_import_info_payload(payload_text)
        known_ids = {m.task_link_id for m in self.discovered}
        for meta in items:
            if meta.task_link_id in known_ids:
                continue
            self.discovered.append(meta)
            known_ids.add(meta.task_link_id)
            if self.cursor.is_done(meta.task_link_id):
                self.skipped_ids.append(meta.task_link_id)
                continue
            if len(self.pending_queue) + len(self.downloaded_files) < self.limit:
                self.pending_queue.append(meta)

        if self.in_flight_task_id is None:
            return self._kick_next_pull()
        return []

    def _kick_next_pull(self) -> List[bytes]:
        while self.pending_queue:
            nxt = self.pending_queue.pop(0)
            if self.cursor.is_done(nxt.task_link_id):
                self.skipped_ids.append(nxt.task_link_id)
                continue
            self.in_flight_task_id = nxt.task_link_id
            return [
                build_pull_local_frame(
                    nxt.task_link_id,
                    msg_id=self._next_msg_id(),
                    namespace=self.active_ns,
                )
            ]
        self.in_flight_task_id = None
        return []

    def _start_stream_from_payload(self, payload_text: str, ns: int) -> None:
        obj: Dict[str, Any] = {}
        try:
            parsed = json.loads(payload_text) if payload_text else {}
            if isinstance(parsed, dict):
                obj = parsed
        except Exception:
            obj = {}

        sc = obj.get("sceneContexts") if isinstance(obj.get("sceneContexts"), dict) else {}
        task_link_id = str(sc.get("taskLinkId") or self.in_flight_task_id or f"ble_{int(time.time() * 1000)}").strip()
        fmt = str(obj.get("format") or ".opus").strip().lower()
        if fmt not in (".opus", "opus", ".pcm", "pcm"):
            fmt = ".opus"
        if not fmt.startswith("."):
            fmt = "." + fmt

        ac = obj.get("attachedContext") if isinstance(obj.get("attachedContext"), dict) else {}
        audio_cfg = ac.get("audio") if isinstance(ac.get("audio"), dict) else {}
        sr = int(audio_cfg.get("sampleRate") or 16000)
        ch = int(audio_cfg.get("channelCount") or 1)
        ts_ms = extract_task_timestamp(task_link_id)

        # 若为同一 task_link_id 的分段续传（segment continuation），复用已有缓冲
        if self.active_stream and self.active_stream.task_link_id == task_link_id:
            return

        if self.active_stream is not None:
            self._flush_stream_to_wav(self.active_stream)

        decoder = LibOpusDecoder(sample_rate=sr, channels=ch) if fmt == ".opus" else None
        buf = _ActiveStreamBuffer(
            task_link_id=task_link_id,
            task_timestamp_ms=ts_ms,
            namespace=ns,
            audio_format=fmt,
            sample_rate=sr,
            channels=ch,
            decoder=decoder,
        )
        self.active_stream = buf
        if ts_ms > 0:
            self.streams_by_ts[ts_ms] = buf
        self.in_flight_task_id = task_link_id

    def _handle_rtp_audio_pdu(self, pdu: bytes) -> None:
        rtp = parse_rtp_data(pdu)
        if rtp is None or not rtp.data:
            return

        stream = self.active_stream
        if self.active_ns == int(NameSpace.LONG_RECORD_PLUS):
            chunk = parse_record_plus_rtp_header(rtp.data)
            if chunk is None or not chunk.voice_data:
                return
            if chunk.task_timestamp > 0 and chunk.task_timestamp in self.streams_by_ts:
                stream = self.streams_by_ts[chunk.task_timestamp]
            if stream is None:
                # 兼容未收到 START 直接推送的边缘场景
                tid = str(chunk.task_timestamp or int(time.time() * 1000))
                stream = _ActiveStreamBuffer(
                    task_link_id=tid,
                    task_timestamp_ms=chunk.task_timestamp,
                    namespace=self.active_ns,
                    audio_format=".opus",
                    sample_rate=16000,
                    channels=1,
                    decoder=LibOpusDecoder(sample_rate=16000, channels=1),
                )
                self.active_stream = stream
                if chunk.task_timestamp > 0:
                    self.streams_by_ts[chunk.task_timestamp] = stream

            pcm = (
                stream.decoder.decode_packet(chunk.voice_data, chunk.frame_count)
                if (stream.audio_format == ".opus" and stream.decoder is not None)
                else chunk.voice_data
            )
            if pcm:
                stream.pcm_by_index[chunk.index] = pcm
                self.frames_received += 1
        else:
            # ns=22 (0x16) 普通长录音帧：直接承载音频载荷
            if stream is None:
                return
            pcm = (
                stream.decoder.decode_packet(rtp.data, 1)
                if (stream.audio_format == ".opus" and stream.decoder is not None)
                else rtp.data
            )
            if pcm:
                stream.pcm_by_index[stream.sequential_index] = pcm
                stream.sequential_index += 1
                self.frames_received += 1

    def _finish_stream_from_payload(self, payload_text: str) -> List[bytes]:
        obj: Dict[str, Any] = {}
        try:
            parsed = json.loads(payload_text) if payload_text else {}
            if isinstance(parsed, dict):
                obj = parsed
        except Exception:
            obj = {}

        sc = obj.get("sceneContexts") if isinstance(obj.get("sceneContexts"), dict) else {}
        ext = sc.get("extension") if isinstance(sc.get("extension"), dict) else {}
        reason = str(ext.get("reason") or obj.get("reason") or "")
        # ImportController.o: 当 reason == "finishLocal" 且 result == False 时为分段续传，等待下一段 START
        if reason == "finishLocal" and ext.get("result") is False:
            return []

        if self.active_stream is not None:
            self._flush_stream_to_wav(self.active_stream)
            self.active_stream = None
        self.in_flight_task_id = None
        return self._kick_next_pull()

    def finalize_partial(self) -> None:
        """会话结束或中途断连时，将已解码缓存的音频帧安全落盘。"""
        if self.active_stream is not None:
            self._flush_stream_to_wav(self.active_stream)
            self.active_stream = None

    def _flush_stream_to_wav(self, stream: _ActiveStreamBuffer) -> Optional[Path]:
        try:
            if not stream.pcm_by_index:
                return None
            ordered_pcm = b"".join(stream.pcm_by_index[idx] for idx in sorted(stream.pcm_by_index.keys()))
            if not ordered_pcm:
                return None
            safe_id = "".join(c if (c.isalnum() or c in "-_") else "_" for c in stream.task_link_id) or str(int(time.time()))
            out_wav = self.output_dir / f"ble_rec_{safe_id}.wav"
            tmp_wav = out_wav.with_suffix(".tmp.wav")
            with wave.open(str(tmp_wav), "wb") as wf:
                wf.setnchannels(stream.channels)
                wf.setsampwidth(2)
                wf.setframerate(stream.sample_rate)
                wf.writeframes(ordered_pcm)
            os.replace(tmp_wav, out_wav)
            if stream.task_timestamp_ms > 0:
                ts_sec = stream.task_timestamp_ms / 1000.0
                try:
                    os.utime(out_wav, (ts_sec, ts_sec))
                except OSError:
                    pass
            self.cursor.mark_done(stream.task_link_id, out_wav)
            self.downloaded_files.append(str(out_wav))
            return out_wav
        finally:
            stream.close()


def sync_records_via_ble(
    config: GlassesKitConfig,
    *,
    local_dir: Optional[Path] = None,
    cursor_path: Optional[Path] = None,
    limit: int = 20,
    timeout_sec: float = 55.0,
    connect_timeout_sec: float = 12.0,
    idle_after_ready_sec: float = 6.0,
) -> BleRecordSyncSummary:
    """端到端蓝牙直拉千问眼镜 16kHz 长录音（零手机依赖 · 零 ADB · 严格只读）。"""
    from .sta_sync_orchestrator import resolve_ble_bridge_path

    bridge_path = resolve_ble_bridge_path(config.bridge_binary_path)
    if not bridge_path.exists():
        return BleRecordSyncSummary(
            ok=False,
            error_code="bridge_missing",
            error_message=f"未找到 Mac 蓝牙桥接程序: {bridge_path}",
        )

    try:
        # 提前检验原生 libopus 可用性，避免连上蓝牙后才发现缺少解码器
        with LibOpusDecoder(sample_rate=16000, channels=1):
            pass
    except OpusNotAvailableError as exc:
        return BleRecordSyncSummary(
            ok=False,
            error_code="opus_missing",
            error_message=str(exc),
        )

    dest_dir = Path(local_dir or (Path(config.storage_dir) / "ble_records"))
    dest_dir.mkdir(parents=True, exist_ok=True)
    c_path = Path(cursor_path) if cursor_path else (dest_dir.parent / "ble_record_cursor.json")
    assembler = BleRecordSessionAssembler(dest_dir, cursor_path=c_path, limit=limit)

    cmd = [str(bridge_path), "--session", "--timeout", str(int(max(15.0, timeout_sec)))]
    env = dict(os.environ)

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        env=env,
    )

    connected = False
    ready_at: Optional[float] = None
    queried_all = False
    ble_error = ""
    started_at = time.time()
    deadline = started_at + float(timeout_sec)
    connect_deadline = started_at + float(max(3.0, min(connect_timeout_sec, timeout_sec)))

    def _send_frames(frames: List[bytes]) -> None:
        if not proc.stdin or proc.poll() is not None:
            return
        for f in frames:
            try:
                proc.stdin.write(f"tx {f.hex().upper()}\n")
                proc.stdin.flush()
            except BrokenPipeError:
                break

    try:
        while time.time() < deadline:
            if not connected and time.time() >= connect_deadline:
                break
            if proc.poll() is not None:
                break
            assert proc.stdout is not None
            rlist, _, _ = select.select([proc.stdout], [], [], 0.25)
            now = time.time()

            if rlist:
                line = proc.stdout.readline()
                if not line:
                    break
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                ev_type = str(ev.get("event") or "")

                if ev_type in ("l2cap_open", "l2cap_ready", "gcsp_ver_neg_rx"):
                    connected = True
                    if ready_at is None:
                        ready_at = now
                        if env.get("QWEN_GLASSES_BLE_KEY") and proc.stdin:
                            try:
                                proc.stdin.write("auth\n")
                                proc.stdin.flush()
                            except BrokenPipeError:
                                pass
                elif ev_type == "l2cap_rx":
                    connected = True
                    if ready_at is None:
                        ready_at = now
                    hex_str = str(ev.get("hex") or "")
                    if hex_str:
                        try:
                            replies = assembler.handle_l2cap_frame_bytes(bytes.fromhex(hex_str))
                            if replies:
                                _send_frames(replies)
                        except Exception as exc:
                            ble_error = f"音频帧处理异常: {exc}"
                elif ev_type in ("bt_unauthorized", "bt_powered_off"):
                    ble_error = "Mac 蓝牙未开启或未授予蓝牙权限，请在系统设置中允许蓝牙访问"
                    break
                elif ev_type == "timeout_exit":
                    break

            # 建联后等待 2.5s 若眼镜未主动上报 IMPORT_INFO，主动发一次只读 QUERY_ALL 探测
            if connected and ready_at is not None and not assembler.import_info_received and not queried_all:
                if (now - ready_at) >= 2.5:
                    queried_all = True
                    _send_frames(
                        [
                            build_query_all_frame(msg_id=0x38, namespace=int(NameSpace.LONG_RECORD_PLUS)),
                        ]
                    )

            # 全部待拉取任务完成后立即优雅断开
            if assembler.is_all_done:
                if proc.stdin:
                    try:
                        proc.stdin.write("quit\n")
                        proc.stdin.flush()
                    except BrokenPipeError:
                        pass
                break

            # 已连上眼镜且已发送探测，空闲超过 idle_after_ready_sec 无新帧则说明当前无待同步录音
            if connected and ready_at is not None and queried_all and assembler.in_flight_task_id is None:
                if (now - max(ready_at, assembler.last_activity_ts)) >= idle_after_ready_sec:
                    if proc.stdin:
                        try:
                            proc.stdin.write("quit\n")
                            proc.stdin.flush()
                        except BrokenPipeError:
                            pass
                    break
    finally:
        assembler.finalize_partial()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()

    if ble_error and not assembler.downloaded_files:
        return BleRecordSyncSummary(
            ok=False,
            connected=connected,
            discovered_count=len(assembler.discovered),
            downloaded=assembler.downloaded_files,
            skipped=assembler.skipped_ids,
            frames_received=assembler.frames_received,
            error_code="ble_record_error",
            error_message=ble_error,
        )

    if not connected:
        return BleRecordSyncSummary(
            ok=False,
            connected=False,
            error_code="glasses_not_found",
            error_message="未搜索到千问眼镜蓝牙信号：请确认眼镜已开机、佩戴或靠近 Mac，且未被手机强占蓝牙连接",
        )

    return BleRecordSyncSummary(
        ok=True,
        connected=True,
        discovered_count=len(assembler.discovered),
        downloaded=assembler.downloaded_files,
        skipped=assembler.skipped_ids,
        failed=assembler.failed_ids,
        frames_received=assembler.frames_received,
    )
