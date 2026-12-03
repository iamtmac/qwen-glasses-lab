"""千问 AI 眼镜长录音 BLE RTP 解包与原生 libopus 逐帧解码器。

严格对照 com.alibaba.wow_1.14.0.apk 反编译源码还原：
- RTPData.java: 6 字节 RTP 头（flags/marker, seq, LE uint32 timestamp）
- RecordPlusRtpHeader.java: 16 字节 LE 子头（int64 taskTimestamp, int32 index, int32 frameCount）
- OpusPacketSplitter.java: 将合并包按 frameCount 均分切分为单帧 Opus 包
- OpusCodecDecoder.java: 通过系统 libopus.dylib 解码为 16-bit signed LE PCM（16kHz 单声道）
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

_LIBOPUS_CANDIDATES = (
    "/opt/homebrew/opt/opus/lib/libopus.dylib",
    "/opt/homebrew/lib/libopus.dylib",
    "/usr/local/opt/opus/lib/libopus.dylib",
    "/usr/local/lib/libopus.dylib",
    "/usr/lib/x86_64-linux-gnu/libopus.so.0",
    "/usr/lib/aarch64-linux-gnu/libopus.so.0",
)

_LIBOPUS_HANDLE: Optional[ctypes.CDLL] = None


class OpusNotAvailableError(RuntimeError):
    """未找到原生 libopus 动态库时抛出的异常。"""


def load_libopus() -> ctypes.CDLL:
    """加载本机 libopus 共享库（零第三方 Python 依赖）。"""
    global _LIBOPUS_HANDLE
    if _LIBOPUS_HANDLE is not None:
        return _LIBOPUS_HANDLE

    env_path = os.environ.get("QWEN_GLASSES_LIBOPUS_PATH", "").strip()
    candidates: List[str] = []
    if env_path:
        candidates.append(env_path)
    candidates.extend(_LIBOPUS_CANDIDATES)
    found = ctypes.util.find_library("opus")
    if found:
        candidates.append(found)

    last_err: Optional[Exception] = None
    for cand in candidates:
        if not cand:
            continue
        if cand.startswith("/") and not Path(cand).exists():
            continue
        try:
            lib = ctypes.CDLL(cand)
            # 绑定解码器与编码器 C 签名
            lib.opus_decoder_create.argtypes = [ctypes.c_int32, ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
            lib.opus_decoder_create.restype = ctypes.c_void_p
            lib.opus_decode.argtypes = [
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.c_int32,
                ctypes.POINTER(ctypes.c_int16),
                ctypes.c_int,
                ctypes.c_int,
            ]
            lib.opus_decode.restype = ctypes.c_int
            lib.opus_decoder_destroy.argtypes = [ctypes.c_void_p]
            lib.opus_decoder_destroy.restype = None

            lib.opus_encoder_create.argtypes = [
                ctypes.c_int32,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.POINTER(ctypes.c_int),
            ]
            lib.opus_encoder_create.restype = ctypes.c_void_p
            lib.opus_encode.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_int16),
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_int32,
            ]
            lib.opus_encode.restype = ctypes.c_int32
            lib.opus_encoder_destroy.argtypes = [ctypes.c_void_p]
            lib.opus_encoder_destroy.restype = None

            _LIBOPUS_HANDLE = lib
            return lib
        except OSError as exc:
            last_err = exc
            continue

    raise OpusNotAvailableError(
        f"未检测到本机 libopus 动态库（请运行 `brew install opus`）: {last_err or 'not found'}"
    )


def is_libopus_available() -> bool:
    try:
        load_libopus()
        return True
    except OpusNotAvailableError:
        return False


def truncate_to_ms_timestamp(raw_ts: int) -> int:
    """精确等价于 TaskLinkIds.truncateToMsTimestamp。"""
    if raw_ts <= 0:
        return 0
    s = str(raw_ts)
    if len(s) <= 13:
        return raw_ts
    return int(s[:13])


def extract_task_timestamp(task_link_id: str) -> int:
    """精确等价于 TaskLinkIds.extractTimestamp（提取首个 ≥13 位连续数字前 13 位）。"""
    m = re.search(r"\d{13,}", str(task_link_id or ""))
    if not m:
        return 0
    return int(m.group(0)[:13])


@dataclass(frozen=True)
class RtpPacket:
    """对应 com.alibaba.ailabs.tg.agismaster.agis.gma.RTPData。"""

    marker: bool
    number: int
    timestamp: int
    data: bytes


def parse_rtp_data(raw: bytes) -> Optional[RtpPacket]:
    """解析 6 字节 RTPData 头并返回内层载荷。"""
    if not raw or len(raw) <= 6:
        return None
    marker = ((raw[0] >> 2) & 1) == 1
    number = raw[1]
    timestamp = struct.unpack_from("<I", raw, 2)[0]
    return RtpPacket(marker=marker, number=number, timestamp=timestamp, data=raw[6:])


@dataclass(frozen=True)
class RecordPlusAudioChunk:
    """对应 com.alibaba.ailabs.tg.agismaster.agis.record.plus.RecordPlusRtpHeader。"""

    task_timestamp: int
    index: int
    frame_count: int
    voice_data: bytes


def parse_record_plus_rtp_header(rtp_payload: bytes) -> Optional[RecordPlusAudioChunk]:
    """解析 16 字节 LE 子头（taskTimestamp, index, frameCount）与 Opus/PCM voiceData。"""
    if not rtp_payload or len(rtp_payload) <= 16:
        return None
    raw_ts, index, raw_frame_count = struct.unpack_from("<qii", rtp_payload, 0)
    ts_ms = truncate_to_ms_timestamp(raw_ts)
    frame_count = raw_frame_count if raw_frame_count >= 1 else 1
    return RecordPlusAudioChunk(
        task_timestamp=ts_ms,
        index=index,
        frame_count=frame_count,
        voice_data=rtp_payload[16:],
    )


def split_opus_packet(voice_data: bytes, frame_count: int) -> List[bytes]:
    """精确等价于 OpusPacketSplitter.split：按 frameCount 均分多帧打包数据。"""
    if not voice_data:
        return []
    if frame_count <= 1:
        return [voice_data]
    frame_len = len(voice_data) // frame_count
    if frame_len <= 0:
        return [voice_data]
    return [voice_data[i * frame_len : (i + 1) * frame_len] for i in range(frame_count)]


class LibOpusDecoder:
    """基于原生 libopus 的 16-bit Signed LE PCM 解码器。"""

    def __init__(self, sample_rate: int = 16000, channels: int = 1, max_frame_size: int = 5760) -> None:
        self._lib = load_libopus()
        self.sample_rate = int(sample_rate) if sample_rate in (8000, 12000, 16000, 24000, 48000) else 16000
        self.channels = 2 if int(channels) == 2 else 1
        self.max_frame_size = max(960, int(max_frame_size))
        err = ctypes.c_int(0)
        dec = self._lib.opus_decoder_create(self.sample_rate, self.channels, ctypes.byref(err))
        if not dec or err.value != 0:
            raise RuntimeError(f"opus_decoder_create 失败: err={err.value}")
        self._dec = dec
        self._out_buf = (ctypes.c_int16 * (self.max_frame_size * self.channels))()

    def decode_frame(self, opus_frame: bytes) -> Optional[bytes]:
        if not self._dec or not opus_frame:
            return None
        samples = self._lib.opus_decode(
            self._dec,
            opus_frame,
            len(opus_frame),
            self._out_buf,
            self.max_frame_size,
            0,
        )
        if samples <= 0:
            return None
        total_shorts = samples * self.channels
        return ctypes.string_at(self._out_buf, total_shorts * 2)

    def decode_packet(self, voice_data: bytes, frame_count: int = 1) -> bytes:
        frames = split_opus_packet(voice_data, frame_count)
        chunks: List[bytes] = []
        for f in frames:
            pcm = self.decode_frame(f)
            if pcm:
                chunks.append(pcm)
        return b"".join(chunks)

    def close(self) -> None:
        if self._dec:
            self._lib.opus_decoder_destroy(self._dec)
            self._dec = None

    def __enter__(self) -> "LibOpusDecoder":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class LibOpusEncoder:
    """基于原生 libopus 的测试/回环编码器（OPUS_APPLICATION_VOIP = 2048）。"""

    def __init__(self, sample_rate: int = 16000, channels: int = 1) -> None:
        self._lib = load_libopus()
        self.sample_rate = sample_rate
        self.channels = channels
        err = ctypes.c_int(0)
        enc = self._lib.opus_encoder_create(sample_rate, channels, 2048, ctypes.byref(err))
        if not enc or err.value != 0:
            raise RuntimeError(f"opus_encoder_create 失败: err={err.value}")
        self._enc = enc

    def encode_pcm16(self, pcm_bytes: bytes, frame_samples: int = 320) -> bytes:
        if not self._enc:
            return b""
        buf_in = (ctypes.c_int16 * (frame_samples * self.channels)).from_buffer_copy(pcm_bytes)
        out_buf = ctypes.create_string_buffer(4096)
        n = self._lib.opus_encode(self._enc, buf_in, frame_samples, out_buf, len(out_buf))
        if n < 0:
            raise RuntimeError(f"opus_encode 失败: err={n}")
        return out_buf.raw[:n]

    def close(self) -> None:
        if self._enc:
            self._lib.opus_encoder_destroy(self._enc)
            self._enc = None

    def __enter__(self) -> "LibOpusEncoder":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
