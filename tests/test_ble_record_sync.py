"""千问眼镜蓝牙直拉长录音（ns=42/0x2A + ch=7 RTP + 原生 libopus 解码）、Wi-Fi 凭证安全存储与分层诊断单测。"""

from __future__ import annotations

import json
import math
import stat
import struct
import wave
from pathlib import Path

import pytest

from qwen_glasses_lab import (
    BleRecordSessionAssembler,
    ChannelId,
    LibOpusEncoder,
    NameSpace,
    PayloadDataType,
    RequestType,
    UnsafeCommandBlockedError,
    WifiCredentialStore,
    assert_safe_ble_command,
    build_command_frame_v1,
    encode_gcsp_v1_header,
    is_libopus_available,
    parse_frame_v1,
    parse_sta_wake_events,
    resolve_ble_bridge_path,
)


def _make_sine_pcm16(freq_hz: float = 440.0, sample_rate: int = 16000, samples: int = 320) -> bytes:
    vals = [
        int(12000 * math.sin(2.0 * math.pi * freq_hz * i / sample_rate))
        for i in range(samples)
    ]
    return struct.pack("<" + "h" * samples, *vals)


def _build_ch7_record_plus_frame(
    *,
    task_ts_ms: int,
    index: int,
    frame_count: int,
    voice_data: bytes,
    rtp_seq: int = 1,
) -> bytes:
    """精确按 RTPData (6B) + RecordPlusRtpHeader (16B) + voiceData 封装 GCSP V1 ch=7 帧。"""
    sub_hdr = struct.pack("<qii", task_ts_ms, index, frame_count)
    rtp_hdr = struct.pack("<BBI", 0x04, rtp_seq & 0xFF, index * 20)
    pdu = rtp_hdr + sub_hdr + voice_data
    g_hdr = encode_gcsp_v1_header(
        channel_id=int(ChannelId.LISTEN_RECORD_RTP),
        pdu_length=len(pdu),
    )
    return g_hdr + pdu


def test_delete_local_record_strictly_blocked() -> None:
    """红线安全锁：CMD_APP_DELETE_LOCAL (0x08) 在 ns=42 与 ns=22 均必须物理拦截。"""
    with pytest.raises(UnsafeCommandBlockedError):
        assert_safe_ble_command(42, 0x08)
    with pytest.raises(UnsafeCommandBlockedError):
        assert_safe_ble_command(22, 0x08)
    assert assert_safe_ble_command(42, 0x07)
    assert assert_safe_ble_command(42, 0x0A)


def test_real_libopus_roundtrip_and_ble_record_session_assembly(tmp_path: Path) -> None:
    """使用原生 libopus 编码真实 440Hz 音频帧，验证 IMPORT_INFO -> PULL_LOCAL -> START/ACK -> ch=7 乱序重组 -> STOP/ACK -> 16kHz WAV 落盘与游标幂等。"""
    if not is_libopus_available():
        pytest.skip("本机未安装 libopus 动态库")

    task_ts = 1796260000123
    task_id = f"rec_{task_ts}_001"
    out_dir = tmp_path / "ble_records"
    cursor_path = tmp_path / "ble_record_cursor.json"

    with LibOpusEncoder(sample_rate=16000, channels=1) as enc:
        pcm = _make_sine_pcm16(440.0, 16000, 320)
        opus_a = enc.encode_pcm16(pcm, 320)
        pkt0_voice = opus_a + opus_a
        pkt1_voice = opus_a + opus_a

    assembler = BleRecordSessionAssembler(out_dir, cursor_path=cursor_path, limit=10)

    import_payload = json.dumps(
        {
            "records": [
                {
                    "sceneContexts": {"taskLinkId": task_id},
                    "importType": "MANUAL",
                    "audioLocalIndexes": [{"from": 0, "to": 1}],
                }
            ]
        }
    ).encode("utf-8")
    f_import = build_command_frame_v1(
        namespace=int(NameSpace.LONG_RECORD_PLUS),
        command_id=0x0C,
        payload=import_payload,
        channel_id=ChannelId.MESSAGE,
        msg_id=0x11,
        req_type=RequestType.NOTIFY,
        payload_type=PayloadDataType.JSON_DATA,
    )
    tx1 = assembler.handle_l2cap_frame_bytes(f_import)
    assert len(tx1) == 1
    pull_parsed = parse_frame_v1(tx1[0])
    assert pull_parsed.command_header is not None
    assert pull_parsed.command_header.namespace == 42
    assert pull_parsed.command_header.command_id == 0x07
    assert json.loads(pull_parsed.payload.decode("utf-8")) == {"sceneContexts": {"taskLinkId": task_id}}

    start_payload = json.dumps(
        {
            "format": ".opus",
            "attachedContext": {"audio": {"sampleRate": 16000, "channelCount": 1, "frameDms": 200}},
            "sceneContexts": {"taskLinkId": task_id, "extension": {"source": "local"}},
        }
    ).encode("utf-8")
    f_start = build_command_frame_v1(
        namespace=42,
        command_id=0x01,
        payload=start_payload,
        channel_id=ChannelId.MESSAGE,
        msg_id=0x22,
        req_type=RequestType.REQUEST,
        payload_type=PayloadDataType.JSON_DATA,
    )
    tx2 = assembler.handle_l2cap_frame_bytes(f_start)
    assert len(tx2) == 1
    ack_start = parse_frame_v1(tx2[0])
    assert ack_start.command_header is not None
    assert ack_start.command_header.msg_id == 0x22
    assert ack_start.command_header.req_type == RequestType.RESPONSE
    assert json.loads(ack_start.payload.decode("utf-8")) == {"sessionId": 1}

    f_rtp_1 = _build_ch7_record_plus_frame(task_ts_ms=task_ts, index=1, frame_count=2, voice_data=pkt1_voice, rtp_seq=2)
    f_rtp_0 = _build_ch7_record_plus_frame(task_ts_ms=task_ts, index=0, frame_count=2, voice_data=pkt0_voice, rtp_seq=1)
    assert assembler.handle_l2cap_frame_bytes(f_rtp_1) == []
    assert assembler.handle_l2cap_frame_bytes(f_rtp_0) == []
    assert assembler.frames_received == 2

    stop_payload = json.dumps(
        {
            "sceneContexts": {
                "taskLinkId": task_id,
                "extension": {"reason": "finishLocal", "result": True},
            }
        }
    ).encode("utf-8")
    f_stop = build_command_frame_v1(
        namespace=42,
        command_id=0x02,
        payload=stop_payload,
        channel_id=ChannelId.MESSAGE,
        msg_id=0x23,
        req_type=RequestType.REQUEST,
        payload_type=PayloadDataType.JSON_DATA,
    )
    tx3 = assembler.handle_l2cap_frame_bytes(f_stop)
    assert len(tx3) == 1
    ack_stop = parse_frame_v1(tx3[0])
    assert ack_stop.command_header is not None
    assert ack_stop.command_header.msg_id == 0x23
    assert json.loads(ack_stop.payload.decode("utf-8")) == {"code": 0}

    assert assembler.is_all_done is True
    assert len(assembler.downloaded_files) == 1
    wav_file = Path(assembler.downloaded_files[0])
    assert wav_file.is_file()

    with wave.open(str(wav_file), "rb") as wf:
        assert wf.getnchannels() == 1
        assert wf.getsampwidth() == 2
        assert wf.getframerate() == 16000
        assert wf.getnframes() == 1280

    assembler2 = BleRecordSessionAssembler(out_dir, cursor_path=cursor_path, limit=10)
    tx_again = assembler2.handle_l2cap_frame_bytes(f_import)
    assert tx_again == []
    assert assembler2.skipped_ids == [task_id]
    assert assembler2.is_all_done is True


def test_wifi_credential_store_0600_isolation_and_multi_ssid(tmp_path: Path) -> None:
    """验证多 Wi-Fi 凭证 0600 隔离存储、脱敏摘要零明文与单/全量清除。"""
    secret_file = tmp_path / "wifi_secret.json"
    store = WifiCredentialStore(secret_file)

    s1 = store.save("Office-5G", "OfficeSecret!1")
    assert s1["has_saved_password"] is True
    assert s1["active_ssid_saved"] is True
    assert s1["saved_ssids"] == ["Office-5G"]
    assert "OfficeSecret!1" not in json.dumps(s1)
    assert stat.S_IMODE(secret_file.stat().st_mode) == 0o600

    store.save("Home-5G", "HomeSecret!2")
    assert store.get_password("Office-5G") == "OfficeSecret!1"
    assert store.get_password("Home-5G") == "HomeSecret!2"
    assert store.get_password() == "HomeSecret!2"

    store.clear("Home-5G")
    assert store.get_password("Home-5G") == ""
    assert store.get_password("Office-5G") == "OfficeSecret!1"

    s_end = store.clear()
    assert s_end["has_saved_password"] is False
    assert not secret_file.exists()


def test_sta_wake_layered_diagnostics_and_app_bundle_resolution(tmp_path: Path) -> None:
    """验证 STA 建联分层诊断与优先选择签名 .app 路径。"""
    r_no_bt = parse_sta_wake_events(['{"event":"timeout_exit","seconds":3.0}'])
    assert r_no_bt.ok is False and "GlassesBLEBridge.app" in r_no_bt.error_message

    r_unauth = parse_sta_wake_events(['{"event":"bt_state","state":5,"authorization":2}'])
    assert r_unauth.ok is False and "authorization=2" in r_unauth.error_message

    r_not_found = parse_sta_wake_events(['{"event":"bt_state","state":5,"authorization":3}'])
    assert r_not_found.ok is False and "未搜索到" in r_not_found.error_message

    r_wifi_fail = parse_sta_wake_events(
        [
            '{"event":"bt_state","state":5,"authorization":3}',
            '{"event":"discovered","name":"Qwen Glasses G1"}',
            '{"event":"l2cap_opened","psm":130}',
            '{"event":"l2cap_tx_prebuilt","bytes":40}',
        ],
        target_ssid="Wrong-SSID-5G",
    )
    assert r_wifi_fail.ok is False and "Wrong-SSID-5G" in r_wifi_fail.error_message

    raw_bin = tmp_path / "glasses-ble-bridge"
    raw_bin.write_bytes(b"raw")
    app_bin = tmp_path / "GlassesBLEBridge.app" / "Contents" / "MacOS" / "glasses-ble-bridge"
    app_bin.parent.mkdir(parents=True, exist_ok=True)
    app_bin.write_bytes(b"app")
    assert resolve_ble_bridge_path(str(raw_bin)) == app_bin
