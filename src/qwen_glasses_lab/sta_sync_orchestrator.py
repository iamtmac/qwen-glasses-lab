"""一键式「蓝牙 STA 局域网唤醒 ➔ 明文 HTTP WebDAV 只读增量同步」编排器。

零业务宿主耦合，支持任何上层应用直接调用。Wi-Fi 密码仅在单次调用内存中用于构造蓝牙 CBOR 帧，
绝不写入日志、游标或磁盘配置文件。
"""

from __future__ import annotations

import json
import secrets
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import GlassesKitConfig
from .gcsp_protocol import (
    ChannelId,
    NameSpace,
    PayloadDataType,
    RequestType,
    build_command_frame_v1,
    cbor_loads,
    parse_frame_v1,
)
from .webfs_readonly_client import SyncCursorStore, WebFSReadOnlyClient
from .wifi_credentials import WifiCredentialStore


def resolve_ble_bridge_path(configured: str = "") -> Path:
    """解析蓝牙桥接可执行路径：优先选择带 Info.plist 签名的 .app 包（确保 macOS launchd 后台 TCC 蓝牙权限生效）。"""
    if configured:
        p = Path(configured)
        if p.name == "glasses-ble-bridge" and "GlassesBLEBridge.app" not in p.parts:
            app_sibling = p.parent / "GlassesBLEBridge.app" / "Contents" / "MacOS" / "glasses-ble-bridge"
            if app_sibling.exists():
                return app_sibling
        return p
    app_default = Path("swift_bridge/GlassesBLEBridge.app/Contents/MacOS/glasses-ble-bridge")
    if app_default.exists():
        return app_default
    return Path("swift_bridge/glasses-ble-bridge")


@dataclass
class StaWakeResult:
    """蓝牙 STA 唤醒眼镜联网后的解析回执。"""

    ok: bool
    ip: str = ""
    port: int = 0
    error_code: int = -1
    random_b: str = ""
    ssid: str = ""
    error_message: str = ""
    raw_events_count: int = 0


@dataclass
class StaSyncSummary:
    """端到端 STA + WebDAV 只读增量同步结果摘要。"""

    ok: bool
    mode: str = "ble_sta"
    wake_result: Optional[StaWakeResult] = None
    remote_dirs: List[str] = field(default_factory=list)
    downloaded: List[str] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    error_message: str = ""


def parse_sta_wake_events(jsonl_lines: List[str], *, target_ssid: str = "") -> StaWakeResult:
    """从 glasses-ble-bridge JSONL 输出中解析 ns=6 cmd=0x02 的眼镜局域网 IP 与动态端口，并输出精准分层诊断。"""
    events_count = 0
    bt_state: Optional[int] = None
    bt_auth: Optional[int] = None
    discovered = False
    l2cap_opened = False
    tx_sent = False

    for line in jsonl_lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue
        events_count += 1
        ev_type = evt.get("event")
        if ev_type == "bt_state":
            bt_state = evt.get("state")
            bt_auth = evt.get("authorization")
        elif ev_type == "discovered":
            discovered = True
        elif ev_type in ("l2cap_opened", "l2cap_open", "gcsp_ver_neg_rx"):
            l2cap_opened = True
        elif ev_type in ("l2cap_tx", "l2cap_tx_prebuilt"):
            tx_sent = True

        if ev_type == "l2cap_rx" and evt.get("ns") == NameSpace.SET_WIFI and evt.get("cmd") == 2:
            raw_hex = evt.get("hex", "")
            if not raw_hex:
                continue
            try:
                frame = parse_frame_v1(bytes.fromhex(raw_hex), has_command_header=True)
                obj = cbor_loads(frame.payload)
                if isinstance(obj, dict):
                    err = int(obj.get("errorCode", -1))
                    ip = str(obj.get("IP", "") or "")
                    port = int(obj.get("port", 0) or 0)
                    random_b = str(obj.get("randomB", "") or "")
                    wifi_obj = obj.get("wifi") if isinstance(obj.get("wifi"), dict) else {}
                    ssid = str(wifi_obj.get("ssid", "") or "")
                    return StaWakeResult(
                        ok=(err == 0 and bool(ip) and port > 0),
                        ip=ip,
                        port=port,
                        error_code=err,
                        random_b=random_b,
                        ssid=ssid,
                        error_message="" if err == 0 else f"眼镜配网失败（errorCode={err}，请核对 Wi-Fi「{target_ssid or ssid}」名称与密码）",
                        raw_events_count=events_count,
                    )
            except Exception as exc:
                return StaWakeResult(
                    ok=False,
                    error_message=f"解析 ns=6 cmd=0x02 回包失败: {exc}",
                    raw_events_count=events_count,
                )

    if bt_state is None:
        msg = "Mac 后台蓝牙未响应（未触发 bt_state，请确认通过已授权的 GlassesBLEBridge.app 运行）"
    elif bt_auth is not None and bt_auth != 3:
        msg = f"Mac 蓝牙权限未授予（authorization={bt_auth}，请在系统设置 → 隐私与安全性 → 蓝牙中放行 GlassesBLEBridge）"
    elif bt_state != 5:
        msg = f"Mac 蓝牙未开启（state={bt_state}），请打开蓝牙后重试"
    elif not discovered:
        msg = "未搜索到千问眼镜蓝牙信号（请确认眼镜已开机、靠近 Mac 且未被手机强占连接）"
    elif l2cap_opened and tx_sent:
        ssid_hint = f"「{target_ssid}」" if target_ssid else ""
        msg = f"已连上眼镜蓝牙并下发配网指令，但眼镜未能加入 Wi-Fi{ssid_hint}（请核对 Wi-Fi 名称拼写与密码是否正确）"
    else:
        msg = "超时未收到眼镜 ns=6 cmd=0x02 局域网建联回执（请确认眼镜已开机且未占用连接）"

    return StaWakeResult(
        ok=False,
        error_message=msg,
        raw_events_count=events_count,
    )


def wake_glasses_sta_lan(
    *,
    bridge_bin: Path,
    ssid: str,
    password: str,
    frequency_mhz: int = 5220,
    business_id: int = 3,
    wifi_type: int = 1,
    timeout_seconds: int = 25,
) -> StaWakeResult:
    """调用本地 CoreBluetooth 桥发送 ns=6 cmd=0x02 唤醒眼镜加入指定局域网 Wi-Fi。"""
    if not bridge_bin.exists():
        return StaWakeResult(ok=False, error_message=f"未找到蓝牙桥可执行文件: {bridge_bin}")
    if not ssid.strip():
        return StaWakeResult(ok=False, error_message="未提供局域网 Wi-Fi SSID")

    payload = {
        "ssid": ssid.strip(),
        "password": password,
        "frequency": int(frequency_mhz),
        "rssi": -50,
        "isEncrypted": 1 if password else 0,
        "businessID": int(business_id),
        "wifiType": int(wifi_type),
        "randomA": secrets.token_hex(16),
        "traceID": f"kit_sta_{secrets.token_hex(6)}",
    }
    frame_hex = build_command_frame_v1(
        NameSpace.SET_WIFI,
        0x02,
        payload,
        channel_id=ChannelId.MESSAGE,
        msg_id=0x40,
        req_type=RequestType.REQUEST,
        payload_type=PayloadDataType.CBOR_DATA,
    ).hex().upper()

    proc = subprocess.run(
        [str(bridge_bin), "--tx-hex", frame_hex, "--timeout", str(int(timeout_seconds))],
        capture_output=True,
        text=True,
        timeout=int(timeout_seconds) + 15,
        check=False,
    )
    lines = (proc.stdout or "").splitlines()
    result = parse_sta_wake_events(lines, target_ssid=ssid.strip())
    if not result.ok and proc.returncode != 0 and not result.error_message:
        result.error_message = f"bridge exited with code {proc.returncode}"
    return result


def sync_via_ble_sta(
    config: GlassesKitConfig,
    *,
    ssid: Optional[str] = None,
    password: str = "",
    local_dir: Optional[Path] = None,
    cursor_path: Optional[Path] = None,
    max_dirs: Optional[int] = None,
    wifi_credential_store: Optional[WifiCredentialStore] = None,
    remember_wifi: bool = False,
) -> StaSyncSummary:
    """完整执行：蓝牙 STA 唤醒 ➔ 明文 WebDAV PROPFIND ➔ 只读增量同步到本地目录（可选接入 0600 Wi-Fi 凭证复用）。"""
    cred_summary = wifi_credential_store.summary(ssid or config.preferred_ssid or "") if wifi_credential_store else {}
    target_ssid = (ssid or config.preferred_ssid or cred_summary.get("default_ssid") or "").strip()
    effective_password = password
    if wifi_credential_store is not None:
        if remember_wifi and target_ssid and effective_password:
            wifi_credential_store.save(target_ssid, effective_password)
        elif not effective_password and target_ssid:
            effective_password = wifi_credential_store.get_password(target_ssid)
    bridge_path = resolve_ble_bridge_path(config.bridge_binary_path)
    wake = wake_glasses_sta_lan(
        bridge_bin=bridge_path,
        ssid=target_ssid,
        password=effective_password,
        frequency_mhz=config.sync_policy.sta_frequency_mhz,
        business_id=config.sync_policy.sta_business_id,
        wifi_type=config.sync_policy.sta_wifi_type,
        timeout_seconds=config.sync_policy.ble_timeout_seconds,
    )
    if not wake.ok:
        return StaSyncSummary(ok=False, wake_result=wake, error_message=wake.error_message)

    dest_dir = Path(local_dir or Path(config.storage_dir) / "webfs")
    c_path = Path(cursor_path or Path(config.storage_dir) / "webfs_cursor.json")
    cursor = SyncCursorStore(c_path)

    remote_root = config.sync_policy.webfs_root_path or "/DCIM/AliCamera"
    downloaded: List[str] = []
    skipped: List[str] = []
    remote_dirs: List[str] = []

    with WebFSReadOnlyClient(
        wake.ip,
        port=wake.port,
        proto="dav",
        root_path=remote_root,
    ) as client:
        entries = client.propfind(remote_root, depth="1")
        sub_dirs = [e.path for e in entries if e.is_dir and e.path.rstrip("/") != remote_root.rstrip("/")]
        remote_dirs = sub_dirs
        if max_dirs is not None and max_dirs > 0:
            sub_dirs = sub_dirs[:max_dirs]
        for sub in sub_dirs:
            folder_name = sub.rstrip("/").rsplit("/", 1)[-1]
            res = client.sync_incremental(
                dest_dir / folder_name,
                cursor,
                remote_root=sub,
                depth="1",
            )
            downloaded.extend(res["downloaded"])
            skipped.extend(res["skipped"])

    return StaSyncSummary(
        ok=True,
        wake_result=wake,
        remote_dirs=remote_dirs,
        downloaded=downloaded,
        skipped=skipped,
    )
