"""局域网直连（BLE STA）多 Wi-Fi 凭证安全隔离存储（0600 私有文件，零明文回显）。

职责边界：
- 仅在用户显式允许时保存 Wi-Fi SSID 与密码至独立的 `0600` 权限 JSON 文件，与普通公开配置 `config.json` 彻底物理隔离；
- 支持按 SSID 保存多套 Wi-Fi 凭证（例如办公网络 / 家庭网络自动切换记忆）；
- 所有对外摘要方法严禁返回任何明文密码，仅返回已保存的 SSID 列表与布尔状态。
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List


class WifiCredentialStore:
    """独立于 config.json 的私有 Wi-Fi 凭证存储器（权限强制 0600）。"""

    def __init__(self, secret_path: Path) -> None:
        self.path = Path(secret_path)

    def _load(self) -> Dict[str, Any]:
        if not self.path.exists():
            return {"default_ssid": "", "profiles": {}, "updated_at": 0.0}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return {"default_ssid": "", "profiles": {}, "updated_at": 0.0}
            profiles_raw = raw.get("profiles")
            profiles: Dict[str, str] = {}
            if isinstance(profiles_raw, dict):
                for k, v in profiles_raw.items():
                    ks = str(k or "").strip()
                    if ks and isinstance(v, str) and v:
                        profiles[ks] = v
            default_ssid = str(raw.get("default_ssid") or "").strip()
            if default_ssid and default_ssid not in profiles:
                default_ssid = next(iter(profiles.keys()), "")
            return {
                "default_ssid": default_ssid,
                "profiles": profiles,
                "updated_at": float(raw.get("updated_at") or 0.0),
            }
        except Exception:
            return {"default_ssid": "", "profiles": {}, "updated_at": 0.0}

    def _write(self, data: Dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def save(self, ssid: str, password: str) -> Dict[str, Any]:
        """保存指定 SSID 的密码并设为默认 Wi-Fi，仅返回脱敏摘要。"""
        clean_ssid = str(ssid or "").strip()
        clean_pwd = str(password or "")
        if not clean_ssid or not clean_pwd:
            return self.summary(clean_ssid)
        store = self._load()
        profiles = dict(store.get("profiles") or {})
        profiles[clean_ssid] = clean_pwd
        store["default_ssid"] = clean_ssid
        store["profiles"] = profiles
        store["updated_at"] = time.time()
        self._write(store)
        return self.summary(clean_ssid)

    def get_password(self, ssid: str = "") -> str:
        """按 SSID 取回已保存密码（未指定时回退 default_ssid）；仅限内部配网调用，严禁打印日志。"""
        store = self._load()
        profiles = store.get("profiles") or {}
        target = str(ssid or "").strip() or str(store.get("default_ssid") or "").strip()
        if not target:
            return ""
        return str(profiles.get(target) or "")

    def clear(self, ssid: str = "") -> Dict[str, Any]:
        """清除指定 SSID 或全部已保存的 Wi-Fi 凭证。"""
        clean_ssid = str(ssid or "").strip()
        if not clean_ssid:
            if self.path.exists():
                try:
                    self.path.unlink()
                except OSError:
                    self._write({"default_ssid": "", "profiles": {}, "updated_at": time.time()})
            return self.summary("")
        store = self._load()
        profiles = dict(store.get("profiles") or {})
        profiles.pop(clean_ssid, None)
        if not profiles:
            if self.path.exists():
                try:
                    self.path.unlink()
                except OSError:
                    pass
            return self.summary("")
        if store.get("default_ssid") == clean_ssid:
            store["default_ssid"] = next(iter(profiles.keys()), "")
        store["profiles"] = profiles
        store["updated_at"] = time.time()
        self._write(store)
        return self.summary(store["default_ssid"])

    def summary(self, active_ssid: str = "") -> Dict[str, Any]:
        """返回零明文的安全摘要，供 UI 与状态接口展示。"""
        store = self._load()
        profiles = store.get("profiles") or {}
        saved_ssids: List[str] = sorted(profiles.keys())
        default_ssid = str(store.get("default_ssid") or (saved_ssids[0] if saved_ssids else ""))
        check_ssid = str(active_ssid or "").strip() or default_ssid
        return {
            "has_saved_password": bool(saved_ssids),
            "active_ssid_saved": bool(check_ssid and check_ssid in profiles),
            "saved_ssids": saved_ssids,
            "default_ssid": default_ssid,
        }
