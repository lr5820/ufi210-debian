#!/usr/bin/env python3
"""Lightweight LuCI-style web UI for UFI103S Debian (stdlib only)."""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import html
import ipaddress
import json
import os
import pty
import re
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, "/usr/local/lib/ufi103s")
import nasmount as smb  # noqa: E402
import storagemode  # noqa: E402
import ssdmode  # noqa: E402
import upgrade_common as uc  # noqa: E402
import wifimgr  # noqa: E402

STATIC_DIR = Path("/usr/local/share/ufi103s-web")
AUTH_FILE = Path("/etc/ufi103s-web-auth.json")
LISTEN = os.environ.get("UFI103S_WEB_ADDR", "0.0.0.0")
PORT = int(os.environ.get("UFI103S_WEB_PORT", "8080"))
SESSION_HOURS = 8
FACTORY_RESET_FLAG = uc.STATE_DIR / "factory_reset"

_STATUS_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="ufi-status")
_STATIC_CACHE: dict[str, dict] = {}
_STATIC_CACHE_LOCK = threading.Lock()


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def load_auth() -> dict:
    with open(AUTH_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def verify_password(username: str, password: str, auth: dict) -> bool:
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        auth["salt"].encode("ascii"),
        int(auth["iterations"]),
    ).hex()
    return hmac.compare_digest(username, auth["username"]) and hmac.compare_digest(
        dk, auth["hash"]
    )


def make_session(username: str, csrf: str, secret: str) -> str:
    payload = {
        "u": username,
        "exp": int(time.time()) + SESSION_HOURS * 3600,
        "csrf": csrf,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(secret.encode("ascii"), raw, hashlib.sha256).hexdigest()
    return b64url_encode(raw) + "." + sig


def verify_session(token: str, secret: str) -> dict | None:
    try:
        payload_b64, sig = token.split(".", 1)
        raw = b64url_decode(payload_b64)
        want = hmac.new(secret.encode("ascii"), raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, want):
            return None
        payload = json.loads(raw.decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        if not payload.get("u") or not payload.get("csrf"):
            return None
        return payload
    except Exception:
        return None


def client_allowed(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr.split("%", 1)[0])
    except ValueError:
        return False
    return bool(ip.is_loopback or ip.is_private or ip.is_link_local)


def read_text(path: str, default: str = "") -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return default


def _which(name: str, fallback: str) -> str:
    return shutil.which(name) or fallback


def _run_text(args, timeout: float = 3.0):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
    except Exception as exc:
        return 127, "", str(exc)


_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_BT_MAC_RE = re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2}){5}$")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text or "").replace("\r", "").replace("\x08", "")


def _clean_output(text: str) -> str:
    lines = [line.rstrip() for line in _strip_ansi(text).splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


def _btctl_path() -> str:
    return _which("bluetoothctl", "/usr/bin/bluetoothctl")


def _parse_bt_show(text: str) -> dict:
    clean = _clean_output(text)

    def field(name: str) -> str:
        m = re.search(rf"^[ \t]*{re.escape(name)}:\s*(.+?)\s*$", clean, re.M)
        return m.group(1).strip() if m else ""

    def flag(name: str) -> bool:
        return field(name).lower() == "yes"

    m = re.search(r"Controller\s+([0-9A-Fa-f:]{17})", clean)
    controller = m.group(1).upper() if m else ""
    powered_raw = field("Powered")
    return {
        "controller": controller,
        "name": field("Name"),
        "alias": field("Alias"),
        "powered": powered_raw.lower() == "yes" if powered_raw else False,
        "discoverable": flag("Discoverable"),
        "pairable": flag("Pairable"),
        "discovering": flag("Discovering"),
        "power_state": field("PowerState"),
    }


def _bt_info(mac: str) -> dict | None:
    rc, out, err = _run_text([_btctl_path(), "info", mac], timeout=5)
    clean = _clean_output((out or "") + "\n" + (err or ""))
    if rc != 0 or "not available" in clean.lower():
        return None

    def flag(name: str) -> bool:
        m = re.search(
            rf"^[ \t]*{re.escape(name)}:\s*(yes|no)\s*$", clean, re.M | re.I
        )
        return bool(m and m.group(1).lower() == "yes")

    def field(name: str) -> str:
        m = re.search(rf"^[ \t]*{re.escape(name)}:\s*(.+?)\s*$", clean, re.M)
        return m.group(1).strip() if m else ""

    if "Connected:" not in clean and "Paired:" not in clean:
        return None
    return {
        "mac": mac.upper(),
        "name": field("Name") or field("Alias"),
        "alias": field("Alias"),
        "paired": flag("Paired"),
        "bonded": flag("Bonded"),
        "trusted": flag("Trusted"),
        "blocked": flag("Blocked"),
        "connected": flag("Connected"),
    }


def _bt_error_summary(text: str) -> str:
    clean = _clean_output(text)
    lines = [line.strip() for line in clean.splitlines() if line.strip()]
    for line in lines:
        low = line.lower()
        if any(
            key in low
            for key in (
                "failed",
                "error",
                "not available",
                "timeout",
                "refused",
                "not ready",
                "not found",
            )
        ):
            return line[:240]
    return lines[-1][:240] if lines else ""


def _rfkill_devices() -> list[dict]:
    out = []
    try:
        entries = sorted(Path("/sys/class/rfkill").glob("rfkill*"))
    except OSError:
        entries = []
    for p in entries:
        out.append(
            {
                "dev": p.name,
                "type": read_text(p / "type"),
                "name": read_text(p / "name"),
                "soft": read_text(p / "soft") == "1",
                "hard": read_text(p / "hard") == "1",
            }
        )
    return out


def _ipv4_addrs() -> dict:
    res = {}
    rc, out, _ = _run_text(["ip", "-o", "-4", "addr", "show"], timeout=2)
    if rc != 0:
        return res
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "inet":
            iface = parts[1].split("@", 1)[0]
            res.setdefault(iface, []).append(parts[3])
    return res


def _local_interface(local_ip: str) -> str:
    if not local_ip:
        return ""
    rc, out, _ = _run_text(["ip", "-o", "addr", "show"], timeout=2)
    if rc != 0:
        return ""
    want = local_ip.split("%", 1)[0]
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] in ("inet", "inet6"):
            iface = parts[1].split("@", 1)[0]
            addr = parts[3].split("/", 1)[0].split("%", 1)[0]
            if addr == want:
                return iface
    return ""


def _iface_is_wireless(name: str, path: Path) -> bool:
    if name.startswith(("wl", "wlan")):
        return True
    try:
        return (path / "wireless").exists() or (path / "phy80211").exists()
    except OSError:
        return False


def collect_wifi_status(
    management_via_wifi: bool = False, management_interface: str = ""
) -> dict:
    rf = _rfkill_devices()
    wlan_rf = [d for d in rf if d["type"] == "wlan"]
    ipv4 = _ipv4_addrs()
    ifaces = []
    fallback_ifaces = []
    active_wifi = False
    try:
        net_entries = sorted(Path("/sys/class/net").iterdir())
    except OSError:
        net_entries = []
    for p in net_entries:
        name = p.name
        if name == "lo":
            continue
        oper = read_text(p / "operstate", "unknown")
        carrier = read_text(p / "carrier", "") == "1"
        wireless = _iface_is_wireless(name, p)
        addrs = ipv4.get(name, [])
        info = {
            "name": name,
            "wireless": wireless,
            "operstate": oper,
            "carrier": carrier,
            "addresses": addrs,
        }
        if wireless:
            ifaces.append(info)
            if (oper == "up" and (carrier or addrs)) or addrs:
                active_wifi = True
        elif oper == "up" and carrier and addrs:
            fallback_ifaces.append(name)

    present = bool(ifaces or wlan_rf)
    if wlan_rf:
        enabled = any((not d["soft"]) and (not d["hard"]) for d in wlan_rf)
        hard_blocked = any(d["hard"] for d in wlan_rf)
        soft_blocked = all(d["soft"] for d in wlan_rf)
    else:
        enabled = any(i["operstate"] == "up" for i in ifaces)
        hard_blocked = False
        soft_blocked = False

    primary = ifaces[0] if ifaces else None
    mode = ""
    ssid = ""
    if primary:
        rc, out, _ = _run_text(["iw", "dev", primary["name"], "info"], timeout=2)
        if rc == 0:
            for line in out.splitlines():
                parts = line.strip().split(None, 1)
                if len(parts) != 2:
                    continue
                if parts[0] == "type":
                    mode = {
                        "managed": "STA",
                        "station": "STA",
                        "AP": "AP",
                        "ap": "AP",
                        "monitor": "Monitor",
                        "adhoc": "Ad-hoc",
                    }.get(parts[1].strip(), parts[1].strip())
                elif parts[0] == "ssid":
                    ssid = parts[1].strip()

    only_wifi = bool(enabled and active_wifi and not fallback_ifaces)
    lock_via_management = bool(enabled and management_via_wifi)
    blocked_reason = ""
    if not present:
        blocked_reason = "未检测到 WiFi 设备"
    elif hard_blocked:
        blocked_reason = "WiFi 被硬件开关阻止"
    elif lock_via_management:
        blocked_reason = "当前通过 WiFi 访问管理页面，禁止关闭 WiFi（即使 USB 在线）"
    elif enabled and only_wifi:
        blocked_reason = f"当前设备仅通过 WiFi（{mode or 'WiFi'}）联网，关闭 WiFi 将失去管理连接"
    return {
        "present": present,
        "enabled": bool(enabled),
        "hard_blocked": hard_blocked,
        "soft_blocked": soft_blocked,
        "only_wifi": only_wifi,
        "management_via_wifi": management_via_wifi,
        "management_interface": management_interface,
        "active": bool(active_wifi),
        "interface": primary["name"] if primary else "",
        "addresses": primary["addresses"] if primary else [],
        "mode": mode,
        "ssid": ssid,
        "fallback_interfaces": fallback_ifaces,
        "blocked_reason": blocked_reason,
        "can_toggle": bool(
            present
            and not hard_blocked
            and not (enabled and (only_wifi or management_via_wifi))
        ),
    }


def collect_bt_status() -> dict:
    rf = _rfkill_devices()
    bt_rf = [d for d in rf if d["type"] == "bluetooth"]
    adapters = []
    try:
        adapters = sorted(p.name for p in Path("/sys/class/bluetooth").glob("hci*"))
    except OSError:
        pass
    present = bool(adapters or bt_rf)
    if bt_rf:
        rf_enabled = any(not (d["soft"] or d["hard"]) for d in bt_rf)
        hard_blocked = any(d["hard"] for d in bt_rf)
        soft_blocked = all(d["soft"] for d in bt_rf)
    else:
        rf_enabled = bool(adapters)
        hard_blocked = False
        soft_blocked = False

    show = {}
    if present and not hard_blocked and (rf_enabled or not bt_rf):
        rc, out, err = _run_text([_btctl_path(), "show"], timeout=3)
        if rc == 0:
            show = _parse_bt_show((out or "") + "\n" + (err or ""))
    if show:
        powered = bool(show.get("powered"))
        enabled = bool(rf_enabled and powered)
    else:
        powered = bool(rf_enabled)
        enabled = bool(rf_enabled)

    _, service_state, _ = _run_text(["systemctl", "is-active", "bluetooth"], timeout=2)
    return {
        "present": bool(present),
        "enabled": bool(enabled),
        "hard_blocked": hard_blocked,
        "soft_blocked": soft_blocked,
        "adapter": adapters[0] if adapters else "",
        "address": show.get("controller", ""),
        "name": show.get("name", ""),
        "alias": show.get("alias", ""),
        "powered": powered,
        "discoverable": bool(show.get("discoverable", False)),
        "pairable": bool(show.get("pairable", False)),
        "discovering": bool(show.get("discovering", False)),
        "service_active": service_state == "active",
        "blocked_reason": (
            "未检测到蓝牙适配器"
            if not present
            else "蓝牙被硬件开关阻止" if hard_blocked else ""
        ),
        "can_toggle": bool(present and not hard_blocked),
    }


def set_wifi_enabled(
    enabled: bool, management_via_wifi: bool = False, management_interface: str = ""
) -> tuple[bool, str, dict]:
    st = collect_wifi_status(management_via_wifi, management_interface)
    if not st["present"]:
        return False, "未检测到 WiFi 设备", st
    if st["hard_blocked"]:
        return False, "WiFi 被硬件开关阻止", st
    if not enabled and management_via_wifi:
        return (
            False,
            st["blocked_reason"]
            or "当前通过 WiFi 访问管理页面，禁止关闭 WiFi（即使 USB 在线）",
            st,
        )
    if not enabled and st["only_wifi"]:
        return False, st["blocked_reason"] or "当前仅通过 WiFi 连接，禁止关闭 WiFi", st
    state = "on" if enabled else "off"
    rc, out, err = _run_text([_which("nmcli", "/usr/bin/nmcli"), "radio", "wifi", state], timeout=8)
    if rc != 0:
        rc2, out2, err2 = _run_text(
            [_which("rfkill", "/usr/sbin/rfkill"), "unblock" if enabled else "block", "wifi"],
            timeout=5,
        )
        if rc2 != 0:
            return False, err or err2 or out or out2 or "切换 WiFi 失败", collect_wifi_status()
    deadline = time.time() + 3.0
    st2 = collect_wifi_status()
    while st2["enabled"] != enabled and time.time() < deadline:
        time.sleep(0.2)
        st2 = collect_wifi_status()
    if st2["enabled"] != enabled:
        return False, "WiFi 状态切换未生效", st2
    return True, "WiFi 已开启" if enabled else "WiFi 已关闭", st2


def set_bt_enabled(enabled: bool) -> tuple[bool, str, dict]:
    st = collect_bt_status()
    if not st["present"]:
        return False, "未检测到蓝牙适配器", st
    if st["hard_blocked"]:
        return False, "蓝牙被硬件开关阻止", st
    rfkill = _which("rfkill", "/usr/sbin/rfkill")
    btctl = _btctl_path()
    if enabled:
        rc, out, err = _run_text([rfkill, "unblock", "bluetooth"], timeout=5)
        if rc != 0:
            return False, err or out or "解除蓝牙禁用失败", collect_bt_status()
        _run_text([_which("systemctl", "/usr/bin/systemctl"), "start", "bluetooth"], timeout=6)
        deadline = time.time() + 4.0
        st2 = collect_bt_status()
        while not st2["enabled"] and time.time() < deadline:
            _run_text([btctl, "power", "on"], timeout=5)
            time.sleep(0.5)
            st2 = collect_bt_status()
        if not st2["enabled"]:
            return False, "蓝牙开启未生效", st2
        return True, "蓝牙已开启", st2
    _run_text([btctl, "scan", "off"], timeout=3)
    with _BT_SCAN_LOCK:
        _BT_SCAN_STATE.update(
            {"running": False, "until": 0.0, "error": "", "id": _BT_SCAN_STATE.get("id", 0) + 1}
        )
    _run_text([btctl, "power", "off"], timeout=6)
    rc, out, err = _run_text([rfkill, "block", "bluetooth"], timeout=5)
    if rc != 0:
        return False, err or out or "禁用蓝牙失败", collect_bt_status()
    deadline = time.time() + 3.0
    st2 = collect_bt_status()
    while st2["enabled"] and time.time() < deadline:
        time.sleep(0.2)
        st2 = collect_bt_status()
    if st2["enabled"]:
        return False, "蓝牙关闭未生效", st2
    return True, "蓝牙已关闭", st2


_BT_SCAN_LOCK = threading.Lock()
_BT_SCAN_STATE = {
    "running": False,
    "started_at": 0.0,
    "until": 0.0,
    "seconds": 0,
    "error": "",
    "id": 0,
}


def _bt_scan_public() -> dict:
    with _BT_SCAN_LOCK:
        state = dict(_BT_SCAN_STATE)
    if state["running"]:
        state["remaining"] = max(0, int(round(state["until"] - time.time())))
    else:
        state["remaining"] = 0
    return state


def _bt_scan_worker(seconds: int, scan_id: int) -> None:
    err = ""
    btctl = _btctl_path()
    try:
        r = subprocess.run(
            [btctl, "--timeout", str(seconds), "scan", "on"],
            capture_output=True,
            text=True,
            timeout=seconds + 10,
        )
        out = _clean_output((r.stdout or "") + "\n" + (r.stderr or ""))
        if r.returncode != 0:
            err = out[-240:] or f"扫描失败（退出码 {r.returncode}）"
            try:
                subprocess.run(
                    [btctl, "scan", "off"], capture_output=True, text=True, timeout=3
                )
            except Exception:
                pass
    except subprocess.TimeoutExpired:
        err = "扫描超时"
        try:
            subprocess.run(
                [btctl, "scan", "off"], capture_output=True, text=True, timeout=3
            )
        except Exception:
            pass
    except Exception as exc:
        err = f"扫描失败: {exc}"
    finally:
        with _BT_SCAN_LOCK:
            if _BT_SCAN_STATE.get("id") == scan_id:
                _BT_SCAN_STATE.update({"running": False, "until": 0.0, "error": err})


def start_bt_scan(seconds: int = 12) -> tuple[bool, str, dict]:
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        seconds = 12
    seconds = max(5, min(30, seconds))
    st = collect_bt_status()
    if not st["present"]:
        return False, "未检测到蓝牙适配器", _bt_scan_public()
    if not st["enabled"]:
        return False, "蓝牙已关闭，请先开启蓝牙", _bt_scan_public()
    with _BT_SCAN_LOCK:
        if _BT_SCAN_STATE["running"]:
            return True, "扫描已在进行中", dict(_BT_SCAN_STATE)
        now = time.time()
        scan_id = int(_BT_SCAN_STATE.get("id", 0)) + 1
        _BT_SCAN_STATE.update(
            {
                "running": True,
                "started_at": now,
                "until": now + seconds,
                "seconds": seconds,
                "error": "",
                "id": scan_id,
            }
        )
    threading.Thread(
        target=_bt_scan_worker, args=(seconds, scan_id), daemon=True
    ).start()
    return True, f"开始扫描附近蓝牙设备（约 {seconds} 秒）", _bt_scan_public()


def _bluealsa_cli_path() -> str:
    return _which("bluealsa-cli", "/usr/bin/bluealsa-cli")


def _bluealsa_list_pcms() -> list[str]:
    rc, out, err = _run_text([_bluealsa_cli_path(), "list-pcms"], timeout=4)
    if rc != 0:
        return []
    paths = []
    for line in _clean_output((out or "") + "\n" + (err or "")).splitlines():
        path = line.strip()
        if path.startswith("/org/bluealsa/") and path not in paths:
            paths.append(path)
    return paths


def _bluealsa_pcm_for_mac(mac: str, paths: list[str] | None = None) -> str:
    tag = ("dev_" + (mac or "").replace(":", "_")).upper()
    if paths is None:
        paths = _bluealsa_list_pcms()
    matches = [p for p in paths if f"/{tag}/" in p.upper()]
    if not matches:
        return ""
    sinks = [p for p in matches if p.lower().endswith("/sink")]
    preferred = [p for p in sinks if "/a2dpsrc/" in p.lower()]
    return (preferred or sinks or matches)[0]


def _codec_names(text: str) -> list[str]:
    names = []
    for token in (text or "").split():
        name = token.split(":", 1)[0].strip()
        if not name or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", name):
            continue
        if name not in names:
            names.append(name)
    return names


def _parse_bluealsa_info(text: str, pcm_path: str = "") -> dict | None:
    clean = _clean_output(text)

    def kv(name: str) -> str:
        m = re.search(rf"^[ \t]*{re.escape(name)}:\s*(.+?)\s*$", clean, re.M)
        return m.group(1).strip() if m else ""

    if not kv("Transport") and not kv("Device"):
        return None
    available = _codec_names(kv("Available codecs"))
    selected_names = _codec_names(kv("Selected codec"))
    selected = selected_names[0] if selected_names else ""
    volume_text = kv("Volume")
    vol_match = re.search(r"L:\s*(-?\d+)", volume_text)
    volume = int(vol_match.group(1)) if vol_match else None
    if volume is not None:
        volume = max(0, min(127, volume))
    volume_percent = round(volume * 100 / 127) if volume is not None else None
    muted_text = kv("Muted") or kv("Mute")
    return {
        "pcm_path": pcm_path,
        "sequence": kv("Sequence"),
        "transport": kv("Transport"),
        "mode": kv("Mode"),
        "running": kv("Running").lower() == "true",
        "format": kv("Format"),
        "channels": kv("Channels"),
        "sampling": kv("Sampling") or kv("Rate"),
        "channel_map": kv("Channel Map") or kv("ChannelMap"),
        "available_codecs": available,
        "selected_codec": selected,
        "delay": kv("Delay"),
        "delay_adjustment": kv("DelayAdjustment") or kv("Delay Adjustment"),
        "soft_volume": kv("SoftVolume").lower() == "true",
        "volume": volume,
        "volume_percent": volume_percent,
        "volume_text": volume_text,
        "muted": "true" in muted_text.lower(),
        "muted_text": muted_text,
    }


def _bluealsa_info(mac: str = "", pcm_path: str = "") -> dict | None:
    path = pcm_path or _bluealsa_pcm_for_mac(mac)
    if not path:
        return None
    rc, out, err = _run_text([_bluealsa_cli_path(), "info", path], timeout=4)
    if rc != 0:
        return None
    return _parse_bluealsa_info((out or "") + "\n" + (err or ""), path)


def collect_bt_devices() -> list[dict]:
    btctl = _btctl_path()

    def query(args: list[str]) -> str:
        rc, out, err = _run_text([btctl] + args, timeout=4)
        if rc != 0:
            return ""
        return _clean_output((out or "") + "\n" + (err or ""))

    def prop_set(name: str) -> set:
        result = set()
        for line in query(["devices", name]).splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0] == "Device":
                mac = parts[1].upper()
                if _BT_MAC_RE.fullmatch(mac):
                    result.add(mac)
        return result

    names = {}
    for line in query(["devices"]).splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) >= 2 and parts[0] == "Device":
            mac = parts[1].upper()
            if not _BT_MAC_RE.fullmatch(mac):
                continue
            name = parts[2].strip() if len(parts) > 2 else ""
            names[mac] = name

    paired = prop_set("Paired")
    bonded = prop_set("Bonded")
    trusted = prop_set("Trusted")
    connected = prop_set("Connected")
    for mac in paired | bonded | trusted | connected:
        names.setdefault(mac, "")

    pcm_paths = None
    devices = []
    for mac, name in names.items():
        dev = {
            "mac": mac,
            "name": name or mac,
            "paired": mac in paired,
            "bonded": mac in bonded,
            "trusted": mac in trusted,
            "connected": mac in connected,
        }
        if mac in connected:
            if pcm_paths is None:
                pcm_paths = _bluealsa_list_pcms()
            pcm_path = _bluealsa_pcm_for_mac(mac, pcm_paths)
            if pcm_path:
                audio = _bluealsa_info(pcm_path=pcm_path)
                if audio:
                    dev["bluealsa"] = audio
        devices.append(dev)
    devices.sort(
        key=lambda d: (
            not d["connected"],
            not d["paired"],
            (d["name"] or d["mac"]).lower(),
            d["mac"],
        )
    )
    return devices


def _bt_pty_write(fd: int, line: str) -> None:
    os.write(fd, (line + "\r").encode("utf-8", "replace"))


def _bt_pair_with_agent(mac: str, timeout: float = 45.0) -> tuple[bool, str]:
    btctl = _btctl_path()
    master_fd = slave_fd = -1
    proc = None
    started = False
    result = None
    try:
        master_fd, slave_fd = pty.openpty()
        proc = subprocess.Popen(
            [btctl, "--agent", "DisplayYesNo"],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
            start_new_session=True,
        )
        os.close(slave_fd)
        slave_fd = -1
        deadline = time.time() + timeout
        pending = ""
        while time.time() < deadline:
            if proc.poll() is not None and not pending:
                break
            try:
                readable, _, _ = select.select([master_fd], [], [], 0.2)
            except (OSError, ValueError):
                break
            if not readable:
                continue
            try:
                data = os.read(master_fd, 4096)
            except OSError:
                break
            if not data:
                break
            pending = (pending + data.decode("utf-8", "replace"))[-12000:]
            clean = _strip_ansi(pending)
            if not started:
                if "[bluetoothctl]" in clean or "Agent registered" in clean:
                    started = True
                    _bt_pty_write(master_fd, "pairable on")
                    time.sleep(0.25)
                    _bt_pty_write(master_fd, f"pair {mac}")
                    pending = ""
                continue
            if "Pairing successful" in clean or "Paired: yes" in clean:
                result = (True, "配对成功")
                break
            fail_match = re.search(
                r"(Failed to pair[^\n]*|Failed[^\n]*|org\.bluez\.Error\.[^\n]*|"
                r"AuthenticationFailed[^\n]*|PIN or Key Missing[^\n]*|"
                r"Device [0-9A-Fa-f:]+ not available[^\n]*|"
                r"Connection attempt failed[^\n]*|Page Timeout[^\n]*)",
                clean,
            )
            if fail_match:
                result = (False, "配对失败：" + fail_match.group(1).strip())
                break
            if re.search(
                r"(?i)(Enter PIN code|Enter passkey|Request PIN code)", clean
            ):
                result = (False, "设备要求输入 PIN 码，网页暂不支持该配对方式")
                break
            if re.search(
                r"(?i)(\(yes/no\)|yes/no\s*:?|Confirm passkey|"
                r"Authorize service|Request confirmation)",
                clean,
            ):
                _bt_pty_write(master_fd, "yes")
                pending = ""
        if result is None:
            result = (False, "配对超时或未完成，请在设备上确认后重试")
        if started:
            try:
                _bt_pty_write(master_fd, "pairable off")
                time.sleep(0.1)
                _bt_pty_write(master_fd, "quit")
                time.sleep(0.2)
            except OSError:
                pass
        return result
    except Exception as exc:
        return False, f"启动配对失败: {exc}"
    finally:
        if slave_fd >= 0:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if master_fd >= 0:
            try:
                os.close(master_fd)
            except OSError:
                pass


def bt_device_action(action: str, mac: str) -> tuple[bool, str]:
    action = (action or "").strip().lower()
    mac = (mac or "").strip().upper()
    if not _BT_MAC_RE.fullmatch(mac):
        return False, "MAC 地址格式错误"
    if action not in ("pair", "connect", "disconnect", "remove"):
        return False, "不支持的操作"
    st = collect_bt_status()
    if not st["present"]:
        return False, "未检测到蓝牙适配器"
    if not st["enabled"]:
        return False, "蓝牙已关闭，请先开启蓝牙"

    btctl = _btctl_path()
    if action == "pair":
        info = _bt_info(mac)
        if info and info.get("paired"):
            return False, "设备已经配对"
        ok, message = _bt_pair_with_agent(mac)
        if ok:
            _run_text([btctl, "trust", mac], timeout=6)
        return ok, message

    info = _bt_info(mac)
    if info is None:
        return False, "未找到该蓝牙设备，请先扫描"
    if action == "connect":
        if not info.get("paired"):
            return False, "设备尚未配对，请先配对"
        if info.get("connected"):
            return True, "设备已经连接"
        rc, out, err = _run_text([btctl, "connect", mac], timeout=25)
        info2 = _bt_info(mac)
        if info2 and info2.get("connected"):
            return True, "连接成功"
        summary = _bt_error_summary((out or "") + "\n" + (err or ""))
        return False, "连接失败" + (f"：{summary}" if summary else "")

    if action == "disconnect":
        if not info.get("connected"):
            return True, "设备当前未连接"
        _run_text([btctl, "disconnect", mac], timeout=15)
        info2 = _bt_info(mac)
        if info2 is None or not info2.get("connected"):
            return True, "已断开连接"
        return False, "断开失败"

    if action == "remove":
        if info.get("connected"):
            _run_text([btctl, "disconnect", mac], timeout=15)
            time.sleep(0.3)
        rc, out, err = _run_text([btctl, "remove", mac], timeout=10)
        info2 = _bt_info(mac)
        if info2 is None or not info2.get("paired"):
            return True, "已移除设备"
        summary = _bt_error_summary((out or "") + "\n" + (err or ""))
        return False, "移除失败" + (f"：{summary}" if summary else "")

    return False, "不支持的操作"


def set_bt_alias(alias: str) -> tuple[bool, str]:
    alias = (alias or "").strip()
    if not alias:
        return False, "适配器名称不能为空"
    if len(alias) > 48:
        return False, "适配器名称不能超过 48 个字符"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in alias):
        return False, "适配器名称包含非法字符"
    st = collect_bt_status()
    if not st["present"]:
        return False, "未检测到蓝牙适配器"
    if not st["enabled"]:
        return False, "蓝牙已关闭，请先开启蓝牙"
    rc, out, err = _run_text([_btctl_path(), "system-alias", alias], timeout=6)
    clean = _clean_output((out or "") + "\n" + (err or ""))
    st2 = collect_bt_status()
    if st2.get("alias") == alias:
        return True, f"适配器名称已修改为 {alias}"
    if rc == 0 and "failed" not in clean.lower():
        return True, f"适配器名称已修改为 {alias}"
    summary = _bt_error_summary(clean)
    return False, "修改适配器名称失败" + (f"：{summary}" if summary else "")


def _bt_audio_target(mac: str) -> tuple[bool, str, str]:
    mac = (mac or "").strip().upper()
    if not _BT_MAC_RE.fullmatch(mac):
        return False, "MAC 地址格式错误", ""
    st = collect_bt_status()
    if not st["present"]:
        return False, "未检测到蓝牙适配器", ""
    if not st["enabled"]:
        return False, "蓝牙已关闭，请先开启蓝牙", ""
    info = _bt_info(mac)
    if info is None:
        return False, "未找到该蓝牙设备，请先扫描", ""
    if not info.get("connected"):
        return False, "设备当前未连接", ""
    pcm_path = _bluealsa_pcm_for_mac(mac)
    if not pcm_path:
        return False, "该设备没有可用的 BlueALSA 音频通道", ""
    return True, "", pcm_path


def set_bt_codec(mac: str, codec: str) -> tuple[bool, str]:
    codec = (codec or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,15}", codec):
        return False, "编解码器名称格式错误"
    ok, message, pcm_path = _bt_audio_target(mac)
    if not ok:
        return False, message
    audio = _bluealsa_info(pcm_path=pcm_path)
    if audio is None:
        return False, "无法读取 BlueALSA 音频信息"
    available = audio.get("available_codecs") or []
    match = next((c for c in available if c.lower() == codec.lower()), "")
    if not match:
        suffix = f"（可用：{', '.join(available)}）" if available else ""
        return False, "设备不支持该编解码器" + suffix
    rc, out, err = _run_text(
        [_bluealsa_cli_path(), "codec", pcm_path, match], timeout=6
    )
    clean = _clean_output((out or "") + "\n" + (err or ""))
    audio2 = _bluealsa_info(pcm_path=pcm_path)
    if audio2 and str(audio2.get("selected_codec", "")).lower() == match.lower():
        return True, f"编解码器已设置为 {audio2.get('selected_codec') or match}"
    summary = _bt_error_summary(clean)
    return False, "设置编解码器失败" + (f"：{summary}" if summary else "")


def set_bt_volume(mac: str, volume) -> tuple[bool, str]:
    if isinstance(volume, bool):
        return False, "音量必须是 0～127 的整数"
    try:
        if isinstance(volume, float) and not volume.is_integer():
            raise ValueError
        vol = int(volume)
    except (TypeError, ValueError):
        return False, "音量必须是 0～127 的整数"
    if vol < 0 or vol > 127:
        return False, "音量范围必须是 0～127"
    ok, message, pcm_path = _bt_audio_target(mac)
    if not ok:
        return False, message
    audio = _bluealsa_info(pcm_path=pcm_path)
    if audio is None:
        return False, "无法读取 BlueALSA 音频信息"
    rc, out, err = _run_text(
        [_bluealsa_cli_path(), "volume", pcm_path, str(vol)], timeout=6
    )
    clean = _clean_output((out or "") + "\n" + (err or ""))
    audio2 = _bluealsa_info(pcm_path=pcm_path)
    if audio2 and audio2.get("volume") == vol:
        pct = audio2.get("volume_percent")
        suffix = f"（{pct}%）" if pct is not None else ""
        return True, f"音量已设置为 {vol}/127{suffix}"
    summary = _bt_error_summary(clean)
    return False, "设置音量失败" + (f"：{summary}" if summary else "")


MUSIC_DIR = "/srv/music"
MUSIC_CFG = Path("/etc/musicd.json")
MUSIC_MPD_ADDR = ("127.0.0.1", 6600)
MUSIC_AUDIO_EXTS = {
    ".mp3", ".flac", ".ogg", ".oga", ".opus", ".aac", ".wav", ".m4a", ".m4b",
}
_MUSIC_CFG_LOCK = threading.Lock()
_MUSIC_DUR_LOCK = threading.Lock()
_MUSIC_DUR_CACHE: dict = {"at": 0.0, "map": {}}


class MusicError(Exception):
    pass


def _music_audio(name: str) -> bool:
    return os.path.splitext(name)[1].lower() in MUSIC_AUDIO_EXTS


def _music_under(p: str, d: str) -> bool:
    if d == "/":
        return p.startswith("/")
    return p == d or p.startswith(d.rstrip("/") + "/")


def _music_config() -> dict:
    cfg = {"roots": [{"path": MUSIC_DIR}]}
    try:
        data = json.loads(MUSIC_CFG.read_text(encoding="utf-8"))
    except Exception:
        data = None
    if isinstance(data, dict) and isinstance(data.get("roots"), list):
        roots = []
        for r in data["roots"]:
            if not isinstance(r, dict):
                continue
            rp = str(r.get("path", "")).strip()
            if not rp or not os.path.isabs(rp):
                continue
            item = {"path": rp}
            link = str(r.get("link", "")).strip()
            if link:
                item["link"] = link
            roots.append(item)
        if roots:
            cfg["roots"] = roots
    if not any(os.path.normpath(r["path"]) == MUSIC_DIR for r in cfg["roots"]):
        cfg["roots"] = [{"path": MUSIC_DIR}] + cfg["roots"]
    return cfg


def _music_save_config(cfg: dict) -> None:
    MUSIC_CFG.parent.mkdir(parents=True, exist_ok=True)
    tmp = MUSIC_CFG.with_name(MUSIC_CFG.name + ".tmp")
    tmp.write_text(
        json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    os.chmod(tmp, 0o644)
    os.replace(tmp, MUSIC_CFG)


def _music_real_roots(cfg: dict) -> list[str]:
    out = []
    for r in cfg.get("roots", []):
        real = os.path.realpath(r["path"])
        if os.path.exists(real):
            out.append(real)
    return out


def _music_resolve(p: str, cfg: dict) -> tuple[str, bool]:
    if not p:
        return "", False
    real = os.path.realpath(p)
    return real, any(_music_under(real, rp) for rp in _music_real_roots(cfg))


def _mpd_quote(text: str) -> str:
    if any(ch in text for ch in ("\n", "\r", "\x00")):
        raise MusicError("文件名包含不支持的控制字符")
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _mpd_command(cmd: str, timeout: float = 4.0) -> list[str]:
    cmd = (cmd or "").strip()
    if not cmd or "\n" in cmd or "\r" in cmd:
        raise MusicError("无效的 MPD 命令")
    try:
        conn = socket.create_connection(MUSIC_MPD_ADDR, timeout=timeout)
    except OSError as exc:
        raise MusicError(f"无法连接 MPD：{exc}") from exc
    try:
        conn.settimeout(timeout)
        rf = conn.makefile("r", encoding="utf-8", errors="replace", newline="\n")
        try:
            greeting = rf.readline()
            if not greeting.startswith("OK MPD"):
                raise MusicError("MPD 握手失败")
            conn.sendall((cmd + "\n").encode("utf-8"))
            out = []
            while True:
                line = rf.readline()
                if line == "":
                    raise MusicError("MPD 连接中断")
                line = line.rstrip("\r\n")
                if line == "OK":
                    return out
                if line.startswith("ACK "):
                    raise MusicError(line[4:])
                out.append(line)
        finally:
            rf.close()
    except (OSError, TimeoutError) as exc:
        raise MusicError(f"MPD 通信失败：{exc}") from exc
    finally:
        conn.close()


def _mpd_parse_kv(lines: list[str]) -> dict:
    out = {}
    for line in lines:
        i = line.find(": ")
        if i > 0:
            out[line[:i]] = line[i + 2:]
    return out


def _music_status() -> dict:
    try:
        return _mpd_parse_kv(_mpd_command("status"))
    except MusicError as exc:
        return {"error": str(exc)}


def _music_playlist() -> list[dict]:
    try:
        lines = _mpd_command("playlistinfo")
    except MusicError:
        return []
    out = []
    cur: dict = {}
    for line in lines:
        if line.startswith("file: ") and cur:
            out.append(cur)
            cur = {}
        i = line.find(": ")
        if i > 0:
            cur[line[:i]] = line[i + 2:]
    if cur:
        out.append(cur)
    return out


def _music_durations() -> dict:
    with _MUSIC_DUR_LOCK:
        cached = dict(_MUSIC_DUR_CACHE["map"])
        if cached and time.time() - _MUSIC_DUR_CACHE["at"] < 10:
            return cached
    try:
        lines = _mpd_command("listallinfo", timeout=8.0)
    except MusicError:
        return cached
    m = {}
    file = ""
    for line in lines:
        if line.startswith("file: "):
            file = line[6:]
        elif file and line.startswith("Time: "):
            try:
                m[file] = float(line[6:].strip())
            except ValueError:
                pass
        elif file and line.startswith("duration: "):
            if file not in m:
                try:
                    m[file] = float(line[10:].strip())
                except ValueError:
                    pass
    with _MUSIC_DUR_LOCK:
        _MUSIC_DUR_CACHE["at"] = time.time()
        _MUSIC_DUR_CACHE["map"] = m
    return dict(m)


def _music_to_mpd_path(p: str, cfg: dict) -> str:
    clean = os.path.normpath(p)
    if clean == MUSIC_DIR:
        raise MusicError("不能播放目录")
    if clean.startswith(MUSIC_DIR + "/"):
        return clean[len(MUSIC_DIR) + 1:]
    for r in cfg.get("roots", []):
        link = r.get("link") or ""
        if not link:
            continue
        rp = os.path.normpath(r["path"])
        if _music_under(clean, rp):
            rel = os.path.relpath(clean, rp)
            lrel = os.path.relpath(link, MUSIC_DIR)
            return os.path.join(lrel, rel)
    raise MusicError("文件不在音乐目录内")


def _music_to_mpd_dir(p: str, cfg: dict) -> str:
    clean = os.path.normpath(p)
    if clean == MUSIC_DIR:
        return ""
    if clean.startswith(MUSIC_DIR + "/"):
        return clean[len(MUSIC_DIR) + 1:]
    for r in cfg.get("roots", []):
        link = r.get("link") or ""
        if not link:
            continue
        rp = os.path.normpath(r["path"])
        if _music_under(clean, rp):
            rel = os.path.relpath(clean, rp)
            lrel = os.path.relpath(link, MUSIC_DIR)
            return os.path.join(lrel, rel)
    raise MusicError("目录不在音乐目录内")


def _music_update_db() -> None:
    try:
        _mpd_command("update")
    except MusicError:
        pass


def _music_scan(path: str, cfg: dict) -> None:
    real, ok = _music_resolve(path, cfg)
    if not ok:
        raise MusicError("目录不在允许范围")
    if not os.path.isdir(real):
        raise MusicError("不是目录")
    rel = _music_to_mpd_dir(real, cfg)
    cmd = "update" if not rel else "update " + _mpd_quote(rel)
    try:
        _mpd_command(cmd, timeout=6.0)
    except MusicError as exc:
        if "already" not in str(exc).lower():
            raise
    deadline = time.time() + 120
    while time.time() < deadline:
        st = _music_status()
        if st.get("error"):
            raise MusicError(st["error"])
        if "updating_db" not in st:
            with _MUSIC_DUR_LOCK:
                _MUSIC_DUR_CACHE["at"] = 0.0
                _MUSIC_DUR_CACHE["map"] = {}
            return
        time.sleep(0.3)
    raise MusicError("扫描超时，仍在后台进行")


def _music_list(path: str) -> dict:
    cfg = _music_config()
    if not path:
        roots = []
        for r in cfg["roots"]:
            disp = r.get("link") or r["path"]
            roots.append(
                {
                    "name": os.path.basename(r["path"].rstrip("/")) or r["path"],
                    "path": disp,
                    "real": r["path"],
                }
            )
        return {"ok": True, "path": "", "roots": roots}
    clean = os.path.normpath(path)
    real, ok = _music_resolve(clean, cfg)
    if not ok:
        return {"ok": False, "error": "目录不在允许范围"}
    if not os.path.isdir(real):
        return {"ok": False, "error": "目录不存在"}
    try:
        ents = list(os.scandir(real))
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    durs = _music_durations()
    dirs = []
    files = []
    for e in ents:
        name = e.name
        if name.startswith("."):
            continue
        full = os.path.join(clean, name)
        try:
            is_dir = e.is_dir(follow_symlinks=True)
        except OSError:
            is_dir = False
        if is_dir:
            dirs.append({"name": name, "path": full})
        elif _music_audio(name):
            try:
                size = e.stat(follow_symlinks=True).st_size
            except OSError:
                size = 0
            dur = 0.0
            try:
                mp = _music_to_mpd_path(full, cfg)
                dur = float(durs.get(mp, 0.0) or 0.0)
            except MusicError:
                pass
            item = {"name": name, "path": full, "size": size}
            if dur:
                item["dur"] = dur
            files.append(item)
    dirs.sort(key=lambda x: x["name"])
    files.sort(key=lambda x: x["name"])
    parent = "" if clean == MUSIC_DIR else os.path.dirname(clean)
    total = sum(float(f.get("dur", 0) or 0) for f in files)
    return {
        "ok": True,
        "path": clean,
        "parent": parent,
        "dirs": dirs,
        "files": files,
        "count": len(files),
        "total_secs": total,
        "home": clean == MUSIC_DIR,
    }


def _music_play(path: str, cfg: dict) -> None:
    real, ok = _music_resolve(path, cfg)
    if not ok:
        raise MusicError("文件不在允许范围")
    if not os.path.isfile(real):
        raise MusicError("不是可播放文件")
    dir_display = os.path.dirname(os.path.normpath(path))
    dir_real = os.path.dirname(real)
    try:
        names = sorted(
            name for name in os.listdir(dir_real)
            if _music_audio(name) and os.path.isfile(os.path.join(dir_real, name))
        )
    except OSError as exc:
        raise MusicError(str(exc)) from exc
    if not names:
        raise MusicError("目录里没有可播放文件")
    _mpd_command("clear")
    start = -1
    idx = 0
    base = os.path.basename(path)
    for name in names:
        try:
            mp = _music_to_mpd_path(os.path.join(dir_display, name), cfg)
        except MusicError:
            continue
        try:
            _mpd_command("add " + _mpd_quote(mp))
        except MusicError:
            continue
        if name == base:
            start = idx
        idx += 1
    if start < 0:
        raise MusicError("这个文件 mpd 无法播放（格式不受支持）")
    _mpd_command("play " + str(start))


def _music_play_dir(path: str, cfg: dict) -> None:
    real, ok = _music_resolve(path, cfg)
    if not ok:
        raise MusicError("目录不在允许范围")
    if not os.path.isdir(real):
        raise MusicError("不是目录")
    try:
        names = sorted(
            name for name in os.listdir(real)
            if _music_audio(name) and os.path.isfile(os.path.join(real, name))
        )
    except OSError as exc:
        raise MusicError(str(exc)) from exc
    if not names:
        raise MusicError("目录里没有可播放文件")
    clean = os.path.normpath(path)
    _mpd_command("clear")
    added = 0
    for name in names:
        try:
            mp = _music_to_mpd_path(os.path.join(clean, name), cfg)
        except MusicError:
            continue
        try:
            _mpd_command("add " + _mpd_quote(mp))
        except MusicError:
            continue
        added += 1
    if added == 0:
        raise MusicError("目录里没有 mpd 可播放的文件")
    _mpd_command("play 0")


def _music_player(action: str, path: str, value) -> dict:
    if value is None:
        value = 0
    if isinstance(value, bool) or not isinstance(value, int):
        raise MusicError("参数格式错误")
    cfg = _music_config()
    if action == "play":
        _music_play(path, cfg)
    elif action == "toggle":
        st = _music_status()
        if st.get("error"):
            raise MusicError(st["error"])
        state = st.get("state")
        if state == "play":
            _mpd_command("pause 1")
        elif state == "pause":
            _mpd_command("pause 0")
        else:
            _mpd_command("play")
    elif action == "pause":
        _mpd_command("pause 1")
    elif action == "resume":
        _mpd_command("pause 0")
    elif action == "stop":
        _mpd_command("stop")
    elif action == "next":
        _mpd_command("next")
    elif action == "prev":
        _mpd_command("previous")
    elif action == "volume":
        v = max(0, min(100, value))
        _mpd_command("setvol " + str(v))
    elif action == "seek":
        st = _music_status()
        if st.get("error"):
            raise MusicError(st["error"])
        if st.get("state") not in ("play", "pause"):
            raise MusicError("当前没有在播放，无法拖动进度")
        try:
            _mpd_command("seekcur " + str(value))
        except MusicError as exc:
            if "Not seekable" in str(exc):
                raise MusicError("这个文件不支持拖动进度（编码没有索引）") from exc
            raise
    elif action in ("random", "repeat", "single", "consume"):
        if value not in (0, 1):
            raise MusicError("参数格式错误")
        _mpd_command(action + " " + str(value))
    elif action == "playdir":
        _music_play_dir(path, cfg)
    elif action == "scan":
        _music_scan(path, cfg)
    else:
        raise MusicError("未知操作")
    return _music_status()


def _music_roots(action: str, path: str) -> dict:
    if action not in ("add", "remove"):
        raise MusicError("未知操作")
    with _MUSIC_CFG_LOCK:
        cfg = _music_config()
        if action == "add":
            p = (path or "").strip()
            if not p or not os.path.isabs(p):
                raise MusicError("请填写绝对路径")
            if not os.path.exists(p):
                raise MusicError("目录不存在")
            real = os.path.realpath(p)
            if not os.path.isdir(real):
                raise MusicError("不是目录")
            for rt in cfg["roots"]:
                if os.path.normpath(rt["path"]) == real:
                    raise MusicError("该目录已添加")
            if _music_under(real, MUSIC_DIR):
                cfg["roots"].append({"path": real})
            else:
                base = os.path.basename(real) or "ext"
                if base in ("/", ".", ""):
                    base = "ext"
                link = os.path.join(MUSIC_DIR, base)
                n = 1
                while os.path.lexists(link):
                    if os.path.islink(link) and os.readlink(link) == real:
                        break
                    n += 1
                    link = os.path.join(MUSIC_DIR, f"{base}_{n}")
                if not os.path.lexists(link):
                    try:
                        os.symlink(real, link)
                    except OSError as exc:
                        raise MusicError(f"创建符号链接失败：{exc}") from exc
                cfg["roots"].append({"path": real, "link": link})
            _music_save_config(cfg)
        else:
            p = (path or "").strip()
            if not p:
                raise MusicError("目录不在列表中")
            idx = -1
            for i, rt in enumerate(cfg["roots"]):
                disp = rt.get("link") or rt["path"]
                if (
                    os.path.normpath(disp) == os.path.normpath(p)
                    or os.path.normpath(rt["path"]) == os.path.normpath(p)
                ):
                    idx = i
                    break
            if idx < 0:
                raise MusicError("目录不在列表中")
            if os.path.normpath(cfg["roots"][idx]["path"]) == MUSIC_DIR:
                raise MusicError("默认目录不能删除")
            link = cfg["roots"][idx].get("link")
            if link:
                try:
                    os.unlink(link)
                except OSError:
                    pass
            cfg["roots"] = cfg["roots"][:idx] + cfg["roots"][idx + 1:]
            _music_save_config(cfg)
    _music_update_db()
    return cfg


def _music_state(full: bool) -> dict:
    st = _music_status()
    cur = {}
    try:
        cur = _mpd_parse_kv(_mpd_command("currentsong"))
    except MusicError:
        pass
    cfg = _music_config()
    resp = {
        "ok": bool(st.get("state")) and not st.get("error"),
        "error": st.get("error", ""),
        "music_dir": MUSIC_DIR,
        "state": st,
        "current": cur,
        "roots": cfg["roots"],
    }
    if full:
        resp["playlist"] = _music_playlist()
    return resp


def _safe_uc_status() -> dict:
    try:
        return uc.status_json()
    except Exception as exc:
        try:
            rel = uc.read_release()
        except Exception:
            rel = {}
        try:
            cur = uc.current_info()
        except Exception:
            cur = {}
        return {
            "release": rel,
            "current": cur,
            "pending": None,
            "failed": {},
            "last_upgrade": {},
            "boot_ok": False,
            "boot_tries": 0,
            "storage": {
                "usb_ready": False,
                "usb_state": "error",
                "usb_failure": str(exc),
                "usb_probe": {},
                "usb_mount": str(uc.usbstore.USB_MOUNT),
                "usb_mode": "emmc",
                "usb_mode_enabled": False,
                "usb_mode_uuid": "",
                "usb_mode_info": {},
                "usb_boot": {},
                "usb_fallback_active": False,
                "usb_fallback": {},
                "usb_warning": f"读取升级/存储状态失败：{exc}",
            },
        }


def _safe_ssd_status() -> dict:
    try:
        return ssdmode.status()
    except Exception as exc:
        return {
            "enabled": False,
            "state": "error",
            "warning": f"读取高性能外置存储状态失败：{exc}",
        }


def _safe_smb_status() -> dict:
    try:
        return smb.collect_status()
    except Exception as exc:
        return {
            "cifs": {
                "loaded": False,
                "module_available": False,
                "helper": "",
                "supported": False,
                "reason": f"读取 SMB 状态失败：{exc}",
            },
            "service": {"state": "unknown", "active": False},
            "shares": [],
        }


def _safe_wifi_status(
    management_via_wifi: bool = False, management_interface: str = ""
) -> dict:
    try:
        return collect_wifi_status(management_via_wifi, management_interface)
    except Exception as exc:
        return {
            "present": False,
            "enabled": False,
            "hard_blocked": False,
            "soft_blocked": False,
            "only_wifi": False,
            "management_via_wifi": management_via_wifi,
            "management_interface": management_interface,
            "active": False,
            "interface": "",
            "addresses": [],
            "mode": "",
            "ssid": "",
            "fallback_interfaces": [],
            "blocked_reason": f"读取 WiFi 状态失败：{exc}",
            "can_toggle": False,
            "error": str(exc),
        }


def _safe_bt_status() -> dict:
    try:
        return collect_bt_status()
    except Exception as exc:
        return {
            "present": False,
            "enabled": False,
            "hard_blocked": False,
            "soft_blocked": False,
            "adapter": "",
            "address": "",
            "name": "",
            "alias": "",
            "powered": False,
            "discoverable": False,
            "pairable": False,
            "discovering": False,
            "service_active": False,
            "blocked_reason": f"读取蓝牙状态失败：{exc}",
            "can_toggle": False,
            "error": str(exc),
        }


def collect_status(
    management_via_wifi: bool = False, management_interface: str = ""
) -> dict:
    mem = {}
    for line in read_text("/proc/meminfo").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            parts = v.strip().split()
            if parts and parts[0].isdigit():
                mem[k] = int(parts[0]) * 1024
    zram = {"present": Path("/sys/block/zram0").exists()}
    if zram["present"]:
        try:
            zram["disksize"] = int(read_text("/sys/block/zram0/disksize", "0") or 0)
        except ValueError:
            zram["disksize"] = 0
        try:
            vals = read_text("/sys/block/zram0/mm_stat", "").split()
            if len(vals) >= 3:
                zram["orig_size"] = int(vals[0])
                zram["compr_size"] = int(vals[1])
                zram["mem_used"] = int(vals[2])
        except (ValueError, IndexError):
            pass
        try:
            zram["algo"] = read_text("/sys/block/zram0/comp_algorithm", "").split("[")[-1].split("]")[0]
        except Exception:
            zram["algo"] = ""
    swap_total = swap_used = 0
    for line in read_text("/proc/swaps").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 5 and parts[0] == "/dev/zram0":
            try:
                # /proc/swaps: Filename Type Size(KiB) Used(KiB) Priority
                swap_total = int(parts[2]) * 1024
                swap_used = int(parts[3]) * 1024
            except ValueError:
                pass
    disks = {}
    for name, path in (("root", "/"), ("persist", "/mnt/ufi103s")):
        try:
            du = shutil.disk_usage(path)
            disks[name] = {"total": du.total, "used": du.used, "free": du.free}
        except OSError:
            disks[name] = None
    try:
        net = subprocess.run(
            ["ip", "-br", "addr"], capture_output=True, text=True, timeout=3
        ).stdout.strip().splitlines()
    except Exception:
        net = []
    uptime = 0.0
    try:
        uptime = float(read_text("/proc/uptime", "0").split()[0])
    except (ValueError, IndexError):
        pass
    os_info = {
        "name": "",
        "pretty_name": "",
        "version": "",
        "version_id": "",
        "codename": "",
        "debian_version": "",
    }
    for line in read_text("/etc/os-release").splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip().strip('"').strip("'")
        if key == "NAME":
            os_info["name"] = value
        elif key == "PRETTY_NAME":
            os_info["pretty_name"] = value
        elif key == "VERSION":
            os_info["version"] = value
        elif key == "VERSION_ID":
            os_info["version_id"] = value
        elif key == "VERSION_CODENAME":
            os_info["codename"] = value
    os_info["debian_version"] = read_text("/etc/debian_version").strip()
    mounts = []
    for line in read_text("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) >= 3 and (
            parts[1] in ("/", "/mnt/ufi103s")
            or parts[2] in ("squashfs", "f2fs", "overlay")
        ):
            mounts.append(" ".join(parts[:4]))
    f_uc = _STATUS_POOL.submit(_safe_uc_status)
    f_ssd = _STATUS_POOL.submit(_safe_ssd_status)
    f_smb = _STATUS_POOL.submit(_safe_smb_status)
    f_wifi = _STATUS_POOL.submit(
        _safe_wifi_status, management_via_wifi, management_interface
    )
    f_bt = _STATUS_POOL.submit(_safe_bt_status)

    data = f_uc.result()
    try:
        operation = storagemode.operation_status()
    except Exception:
        operation = {}
    data.setdefault("storage", {})["operation"] = operation
    data["storage"]["ssd"] = f_ssd.result()
    smb_state = f_smb.result()
    wifi_state = f_wifi.result()
    bt_state = f_bt.result()
    data.update(
        {
            "hostname": read_text("/proc/sys/kernel/hostname", "ufi103s"),
            "uptime": uptime,
            "memory": {
                "total": mem.get("MemTotal", 0),
                "available": mem.get("MemAvailable", mem.get("MemFree", 0)),
            },
            "zram": zram,
            "swap": {
                "total": swap_total,
                "used": swap_used,
                "free": max(0, swap_total - swap_used),
            },
            "disks": disks,
            "network": net,
            "os": os_info,
            "mounts": mounts,
            "wifi": wifi_state,
            "bluetooth": bt_state,
            "smb": smb_state,
        }
    )
    return data


def collect_time_info() -> dict:
    now_ts = time.time()
    dt = datetime.fromtimestamp(now_ts).astimezone()
    offset = int(dt.utcoffset().total_seconds()) if dt.utcoffset() else 0
    sign = "+" if offset >= 0 else "-"
    off = abs(offset)
    offset_text = f"UTC{sign}{off // 3600:02d}:{(off % 3600) // 60:02d}"
    ntp_synced = False
    try:
        if Path("/run/systemd/timesync/synchronized").exists():
            ntp_synced = True
        else:
            proc = subprocess.run(
                ["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
                capture_output=True,
                text=True,
                timeout=2,
            )
            ntp_synced = proc.returncode == 0 and proc.stdout.strip() == "yes"
    except Exception:
        pass
    return {
        "epoch": int(now_ts),
        "local_time": dt.strftime("%Y-%m-%d %H:%M:%S"),
        "utc_time": datetime.fromtimestamp(now_ts, timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
        "timezone": dt.tzname() or "UTC",
        "timezone_name": read_text("/etc/timezone", "").strip() or dt.tzname() or "UTC",
        "utc_offset": offset,
        "utc_offset_text": offset_text,
        "ntp_synced": bool(ntp_synced),
    }


LOG_MIN_LINES = 50
LOG_MAX_LINES = 3000
LOG_DEFAULT_LINES = 1000


def _parse_log_lines(raw) -> int | None:
    """Parse a log line limit; None means return all available lines."""
    if isinstance(raw, str) and raw.strip().lower() == "all":
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = LOG_DEFAULT_LINES
    return max(LOG_MIN_LINES, min(value, LOG_MAX_LINES))


def collect_logs(log_type: str, lines: int | str = LOG_DEFAULT_LINES) -> dict:
    limit = _parse_log_lines(lines)
    all_lines = limit is None
    now_ts = int(time.time())
    if log_type == "kernel":
        try:
            proc = subprocess.run(
                ["dmesg"], capture_output=True, text=True, timeout=10 if all_lines else 5
            )
        except FileNotFoundError as exc:
            raise RuntimeError("系统缺少 dmesg 命令") from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("读取内核日志超时") from exc
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"读取内核日志失败：{err[:200] or 'dmesg 返回错误'}")
        selected = proc.stdout.splitlines()
        if limit is not None:
            selected = selected[-limit:]
        title = "内核日志"
    else:
        journalctl = shutil.which("journalctl") or "/usr/bin/journalctl"
        cmd = [journalctl, "-b", "--no-pager", "-o", "short-iso"]
        if limit is not None:
            cmd.extend(["-n", str(limit)])
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=15 if all_lines else 8,
            )
        except FileNotFoundError as exc:
            raise RuntimeError("系统缺少 journalctl 命令") from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("读取系统日志超时") from exc
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"读取系统日志失败：{err[:200] or 'journalctl 返回错误'}")
        selected = proc.stdout.splitlines()
        if limit is not None:
            selected = selected[-limit:]
        title = "系统日志"
    return {
        "type": log_type,
        "title": title,
        "lines": "all" if all_lines else limit,
        "all": all_lines,
        "count": len(selected),
        "text": "\n".join(selected),
        "fetched_epoch": now_ts,
        "fetched_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now_ts)),
    }


def schedule_reboot(delay: float = 1.5) -> None:
    def _do():
        time.sleep(delay)
        os.sync()
        systemctl = shutil.which("systemctl") or "/usr/bin/systemctl"
        try:
            subprocess.run([systemctl, "reboot"], check=False, timeout=20)
        except Exception:
            traceback.print_exc()

    threading.Thread(target=_do, daemon=True).start()


def _etag_matches(header: str, etag: str) -> bool:
    for part in (header or "").split(","):
        token = part.strip()
        if token == "*" or token == etag or token.removeprefix("W/") == etag:
            return True
    return False


def _load_static_asset(filename: str) -> dict:
    path = STATIC_DIR / filename
    st = path.stat()
    sig = (st.st_mtime_ns, st.st_size)
    with _STATIC_CACHE_LOCK:
        cached = _STATIC_CACHE.get(filename)
        if cached and cached["sig"] == sig:
            return cached
    raw = path.read_bytes()
    etag = '"' + hashlib.sha256(raw).hexdigest()[:32] + '"'
    entry = {"sig": sig, "raw": raw, "etag": etag, "gz": None, "gz_etag": None}
    with _STATIC_CACHE_LOCK:
        _STATIC_CACHE[filename] = entry
    return entry


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "UFI103S-Web/1.0"
    sys_version = ""
    timeout = 15

    def log_message(self, fmt, *args):
        try:
            if fmt == '"%s" %s %s' and len(args) >= 2:
                requestline = str(args[0])
                status = str(args[1])
                parts = requestline.split()
                if len(parts) >= 2 and parts[0] == "GET" and status[:1] in ("2", "3"):
                    path = parts[1].split("?", 1)[0]
                    # Read-only UI polling endpoints are intentionally quiet.
                    if path == "/favicon.ico" or path.startswith("/api/"):
                        return
        except Exception:
            pass
        sys.stdout.write("%s - %s\n" % (self.address_string(), fmt % args))
        sys.stdout.flush()

    def do_GET(self):
        try:
            self._handle_get()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            traceback.print_exc()
            self._json({"ok": False, "error": "服务器内部错误"}, 500)

    def do_POST(self):
        # Mutating requests are not reused on keep-alive connections; this
        # also safely discards unread bodies on early 401/403/409 replies.
        self.close_connection = True
        try:
            self._handle_post()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            traceback.print_exc()
            try:
                self._json({"ok": False, "error": "服务器内部错误"}, 500)
            except Exception:
                pass

    def _client_ip(self):
        return self.client_address[0]

    def _accepts_gzip(self) -> bool:
        for part in (self.headers.get("Accept-Encoding", "") or "").split(","):
            bits = [b.strip() for b in part.strip().split(";")]
            if not bits or bits[0].lower() not in ("gzip", "x-gzip"):
                continue
            q = 1.0
            for param in bits[1:]:
                if param.lower().startswith("q="):
                    try:
                        q = float(param[2:])
                    except ValueError:
                        q = 0.0
            if q > 0:
                return True
        return False

    def _send(
        self,
        code: int,
        body: bytes,
        ctype: str,
        extra_headers=None,
        *,
        cache_control: str = "no-store",
        etag: str | None = None,
        vary: str | None = None,
        content_encoding: str | None = None,
    ):
        headers = list(extra_headers or [])
        have = {str(k).lower() for k, _ in headers}
        if etag and "etag" not in have:
            headers.append(("ETag", etag))
            have.add("etag")
        if content_encoding and "content-encoding" not in have:
            headers.append(("Content-Encoding", content_encoding))
            have.add("content-encoding")
        elif (
            body
            and len(body) >= 1024
            and "content-encoding" not in have
            and ctype.startswith(("text/", "application/javascript", "application/json"))
            and self._accepts_gzip()
        ):
            body = gzip.compress(body, compresslevel=6)
            headers.append(("Content-Encoding", "gzip"))
            have.add("content-encoding")
            if not vary:
                vary = "Accept-Encoding"
        if vary and "vary" not in have:
            headers.append(("Vary", vary))
            have.add("vary")
        self.send_response(code)
        if code == 304:
            self.send_header("Cache-Control", cache_control)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in headers:
                self.send_header(k, v)
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            return
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_control)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in headers:
            self.send_header(k, v)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, obj: dict, code: int = 200, extra_headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send(code, body, "application/json; charset=utf-8", extra_headers)

    def _html(self, body: bytes, code: int = 200, extra_headers=None):
        self._send(code, body, "text/html; charset=utf-8", extra_headers)

    def _static(self, filename: str, ctype: str):
        try:
            entry = _load_static_asset(filename)
        except OSError:
            self._json({"ok": False, "error": "not found"}, 404)
            return
        cacheable = filename.endswith((".css", ".js"))
        if not cacheable:
            self._send(200, entry["raw"], ctype)
            return
        inm = self.headers.get("If-None-Match", "")
        if self._accepts_gzip():
            gz = entry.get("gz")
            etag = entry.get("gz_etag")
            if gz is None or not etag:
                gz = gzip.compress(entry["raw"], compresslevel=6)
                etag = entry["etag"][:-1] + '-gz"'
                entry["gz"] = gz
                entry["gz_etag"] = etag
            if _etag_matches(inm, etag):
                self._send(
                    304, b"", ctype, cache_control="private, no-cache",
                    etag=etag, vary="Accept-Encoding",
                )
                return
            self._send(
                200, gz, ctype, cache_control="private, no-cache",
                etag=etag, vary="Accept-Encoding", content_encoding="gzip",
            )
            return
        etag = entry["etag"]
        if _etag_matches(inm, etag):
            self._send(
                304, b"", ctype, cache_control="private, no-cache",
                etag=etag, vary="Accept-Encoding",
            )
            return
        self._send(
            200, entry["raw"], ctype, cache_control="private, no-cache",
            etag=etag, vary="Accept-Encoding",
        )

    def _page_with_csrf(self, filename: str, sess: dict):
        path = STATIC_DIR / filename
        try:
            body = path.read_text(encoding="utf-8")
        except OSError:
            self._json({"ok": False, "error": "not found"}, 404)
            return
        csrf_js = "window.UFI_CSRF = " + json.dumps(sess.get("csrf", "")) + ";"
        body = body.replace(
            "<!--UFI_CSRF-->", "<script>" + csrf_js + "</script>", 1
        )
        self._html(body.encode("utf-8"))

    def _management_access(self):
        local_ip = ""
        try:
            local_ip = str(self.connection.getsockname()[0]).split("%", 1)[0]
        except Exception:
            pass
        iface = _local_interface(local_ip)
        via_wifi = False
        if iface:
            try:
                via_wifi = _iface_is_wireless(iface, Path("/sys/class/net") / iface)
            except OSError:
                via_wifi = False
        return local_ip, iface, via_wifi

    def _session(self):
        if not client_allowed(self._client_ip()):
            return None
        auth = load_auth()
        raw = self.headers.get("Cookie", "")
        if not raw:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            return None
        morsel = jar.get("ufi103s_session")
        if not morsel:
            return None
        return verify_session(morsel.value, auth["secret"])

    def _require_auth(self):
        sess = self._session()
        if not sess:
            self._json({"ok": False, "error": "未登录或会话已过期"}, 401)
            return None
        return sess

    def _require_csrf(self):
        sess = self._require_auth()
        if not sess:
            return None
        token = self.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(token, sess.get("csrf", "")):
            self._json({"ok": False, "error": "CSRF 校验失败"}, 403)
            return None
        return sess

    def _handle_get(self):
        if not client_allowed(self._client_ip()):
            self._html(b"Forbidden: only private/LAN clients are allowed.\n", 403)
            return
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/style.css":
            self._static("style.css", "text/css; charset=utf-8")
            return
        if path == "/dialog.js":
            self._static("dialog.js", "application/javascript; charset=utf-8")
            return
        if path == "/app.js":
            self._static("app.js", "application/javascript; charset=utf-8")
            return
        if path == "/nas.js":
            self._static("nas.js", "application/javascript; charset=utf-8")
            return
        if path == "/wifi.js":
            self._static("wifi.js", "application/javascript; charset=utf-8")
            return
        if path == "/bluetooth.js":
            self._static("bluetooth.js", "application/javascript; charset=utf-8")
            return
        if path == "/logs.js":
            self._static("logs.js", "application/javascript; charset=utf-8")
            return
        if path == "/login":
            if self._session():
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._static("login.html", "text/html; charset=utf-8")
            return
        if path == "/":
            if not self._session():
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._static("index.html", "text/html; charset=utf-8")
            return
        if path == "/music":
            sess = self._session()
            if not sess:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._page_with_csrf("music.html", sess)
            return
        if path == "/nas":
            sess = self._session()
            if not sess:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._page_with_csrf("nas.html", sess)
            return
        if path == "/wifi":
            sess = self._session()
            if not sess:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._page_with_csrf("wifi.html", sess)
            return
        if path == "/bluetooth":
            sess = self._session()
            if not sess:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._page_with_csrf("bluetooth.html", sess)
            return
        if path == "/logs":
            sess = self._session()
            if not sess:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._page_with_csrf("logs.html", sess)
            return
        if path == "/api/system/time":
            sess = self._require_auth()
            if not sess:
                return
            self._json({"ok": True, "data": collect_time_info()})
            return
        if path == "/api/logs":
            sess = self._require_auth()
            if not sess:
                return
            qs = parse_qs(parsed.query)
            log_type = qs.get("type", ["system"])[0]
            if log_type not in ("system", "kernel"):
                self._json({"ok": False, "error": "日志类型无效"}, 400)
                return
            lines = qs.get("lines", [str(LOG_DEFAULT_LINES)])[0]
            try:
                data = collect_logs(log_type, lines)
            except RuntimeError as exc:
                msg = str(exc)
                self._json(
                    {"ok": False, "error": msg},
                    504 if "超时" in msg else 500,
                )
                return
            self._json({"ok": True, "data": data})
            return
        if path == "/api/music/state":
            sess = self._require_auth()
            if not sess:
                return
            qs = parse_qs(parsed.query)
            full = qs.get("full", ["0"])[0] == "1"
            try:
                self._json(_music_state(full))
            except MusicError as exc:
                self._json({"ok": False, "error": str(exc)}, 409)
            return
        if path == "/api/music/list":
            sess = self._require_auth()
            if not sess:
                return
            qs = parse_qs(parsed.query)
            self._json(_music_list(qs.get("path", [""])[0]))
            return
        if path == "/api/music/roots":
            sess = self._require_auth()
            if not sess:
                return
            try:
                self._json({"ok": True, "roots": _music_config()["roots"]})
            except MusicError as exc:
                self._json({"ok": False, "error": str(exc)}, 409)
            return
        if path == "/api/bluetooth/devices":
            sess = self._require_auth()
            if not sess:
                return
            self._json(
                {
                    "ok": True,
                    "data": {
                        "devices": collect_bt_devices(),
                        "scan": _bt_scan_public(),
                    },
                }
            )
            return
        if path == "/api/smb":
            sess = self._require_auth()
            if not sess:
                return
            try:
                self._json({"ok": True, "data": smb.collect_status()})
            except smb.SmbError as exc:
                self._json({"ok": False, "error": str(exc)}, 409)
            return
        if path == "/api/wifi/config":
            sess = self._require_auth()
            if not sess:
                return
            local_ip, iface, via_wifi = self._management_access()
            st = collect_wifi_status(via_wifi, iface)
            warning = ""
            try:
                cfg = wifimgr.load_config()
            except wifimgr.WifiError as exc:
                warning = str(exc)
                cfg = wifimgr.default_config()
            self._json(
                {
                    "ok": True,
                    "data": {
                        "wifi": st,
                        "config": wifimgr.public_config(cfg),
                        "access": {
                            "local_ip": local_ip,
                            "interface": iface,
                            "via_wifi": via_wifi,
                        },
                        "warning": warning,
                    },
                }
            )
            return
        if path == "/api/status":
            sess = self._require_auth()
            if not sess:
                return
            local_ip, iface, via_wifi = self._management_access()
            data = collect_status(via_wifi, iface)
            data["access"] = {
                "local_ip": local_ip,
                "interface": iface,
                "via_wifi": via_wifi,
            }
            data["csrf"] = sess["csrf"]
            data["user"] = sess["u"]
            self._json({"ok": True, "data": data})
            return
        self._json({"ok": False, "error": "not found"}, 404)

    def _read_json_body(self, limit: int = 8192):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > limit:
            return None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    def _handle_post(self):
        if not client_allowed(self._client_ip()):
            self._json({"ok": False, "error": "只允许内网/私有地址访问"}, 403)
            return
        path = urlparse(self.path).path
        if path == "/api/login":
            body = self._read_json_body()
            if not isinstance(body, dict):
                self._json({"ok": False, "error": "请求格式错误"}, 400)
                return
            username = str(body.get("username", ""))
            password = str(body.get("password", ""))
            try:
                auth = load_auth()
            except Exception:
                self._json({"ok": False, "error": "认证配置不可用"}, 500)
                return
            if not verify_password(username, password, auth):
                time.sleep(0.5)
                self._json({"ok": False, "error": "用户名或密码错误"}, 401)
                return
            csrf = base64.urlsafe_b64encode(os.urandom(24)).decode("ascii").rstrip("=")
            token = make_session(username, csrf, auth["secret"])
            cookie = (
                f"ufi103s_session={token}; Path=/; HttpOnly; SameSite=Strict; "
                f"Max-Age={SESSION_HOURS * 3600}"
            )
            self._json({"ok": True}, extra_headers=[("Set-Cookie", cookie)])
            return

        if path == "/api/logout":
            cookie = "ufi103s_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
            self._json({"ok": True}, extra_headers=[("Set-Cookie", cookie)])
            return

        if path == "/api/status":
            sess = self._require_csrf()
            if not sess:
                return
            local_ip, iface, via_wifi = self._management_access()
            data = collect_status(via_wifi, iface)
            data["access"] = {
                "local_ip": local_ip,
                "interface": iface,
                "via_wifi": via_wifi,
            }
            data["csrf"] = sess["csrf"]
            data["user"] = sess["u"]
            self._json({"ok": True, "data": data})
            return

        if path == "/api/upgrade":
            sess = self._require_csrf()
            if not sess:
                return
            if ssdmode.pending_info():
                self._json(
                    {"ok": False, "error": "存在待应用的外置存储任务，请先重启设备或取消该任务"},
                    409,
                )
                return
            self._handle_upload()
            return

        if path in (
            "/api/storage-mode/enable",
            "/api/storage-mode/disable",
            "/api/storage-mode/migrate",
        ):
            sess = self._require_csrf()
            if not sess:
                return
            if uc.has_pending():
                self._json(
                    {"ok": False, "error": "存在待应用的升级包，请先重启升级或取消"},
                    409,
                )
                return
            if ssdmode.pending_info():
                self._json(
                    {"ok": False, "error": "存在待应用的外置存储任务，请先重启设备或取消该任务"},
                    409,
                )
                return
            action = path.rsplit("/", 1)[-1]
            force = False
            if action == "disable":
                body = self._read_json_body()
                if isinstance(body, dict):
                    force = bool(body.get("force"))
            try:
                result = storagemode.start_async(action, force=force)
            except storagemode.StorageModeError as exc:
                self._json({"ok": False, "error": str(exc)}, 409)
                return
            except Exception as exc:
                self._json({"ok": False, "error": f"无法启动存储模式任务：{exc}"}, 500)
                return
            print(f"storage-mode {action} requested force={force}", flush=True)
            self._json(result)
            return

        if path in (
            "/api/ssd-mode/enable",
            "/api/ssd-mode/disable",
            "/api/ssd-mode/migrate",
            "/api/ssd-mode/cancel",
        ):
            sess = self._require_csrf()
            if not sess:
                return
            action = path.rsplit("/", 1)[-1]
            if action != "cancel" and uc.has_pending():
                self._json(
                    {"ok": False, "error": "存在待应用的升级包，请先重启升级或取消"},
                    409,
                )
                return
            if storagemode.operation_status().get("state") == "running":
                self._json(
                    {"ok": False, "error": "U 盘存储模式任务正在进行，请等待完成后再操作"},
                    409,
                )
                return
            try:
                if action == "enable":
                    result = ssdmode.enable()
                elif action == "disable":
                    body = self._read_json_body()
                    force = bool(body.get("force")) if isinstance(body, dict) else False
                    result = ssdmode.disable(force=force)
                elif action == "migrate":
                    result = ssdmode.migrate()
                else:
                    result = ssdmode.cancel_pending()
            except ssdmode.SsdModeError as exc:
                self._json({"ok": False, "error": str(exc)}, 409)
                return
            except Exception as exc:
                self._json({"ok": False, "error": f"外置存储操作失败：{exc}"}, 500)
                return
            print(f"ssd-mode {action} requested", flush=True)
            self._json(result)
            return

        if path == "/api/upgrade/reboot":
            sess = self._require_csrf()
            if not sess:
                return
            pending = uc.pending_info()
            if not pending or not pending.get("payload_present"):
                self._json({"ok": False, "error": "没有待重启应用的升级包"}, 400)
                return
            payload_path = uc.pending_payload_path()
            try:
                payload_size = payload_path.stat().st_size if payload_path and payload_path.is_file() else -1
            except OSError:
                payload_size = -1
            if pending.get("size") != payload_size:
                self._json({"ok": False, "error": "暂存固件大小异常，请重新上传"}, 400)
                return
            print(
                f"upgrade reboot requested: version={pending.get('version')} "
                f"sha256={pending.get('sha256')}",
                flush=True,
            )
            self._json({"ok": True, "message": "设备即将重启并写入新系统"})
            schedule_reboot()
            return

        if path == "/api/upgrade/cancel":
            sess = self._require_csrf()
            if not sess:
                return
            removed = uc.cancel_pending()
            self._json({"ok": True, "removed": removed})
            return

        if path == "/api/wifi":
            sess = self._require_csrf()
            if not sess:
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or not isinstance(body.get("enabled"), bool):
                self._json({"ok": False, "error": "请求格式错误"}, 400)
                return
            local_ip, iface, via_wifi = self._management_access()
            ok, message, state = set_wifi_enabled(body["enabled"], via_wifi, iface)
            print(
                f"wifi toggle enabled={body['enabled']} via={iface or '-'} "
                f"via_wifi={via_wifi}: ok={ok} message={message}",
                flush=True,
            )
            if not ok:
                self._json(
                    {"ok": False, "error": message, "wifi": state},
                    409
                    if (
                        not body["enabled"]
                        and (state.get("only_wifi") or via_wifi)
                    )
                    else 500,
                )
                return
            self._json({"ok": True, "message": message, "wifi": state})
            return

        if path == "/api/wifi/manage":
            sess = self._require_csrf()
            if not sess:
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or not isinstance(body.get("action"), str):
                self._json({"ok": False, "error": "请求格式错误"}, 400)
                return
            action = body.get("action", "")
            try:
                if action == "scan":
                    networks = wifimgr.scan_networks()
                    print(f"wifi scan ok count={len(networks)}", flush=True)
                    self._json({"ok": True, "networks": networks})
                    return
                cfg = wifimgr.load_config()
                new_cfg, message, restart_required = wifimgr.apply_action(cfg, action, body)
                saved = wifimgr.save_config(new_cfg)
                print(
                    f"wifi manage action={action} mode={saved.get('mode')} "
                    f"restart={restart_required}",
                    flush=True,
                )
                self._json(
                    {
                        "ok": True,
                        "message": message,
                        "restart_required": bool(restart_required),
                        "data": {"config": wifimgr.public_config(saved)},
                    }
                )
            except wifimgr.WifiError as exc:
                self._json({"ok": False, "error": str(exc)}, 400)
            return

        if path == "/api/bluetooth":
            sess = self._require_csrf()
            if not sess:
                return
            body = self._read_json_body()
            if not isinstance(body, dict) or not isinstance(body.get("enabled"), bool):
                self._json({"ok": False, "error": "请求格式错误"}, 400)
                return
            ok, message, state = set_bt_enabled(body["enabled"])
            print(
                f"bluetooth toggle enabled={body['enabled']}: ok={ok} message={message}",
                flush=True,
            )
            if not ok:
                self._json(
                    {"ok": False, "error": message, "bluetooth": state},
                    409 if (not state.get("present") or state.get("hard_blocked")) else 500,
                )
                return
            self._json({"ok": True, "message": message, "bluetooth": state})
            return

        if path == "/api/bluetooth/scan":
            sess = self._require_csrf()
            if not sess:
                return
            body = self._read_json_body()
            if body is None:
                body = {}
            if not isinstance(body, dict):
                self._json({"ok": False, "error": "请求格式错误"}, 400)
                return
            ok, message, scan = start_bt_scan(body.get("seconds", 12))
            print(f"bluetooth scan start: ok={ok} message={message}", flush=True)
            if not ok:
                self._json(
                    {"ok": False, "error": message, "scan": scan},
                    409,
                )
                return
            self._json({"ok": True, "message": message, "scan": scan})
            return

        if path == "/api/bluetooth/device":
            sess = self._require_csrf()
            if not sess:
                return
            body = self._read_json_body()
            if not isinstance(body, dict):
                self._json({"ok": False, "error": "请求格式错误"}, 400)
                return
            action = str(body.get("action", ""))
            mac = str(body.get("mac", ""))
            ok, message = bt_device_action(action, mac)
            print(
                f"bluetooth device action={action} mac={mac}: ok={ok} message={message}",
                flush=True,
            )
            if not ok:
                code = 500 if any(k in message for k in ("失败", "超时", "未完成")) else 409
                self._json({"ok": False, "error": message}, code)
                return
            self._json({"ok": True, "message": message})
            return

        if path == "/api/bluetooth/alias":
            sess = self._require_csrf()
            if not sess:
                return
            body = self._read_json_body()
            if not isinstance(body, dict):
                self._json({"ok": False, "error": "请求格式错误"}, 400)
                return
            ok, message = set_bt_alias(str(body.get("alias", "")))
            print(f"bluetooth alias set: ok={ok} message={message}", flush=True)
            if not ok:
                code = 500 if "失败" in message else 409
                self._json({"ok": False, "error": message}, code)
                return
            self._json({"ok": True, "message": message})
            return

        if path == "/api/bluetooth/codec":
            sess = self._require_csrf()
            if not sess:
                return
            body = self._read_json_body()
            if not isinstance(body, dict):
                self._json({"ok": False, "error": "请求格式错误"}, 400)
                return
            ok, message = set_bt_codec(
                str(body.get("mac", "")), str(body.get("codec", ""))
            )
            print(f"bluetooth codec set: ok={ok} message={message}", flush=True)
            if not ok:
                code = 500 if any(k in message for k in ("失败", "超时")) else 409
                self._json({"ok": False, "error": message}, code)
                return
            self._json({"ok": True, "message": message})
            return

        if path == "/api/bluetooth/volume":
            sess = self._require_csrf()
            if not sess:
                return
            body = self._read_json_body()
            if not isinstance(body, dict):
                self._json({"ok": False, "error": "请求格式错误"}, 400)
                return
            ok, message = set_bt_volume(
                str(body.get("mac", "")), body.get("volume")
            )
            print(f"bluetooth volume set: ok={ok} message={message}", flush=True)
            if not ok:
                code = 500 if any(k in message for k in ("失败", "超时")) else 409
                self._json({"ok": False, "error": message}, code)
                return
            self._json({"ok": True, "message": message})
            return

        if path == "/api/smb":
            sess = self._require_csrf()
            if not sess:
                return
            body = self._read_json_body()
            if not isinstance(body, dict):
                self._json({"ok": False, "error": "请求格式错误"}, 400)
                return
            action = str(body.get("action", ""))
            try:
                if action == "save":
                    share = body.get("share")
                    if not isinstance(share, dict):
                        raise smb.SmbError("共享配置格式错误")
                    saved = smb.save_share(share)
                    print(
                        f"smb save id={saved['id']} enabled={saved['enabled']} "
                        f"source={saved['source']} -> {saved['mountpoint']}",
                        flush=True,
                    )
                    message = (
                        "SMB 共享已保存；守护服务将在数秒内自动处理挂载。"
                        if saved["enabled"]
                        else "SMB 共享已保存并禁用；守护服务将自动卸载该目录。"
                    )
                    self._json(
                        {
                            "ok": True,
                            "message": message,
                            "share": saved,
                            "data": smb.collect_status(),
                        }
                    )
                    return
                if action == "delete":
                    removed = smb.delete_share(str(body.get("id", "")))
                    print(
                        f"smb delete id={removed['id']} source={removed['source']} "
                        f"mountpoint={removed['mountpoint']}",
                        flush=True,
                    )
                    self._json(
                        {
                            "ok": True,
                            "message": "SMB 共享已删除；守护服务将自动卸载该目录。",
                            "data": smb.collect_status(),
                        }
                    )
                    return
                raise smb.SmbError("不支持的操作")
            except smb.SmbError as exc:
                print(
                    f"smb action={action} request failed: {exc}",
                    flush=True,
                )
                self._json({"ok": False, "error": str(exc)}, 400)
                return

        if path == "/api/music/player":
            sess = self._require_csrf()
            if not sess:
                return
            body = self._read_json_body()
            if not isinstance(body, dict):
                self._json({"ok": False, "error": "请求格式错误"}, 400)
                return
            try:
                state = _music_player(
                    str(body.get("action", "")),
                    str(body.get("path", "")),
                    body.get("value", 0),
                )
                self._json({"ok": True, "state": state})
            except MusicError as exc:
                print(
                    f"music player action={body.get('action')} error={exc}",
                    flush=True,
                )
                self._json({"ok": False, "error": str(exc)}, 409)
            return

        if path == "/api/music/roots":
            sess = self._require_csrf()
            if not sess:
                return
            body = self._read_json_body()
            if not isinstance(body, dict):
                self._json({"ok": False, "error": "请求格式错误"}, 400)
                return
            try:
                cfg = _music_roots(
                    str(body.get("action", "")), str(body.get("path", ""))
                )
                self._json({"ok": True, "roots": cfg["roots"]})
            except MusicError as exc:
                self._json({"ok": False, "error": str(exc)}, 409)
            return

        if path == "/api/factory-reset":
            sess = self._require_csrf()
            if not sess:
                return
            if uc.has_pending():
                self._json(
                    {"ok": False, "error": "存在待应用的升级包，请先重启升级或取消"},
                    409,
                )
                return
            if ssdmode.pending_info():
                self._json(
                    {"ok": False, "error": "存在待应用的外置存储任务，请先重启设备或取消该任务"},
                    409,
                )
                return
            try:
                flag = FACTORY_RESET_FLAG
                flag.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(flag), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="ascii") as f:
                    f.write(f"requested={int(time.time())}\n")
                    f.flush()
                    os.fsync(f.fileno())
                os.sync()
            except OSError as exc:
                self._json({"ok": False, "error": f"无法写入恢复出厂请求：{exc}"}, 500)
                return
            print("factory reset requested", flush=True)
            self._json({"ok": True, "message": "设备即将重启并恢复出厂设置"})
            schedule_reboot()
            return

        if path == "/api/reboot":
            sess = self._require_csrf()
            if not sess:
                return
            if uc.has_pending():
                self._json(
                    {"ok": False, "error": "存在待应用的升级包，请使用“重启并升级”"},
                    409,
                )
                return
            print("plain reboot requested", flush=True)
            self._json({"ok": True, "message": "设备即将重启"})
            schedule_reboot()
            return

        if path == "/api/fullboot":
            sess = self._require_csrf()
            if not sess:
                return
            if uc.has_pending():
                self._json(
                    {"ok": False, "error": "存在待应用的升级包，请先重启升级或取消"},
                    409,
                )
                return
            if ssdmode.pending_info():
                self._json(
                    {"ok": False, "error": "存在待应用的外置存储任务，请先重启设备或取消该任务"},
                    409,
                )
                return
            try:
                model = (
                    Path("/proc/device-tree/model")
                    .read_bytes()
                    .split(b"\0")[0]
                    .decode("utf-8", "replace")
                )
            except OSError:
                model = ""
            if "Lite v2" not in model:
                self._json(
                    {
                        "ok": False,
                        "error": "当前不是释放内存版启动（已在完整版阶段），请点普通重启返回",
                    },
                    409,
                )
                return
            script = "/usr/local/sbin/ufi103s-enter-fullboot"
            try:
                subprocess.Popen(
                    [script],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    close_fds=True,
                )
            except OSError as exc:
                self._json({"ok": False, "error": f"无法启动切换脚本：{exc}"}, 500)
                return
            print("fullboot switch requested", flush=True)
            self._json(
                {
                    "ok": True,
                    "message": "正在切换到含 Modem 的完整版并重启，设备将进入完整版初始化",
                }
            )
            return

        self._json({"ok": False, "error": "not found"}, 404)

    def _handle_upload(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= uc.HEADER_SIZE or length > uc.HEADER_SIZE + uc.SAFE_MAX_ROOTFS:
            self._json({"ok": False, "error": "上传大小不合法"}, 400)
            return
        if uc.has_pending():
            self._json({"ok": False, "error": "已有待重启的升级包，请先重启或取消"}, 409)
            return
        header_bytes = self.rfile.read(uc.HEADER_SIZE)
        if len(header_bytes) != uc.HEADER_SIZE:
            self._json({"ok": False, "error": "上传头不完整"}, 400)
            return
        try:
            header = uc.parse_header_bytes(header_bytes)
        except uc.UpgradeError as exc:
            self._json({"ok": False, "error": str(exc)}, 400)
            return
        if length != uc.HEADER_SIZE + int(header["size"]):
            self._json({"ok": False, "error": "上传大小与固件头不一致"}, 400)
            return
        stager = None
        try:
            stager = uc.Stager(header)
            stager.__enter__()
            remaining = int(header["size"])
            while remaining:
                chunk = self.rfile.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise uc.UpgradeError("上传连接提前中断")
                stager.write(chunk)
                remaining -= len(chunk)
            manifest = stager.finish()
            stager = None
            print(
                f"upgrade staged: version={manifest['version']} size={manifest['size']} "
                f"sha256={manifest['sha256']}",
                flush=True,
            )
            self._json({"ok": True, "manifest": manifest})
        except uc.UpgradeError as exc:
            if stager is not None:
                stager.abort()
            payload = {"ok": False, "error": str(exc)}
            if isinstance(exc, uc.RetryFallbackError):
                payload["retry_emmc"] = True
            self._json(payload, 409 if payload.get("retry_emmc") else 400)
        except OSError as exc:
            used_usb = stager is not None and getattr(stager, "storage", "") == "usb"
            if stager is not None:
                stager.abort()
            if used_usb:
                uc.mark_usb_failed(f"upload write failed: {exc}")
                self._json(
                    {
                        "ok": False,
                        "error": "U 盘写入失败，正在改用内置存储自动重试",
                        "retry_emmc": True,
                    },
                    503,
                )
            else:
                self._json({"ok": False, "error": f"写入失败: {exc}"}, 500)
        except Exception:
            if stager is not None:
                stager.abort()
            raise


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128


def main():
    host = LISTEN
    port = PORT
    if not Path("/mnt/ufi103s/upgrade").exists():
        sys.stderr.write("WARNING: /mnt/ufi103s/upgrade not present yet\n")
    httpd = Server((host, port), Handler)
    print(f"UFI103S web UI listening on http://{host}:{port}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
