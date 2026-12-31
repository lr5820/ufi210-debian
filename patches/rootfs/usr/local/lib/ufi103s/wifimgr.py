#!/usr/bin/env python3
"""Built-in wlan0 WiFi configuration management (STA / AP).

The web UI edits /etc/ufi103s-wifi.json.  The boot service
(ufi103s-wifi-boot.service) converts that file into NetworkManager keyfiles
and dnsmasq configuration before NetworkManager starts, so WiFi mode and AP
changes only take effect after a reboot.
"""

from __future__ import annotations

import copy
import json
import os
import re
import secrets
import subprocess
import tempfile
from pathlib import Path

CONFIG_PATH = Path("/etc/ufi103s-wifi.json")
NM_DIR = Path("/etc/NetworkManager/system-connections")
DNSMASQ_AP_PATH = Path("/etc/dnsmasq.d/ufi103s-ap.conf")
DNSMASQ_FILTER_PATH = Path("/etc/dnsmasq.d/ufi103s-netfilter.conf")
MODE_FILE = Path("/run/ufi103s/wifi-mode")

STA_UUID = "dba8507b-d288-47db-8f72-0c151d1b4f18"
AP_UUID = "7f0e2b4c-9a1d-4c67-8f3e-2d5a6b7c8d90"

DEFAULT_STA_ID = "wifi82"
DEFAULT_STA_SSID = "82"
DEFAULT_STA_PASSWORD = "gh186253."

DEFAULT_AP_SSID = "UFI"
DEFAULT_AP_CHANNEL = 6

# Automatic AP LAN parameters (not exposed in the UI; no firewall setup needed).
AP_IPV4_ADDR = "192.168.26.1"
AP_IPV4_CIDR = "192.168.26.1/24"
AP_IPV4_NET = "192.168.26.0/24"
AP_DHCP4_START = "192.168.26.100"
AP_DHCP4_END = "192.168.26.200"
AP_ULA_ADDR = "fd10:1035:2::1"
AP_ULA_CIDR = "fd10:1035:2::1/64"
AP_ULA_RANGE_START = "fd10:1035:2::100"
AP_ULA_RANGE_END = "fd10:1035:2::1ff"

ALLOWED_ENCRYPTIONS = ("wpa2", "open")
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
NM_STA_NAME = "ufi103s-wifi.nmconnection"
NM_AP_NAME = "ufi103s-wifi-ap.nmconnection"
LEGACY_NM_NAMES = (NM_STA_NAME, NM_AP_NAME, "wifi82.nmconnection")


class WifiError(ValueError):
    """User-facing WiFi configuration error."""


def default_config() -> dict:
    return {
        "version": 1,
        "mode": "sta",
        "sta": {
            "active_id": DEFAULT_STA_ID,
            "networks": [
                {
                    "id": DEFAULT_STA_ID,
                    "ssid": DEFAULT_STA_SSID,
                    "password": DEFAULT_STA_PASSWORD,
                }
            ],
        },
        "ap": {
            "ssid": DEFAULT_AP_SSID,
            "channel": DEFAULT_AP_CHANNEL,
            "encryption": "wpa2",
            "password": "",
            "hidden": False,
        },
    }


def _valid_ssid(ssid) -> bool:
    if not isinstance(ssid, str):
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in ssid):
        return False
    raw = ssid.encode("utf-8")
    return 1 <= len(raw) <= 32


def _valid_wpa_password(password) -> bool:
    if not isinstance(password, str):
        return False
    if not (8 <= len(password) <= 63):
        return False
    return all(0x20 <= ord(ch) <= 0x7E for ch in password)


def _valid_sta_password(password) -> bool:
    return password == "" or _valid_wpa_password(password)


def _parse_channel(value) -> int:
    if isinstance(value, bool):
        raise WifiError("信道需为 1–13")
    try:
        channel = int(value)
    except (TypeError, ValueError):
        raise WifiError("信道需为 1–13") from None
    if channel < 1 or channel > 13:
        raise WifiError("信道需为 1–13")
    return channel


def _normalize_sta_password(password) -> str:
    if not isinstance(password, str):
        raise WifiError("密码格式错误")
    if password != "" and not _valid_wpa_password(password):
        raise WifiError("WiFi 密码需为 8–63 位可见 ASCII 字符，留空表示开放网络")
    return password


def validate_sta(sta: dict) -> dict:
    if not isinstance(sta, dict):
        raise WifiError("STA 配置格式错误")
    networks = sta.get("networks")
    if not isinstance(networks, list):
        raise WifiError("STA 网络列表格式错误")
    if not (1 <= len(networks) <= 32):
        raise WifiError("至少需要保留一个已保存的 WiFi（最多 32 个）")
    out_networks = []
    seen_ids = set()
    seen_ssids = set()
    for raw in networks:
        if not isinstance(raw, dict):
            raise WifiError("STA 网络格式错误")
        net_id = raw.get("id")
        if not isinstance(net_id, str) or not ID_RE.match(net_id):
            raise WifiError("STA 网络 ID 不合法")
        if net_id in seen_ids:
            raise WifiError("STA 网络 ID 重复")
        ssid = raw.get("ssid")
        if not _valid_ssid(ssid):
            raise WifiError("WiFi 名称（SSID）需为 1–32 字节")
        if ssid in seen_ssids:
            raise WifiError(f"已存在同名 WiFi：{ssid}")
        password = _normalize_sta_password(raw.get("password", ""))
        seen_ids.add(net_id)
        seen_ssids.add(ssid)
        out_networks.append({"id": net_id, "ssid": ssid, "password": password})
    active_id = sta.get("active_id")
    if not isinstance(active_id, str) or active_id not in seen_ids:
        raise WifiError("当前使用的 STA 网络不存在")
    return {"active_id": active_id, "networks": out_networks}


def validate_ap(ap: dict, require_password: bool = True) -> dict:
    if not isinstance(ap, dict):
        raise WifiError("AP 配置格式错误")
    ssid = ap.get("ssid")
    if not _valid_ssid(ssid):
        raise WifiError("AP 名称（SSID）需为 1–32 字节")
    channel = _parse_channel(ap.get("channel"))
    encryption = ap.get("encryption")
    if encryption not in ALLOWED_ENCRYPTIONS:
        raise WifiError("加密方式仅支持 WPA2 或开放")
    hidden = ap.get("hidden", False)
    if not isinstance(hidden, bool):
        raise WifiError("隐藏选项格式错误")
    password = ap.get("password", "")
    if not isinstance(password, str):
        raise WifiError("AP 密码格式错误")
    if encryption == "open":
        password = ""
    elif not _valid_wpa_password(password):
        if require_password:
            raise WifiError("AP 密码需为 8–63 位可见 ASCII 字符")
        password = ""
    return {
        "ssid": ssid,
        "channel": channel,
        "encryption": encryption,
        "password": password,
        "hidden": hidden,
    }


def validate_config(config: dict, strict_ap: bool | None = None) -> dict:
    if not isinstance(config, dict):
        raise WifiError("配置格式错误")
    mode = config.get("mode")
    if mode not in ("sta", "ap"):
        raise WifiError("工作模式仅支持 STA 或 AP")
    sta = validate_sta(config.get("sta"))
    if strict_ap is None:
        strict_ap = mode == "ap"
    ap = validate_ap(config.get("ap", {}), require_password=strict_ap)
    return {"version": 1, "mode": mode, "sta": sta, "ap": ap}


def load_config(path: Path | str = CONFIG_PATH) -> dict:
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        if isinstance(exc, FileNotFoundError):
            return default_config()
        raise WifiError(f"读取 WiFi 配置失败：{exc}") from None
    try:
        data = json.loads(raw)
    except Exception:
        raise WifiError("WiFi 配置文件不是有效 JSON") from None
    return validate_config(data)


def save_config(config: dict, path: Path | str = CONFIG_PATH) -> dict:
    data = validate_config(config)
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".ufi103s-wifi.", dir=str(p.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, p)
        os.chmod(p, 0o600)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return data


def public_config(config: dict) -> dict:
    """Return a public view; passwords are never exposed."""
    sta = config.get("sta", {})
    networks = []
    active_id = sta.get("active_id", "")
    for net in sta.get("networks", []):
        networks.append(
            {
                "id": net.get("id", ""),
                "ssid": net.get("ssid", ""),
                "has_password": bool(net.get("password")),
                "active": net.get("id") == active_id,
            }
        )
    ap = config.get("ap", {})
    try:
        validate_ap(ap, require_password=True)
        ap_ready = True
    except WifiError:
        ap_ready = False
    return {
        "mode": config.get("mode", "sta"),
        "sta": {"active_id": active_id, "networks": networks},
        "ap": {
            "ssid": ap.get("ssid", ""),
            "channel": ap.get("channel", DEFAULT_AP_CHANNEL),
            "encryption": ap.get("encryption", "wpa2"),
            "hidden": bool(ap.get("hidden", False)),
            "password_set": bool(ap.get("password")),
            "ready": ap_ready,
        },
    }


def _new_sta_id(existing: set[str]) -> str:
    while True:
        candidate = "wifi" + secrets.token_hex(4)
        if candidate not in existing:
            return candidate


def apply_action(config: dict, action: str, data: dict | None = None) -> tuple[dict, str, bool]:
    """Apply a management action to a copy of config.

    Returns (new_config, message, restart_required).  Raises WifiError.
    """
    data = data or {}
    if not isinstance(data, dict):
        raise WifiError("请求格式错误")
    cfg = copy.deepcopy(config)

    if action == "save_sta":
        sta = cfg["sta"]
        ssid = data.get("ssid")
        if not _valid_ssid(ssid):
            raise WifiError("WiFi 名称（SSID）需为 1–32 字节")
        password = data.get("password", "")
        if not isinstance(password, str):
            raise WifiError("密码格式错误")
        keep_password = bool(data.get("keep_password", False))
        edit_id = data.get("id") or ""
        networks = sta["networks"]
        idx = -1
        if edit_id:
            for i, net in enumerate(networks):
                if net["id"] == edit_id:
                    idx = i
                    break
            if idx < 0:
                raise WifiError("要编辑的 WiFi 不存在")
        else:
            for i, net in enumerate(networks):
                if net["ssid"] == ssid:
                    idx = i
                    break
        if idx >= 0:
            old = networks[idx]
            for i, net in enumerate(networks):
                if i != idx and net["ssid"] == ssid:
                    raise WifiError(f"已存在同名 WiFi：{ssid}")
            if keep_password and password == "":
                new_password = old["password"]
            else:
                new_password = _normalize_sta_password(password)
            old["ssid"] = ssid
            old["password"] = new_password
            net_id = old["id"]
            message = "WiFi 已保存并设为当前 STA，重启后生效"
        else:
            if keep_password:
                raise WifiError("未找到要编辑的 WiFi")
            new_password = _normalize_sta_password(password)
            if len(networks) >= 32:
                raise WifiError("最多保存 32 个 WiFi")
            net_id = _new_sta_id({n["id"] for n in networks})
            networks.append({"id": net_id, "ssid": ssid, "password": new_password})
            message = "已添加 WiFi 并设为当前 STA，重启后生效"
        sta["active_id"] = net_id
        cfg = validate_config(cfg)
        return cfg, message, True

    if action == "activate_sta":
        net_id = data.get("id")
        if not isinstance(net_id, str) or not net_id:
            raise WifiError("缺少 WiFi ID")
        if not any(net["id"] == net_id for net in cfg["sta"]["networks"]):
            raise WifiError("WiFi 不存在")
        cfg["sta"]["active_id"] = net_id
        cfg = validate_config(cfg)
        return cfg, "已设为当前 STA 网络，重启后生效", True

    if action == "delete_sta":
        net_id = data.get("id")
        if not isinstance(net_id, str) or not net_id:
            raise WifiError("缺少 WiFi ID")
        networks = cfg["sta"]["networks"]
        if len(networks) <= 1:
            raise WifiError("至少保留一个已保存 WiFi，不能删除最后一个")
        kept = [n for n in networks if n["id"] != net_id]
        if len(kept) == len(networks):
            raise WifiError("WiFi 不存在")
        cfg["sta"]["networks"] = kept
        if cfg["sta"].get("active_id") == net_id:
            cfg["sta"]["active_id"] = kept[0]["id"]
        cfg = validate_config(cfg)
        return cfg, "WiFi 已删除，重启后生效", True

    if action == "save_ap":
        old_ap = cfg.get("ap", {})
        encryption = data.get("encryption")
        if encryption not in ALLOWED_ENCRYPTIONS:
            raise WifiError("加密方式仅支持 WPA2 或开放")
        ssid = data.get("ssid")
        if not _valid_ssid(ssid):
            raise WifiError("AP 名称（SSID）需为 1–32 字节")
        channel = _parse_channel(data.get("channel"))
        hidden = data.get("hidden", False)
        if not isinstance(hidden, bool):
            raise WifiError("隐藏选项格式错误")
        password = data.get("password", "")
        if not isinstance(password, str):
            raise WifiError("AP 密码格式错误")
        if encryption == "open":
            new_password = ""
        else:
            if password == "":
                old_password = old_ap.get("password", "") if old_ap.get("encryption") == "wpa2" else ""
                if _valid_wpa_password(old_password):
                    new_password = old_password
                else:
                    raise WifiError("AP 密码需为 8–63 位可见 ASCII 字符")
            else:
                if not _valid_wpa_password(password):
                    raise WifiError("AP 密码需为 8–63 位可见 ASCII 字符")
                new_password = password
        cfg["ap"] = validate_ap(
            {
                "ssid": ssid,
                "channel": channel,
                "encryption": encryption,
                "password": new_password,
                "hidden": hidden,
            },
            require_password=True,
        )
        cfg = validate_config(cfg)
        return cfg, "AP 设置已保存，重启后生效", True

    if action == "set_mode":
        mode = data.get("mode")
        if mode not in ("sta", "ap"):
            raise WifiError("工作模式仅支持 STA 或 AP")
        if mode == "ap":
            validate_ap(cfg.get("ap", {}), require_password=True)
        cfg["mode"] = mode
        cfg = validate_config(cfg)
        if mode == "ap":
            return cfg, "已切换为 AP 模式，重启后生效", True
        return cfg, "已切换为 STA 模式，重启后生效", True

    raise WifiError("未知操作")


def _render_nm_sta(network: dict) -> str:
    lines = [
        "[connection]",
        "id=ufi103s-wifi-sta",
        f"uuid={STA_UUID}",
        "type=wifi",
        "interface-name=wlan0",
        "autoconnect=true",
        "autoconnect-priority=50",
        "",
        "[wifi]",
        "mode=infrastructure",
        "band=bg",
        f"ssid={network['ssid']}",
        "",
    ]
    if network.get("password"):
        lines += [
            "[wifi-security]",
            "key-mgmt=wpa-psk",
            f"psk={network['password']}",
            "",
        ]
    lines += [
        "[ipv4]",
        "method=disabled",
        "",
        "[ipv6]",
        "addr-gen-mode=default",
        "method=ignore",
        "",
        "[proxy]",
        "",
    ]
    return "\n".join(lines)


def _render_nm_ap(ap: dict) -> str:
    lines = [
        "[connection]",
        "id=ufi103s-wifi-ap",
        f"uuid={AP_UUID}",
        "type=wifi",
        "interface-name=wlan0",
        "autoconnect=true",
        "autoconnect-priority=100",
        "",
        "[wifi]",
        "mode=ap",
        "band=bg",
        f"channel={ap['channel']}",
        f"ssid={ap['ssid']}",
    ]
    if ap.get("hidden"):
        lines.append("hidden=true")
    lines.append("")
    if ap.get("encryption") == "wpa2" and ap.get("password"):
        lines += [
            "[wifi-security]",
            "key-mgmt=wpa-psk",
            f"psk={ap['password']}",
            "",
        ]
    lines += [
        "[ipv4]",
        "method=manual",
        f"address1={AP_IPV4_CIDR}",
        "never-default=true",
        "",
        "[ipv6]",
        "method=manual",
        f"address1={AP_ULA_CIDR}",
        "never-default=true",
        "",
        "[proxy]",
        "",
    ]
    return "\n".join(lines)


def render_dnsmasq_ap() -> str:
    # Common options (bind-dynamic, dhcp-authoritative, leasefile, enable-ra)
    # already live in /etc/dnsmasq.d/ufi103s-usb0.conf. Range interface tags keep
    # DHCP scoped to wlan0 (AP) or usb0 (USB gadget) without interface= warnings.
    return "\n".join(
        [
            "# Generated by ufi103s-wifi-boot; do not edit.",
            f"dhcp-range=interface:wlan0,{AP_DHCP4_START},{AP_DHCP4_END},255.255.255.0,12h",
            f"dhcp-option=option:router,{AP_IPV4_ADDR}",
            f"dhcp-option=option:dns-server,{AP_IPV4_ADDR}",
            f"dhcp-range=interface:wlan0,{AP_ULA_RANGE_START},{AP_ULA_RANGE_END},64,12h",
            "",
        ]
    )


def render_dnsmasq_netfilter(mode: str) -> str:
    # Avoid interface=... entries for interfaces that may be absent at boot
    # (notably usb0), which would trigger dnsmasq startup warnings.
    lines = ["# Generated by ufi103s-wifi-boot; do not edit."]
    if mode == "sta":
        lines.append("except-interface=wlan*")
    lines.extend(
        [
            "except-interface=wwan*",
            "except-interface=eth*",
            "except-interface=enx*",
            "",
        ]
    )
    return "\n".join(lines)


def _atomic_write(path: Path, text: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
        os.chmod(path, mode)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def apply_boot(
    config_path: Path | str = CONFIG_PATH,
    nm_dir: Path | str = NM_DIR,
    dnsmasq_ap_path: Path | str = DNSMASQ_AP_PATH,
    mode_file: Path | str = MODE_FILE,
    dnsmasq_filter_path: Path | str = DNSMASQ_FILTER_PATH,
) -> dict:
    """Apply saved WiFi config at boot (STA/AP) and report sanitized status."""
    config_path = Path(config_path)
    nm_dir = Path(nm_dir)
    dnsmasq_ap_path = Path(dnsmasq_ap_path)
    mode_file = Path(mode_file)
    dnsmasq_filter_path = Path(dnsmasq_filter_path)

    fallback_reason = ""
    try:
        cfg = load_config(config_path)
    except WifiError as exc:
        fallback_reason = str(exc)
        cfg = default_config()
    mode = cfg["mode"]
    if mode == "ap":
        try:
            validate_ap(cfg.get("ap", {}), require_password=True)
        except WifiError as exc:
            fallback_reason = f"AP 配置无效，已回退为默认 STA：{exc}"
            cfg = default_config()
            mode = "sta"

    nm_dir.mkdir(parents=True, exist_ok=True)
    for name in LEGACY_NM_NAMES:
        try:
            (nm_dir / name).unlink()
        except FileNotFoundError:
            pass

    if mode == "ap":
        _atomic_write(nm_dir / NM_AP_NAME, _render_nm_ap(cfg["ap"]), 0o600)
        _atomic_write(dnsmasq_ap_path, render_dnsmasq_ap(), 0o644)
        summary = f"AP ssid={cfg['ap']['ssid']} channel={cfg['ap']['channel']}"
    else:
        sta = cfg["sta"]
        active = next(
            n for n in sta["networks"] if n["id"] == sta["active_id"]
        )
        _atomic_write(nm_dir / NM_STA_NAME, _render_nm_sta(active), 0o600)
        try:
            dnsmasq_ap_path.unlink()
        except FileNotFoundError:
            pass
        summary = f"STA ssid={active['ssid']}"

    _atomic_write(dnsmasq_filter_path, render_dnsmasq_netfilter(mode), 0o644)
    _atomic_write(mode_file, mode + "\n", 0o644)
    result = {"mode": mode, "summary": summary, "fallback": fallback_reason}
    if fallback_reason:
        _atomic_write(mode_file.with_name("wifi-boot-fallback"), fallback_reason + "\n", 0o644)
    else:
        try:
            mode_file.with_name("wifi-boot-fallback").unlink()
        except FileNotFoundError:
            pass
    return result


def _parse_freq_channel(freq_text: str) -> int | None:
    try:
        freq = float(freq_text)
    except (TypeError, ValueError):
        return None
    if 2412 <= freq <= 2472:
        return int(round((freq - 2407) / 5))
    if freq == 2484:
        return 14
    if 5000 <= freq <= 5900:
        return int(round((freq - 5000) / 5))
    return None


def parse_scan_output(text: str) -> list[dict]:
    networks: dict[str, dict] = {}
    cur: dict | None = None

    def flush():
        nonlocal cur
        if cur is None:
            return
        if cur["ssid"] and cur["signal"] is not None:
            prev = networks.get(cur["ssid"])
            if prev is None or cur["signal"] > prev["signal"]:
                networks[cur["ssid"]] = cur
        cur = None

    for raw in (text or "").splitlines():
        line = raw.strip()
        if line.startswith("BSS "):
            flush()
            cur = {
                "ssid": "",
                "signal": None,
                "channel": None,
                "secured": False,
                "security": "开放",
            }
            continue
        if cur is None:
            continue
        if line.startswith("signal:"):
            m = re.search(r"(-?\d+(?:\.\d+)?)", line)
            if m:
                cur["signal"] = int(round(float(m.group(1))))
        elif line.startswith("SSID:"):
            cur["ssid"] = line.split(":", 1)[1].strip()
        elif line.startswith("freq:"):
            cur["channel"] = _parse_freq_channel(line.split(":", 1)[1].strip())
        elif line.startswith("capability:") and "Privacy" in line:
            cur["secured"] = True
        elif line.startswith(("RSN:", "WPA:")) or "Authentication suites: SAE" in line:
            cur["secured"] = True
    flush()
    result = []
    for net in networks.values():
        net["security"] = "加密" if net["secured"] else "开放"
        result.append(net)
    result.sort(key=lambda n: n["signal"], reverse=True)
    return result[:40]


def scan_networks(iface: str = "wlan0") -> list[dict]:
    try:
        r = subprocess.run(
            ["iw", "dev", iface, "scan"],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except FileNotFoundError:
        raise WifiError("系统缺少 iw，无法扫描") from None
    except subprocess.TimeoutExpired:
        raise WifiError("扫描超时，请稍后重试") from None
    except Exception as exc:
        raise WifiError(f"扫描失败：{exc}") from None
    if r.returncode != 0:
        detail = (r.stderr or r.stdout or "").strip().splitlines()
        msg = detail[-1][:160] if detail else f"退出码 {r.returncode}"
        raise WifiError(f"扫描失败：{msg}")
    return parse_scan_output(r.stdout)
