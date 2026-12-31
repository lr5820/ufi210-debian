#!/usr/bin/env python3
"""UFI103S SMB/CIFS client mount configuration and auto-mount daemon.

Ported from OpenWrt package openwrt-packages/luci-app-nasmount, adapted for
Debian (systemd, Python stdlib, Debian cifs-utils).  This is a client mount
helper only; it neither configures nor runs an SMB server.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

CONFIG_PATH = Path("/etc/ufi103s-nasmount.json")
RUNTIME_DIR = Path("/run/ufi103s-nasmount")
MOUNT_ROOT = "/mnt/nas"
PROC_MOUNTS = Path("/proc/mounts")
PROC_FILESYSTEMS = Path("/proc/filesystems")
MODULES_ROOT = Path("/lib/modules")
MPD_ADDR = ("127.0.0.1", 6600)
MPD_DB_PATH = Path("/var/lib/ufi103s-mpd/database")
SCAN_DIR = Path("/srv/music/.mpd")
SCAN_STAMP = SCAN_DIR / ".scan-stamp"
RESCAN_FLAG = SCAN_DIR / ".rescan"
SLEEP_SECONDS = 5.0
VERSIONS = ("3.1.1", "3.0", "2.1")
DEFAULT_VERS = "3.1.1"
MAX_SHARES = 32
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

LOG = logging.getLogger("ufi103s-nasmount")
_PROBE_CACHE = {"at": 0.0, "release": "", "module": False}
_STATUS_LOCK = threading.Lock()
_FAIL_LOG: dict[str, tuple[str, float]] = {}


class SmbError(Exception):
    pass


def _runtime_dir() -> Path:
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(RUNTIME_DIR, 0o700)
    except OSError:
        pass
    return RUNTIME_DIR


@contextmanager
def _config_lock(exclusive: bool = True):
    rdir = _runtime_dir()
    lock_path = rdir / "config.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _as_bool(value, label: str) -> bool:
    if isinstance(value, bool):
        return value
    raise SmbError(f"{label}格式错误")


def _decode_mount_field(text: str) -> str:
    def repl(match):
        return chr(int(match.group(1), 8))

    return re.sub(r"\\([0-7]{3})", repl, text)


def _proc_mounts() -> dict[str, dict]:
    result: dict[str, dict] = {}
    try:
        lines = PROC_MOUNTS.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return result
    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        src, mp, fstype, opts = (
            _decode_mount_field(parts[0]),
            _decode_mount_field(parts[1]),
            parts[2],
            parts[3],
        )
        result[os.path.normpath(mp)] = {
            "source": src,
            "mountpoint": os.path.normpath(mp),
            "fstype": fstype,
            "options": opts,
        }
    return result


def _mount_at(mountpoint: str) -> dict | None:
    return _proc_mounts().get(os.path.normpath(mountpoint))


def _find_mount_helper() -> str:
    candidates = (
        "/usr/sbin/mount.cifs",
        "/sbin/mount.cifs",
        "/usr/bin/mount.cifs",
        "/usr/sbin/mount.smb3",
        "/sbin/mount.smb3",
    )
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return ""


def _cifs_module_available() -> bool:
    release = os.uname().release if hasattr(os, "uname") else ""
    now = time.time()
    with _STATUS_LOCK:
        if (
            _PROBE_CACHE["release"] == release
            and _PROBE_CACHE["module"]
        ):
            return True
        if (
            _PROBE_CACHE["release"] == release
            and now - float(_PROBE_CACHE["at"]) < 30.0
        ):
            return bool(_PROBE_CACHE["module"])
    found = False
    root = MODULES_ROOT / release
    try:
        if root.is_dir():
            for base, _dirs, files in os.walk(root):
                for name in files:
                    if name == "cifs.ko" or name.startswith("cifs.ko."):
                        found = True
                        break
                if found:
                    break
    except OSError:
        found = False
    with _STATUS_LOCK:
        _PROBE_CACHE.update({"at": now, "release": release, "module": found})
    return found


def cifs_info() -> dict:
    loaded = False
    try:
        for line in PROC_FILESYSTEMS.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            parts = line.split()
            if parts and parts[-1] == "cifs":
                loaded = True
                break
    except OSError:
        loaded = False
    module_available = _cifs_module_available()
    helper = _find_mount_helper()
    supported = bool((loaded or module_available) and helper)
    if not helper and not (loaded or module_available):
        reason = "当前内核未启用 CIFS/SMB 挂载模块，且未安装 cifs-utils（缺少 mount.cifs）"
    elif not (loaded or module_available):
        reason = "当前内核未启用 CIFS/SMB 挂载模块（缺少 cifs.ko）"
    elif not helper:
        reason = "未安装 cifs-utils（缺少 mount.cifs）"
    else:
        reason = ""
    return {
        "loaded": bool(loaded),
        "module_available": bool(module_available),
        "helper": helper,
        "supported": supported,
        "reason": reason,
    }


def _default_mountpoint(share_id: str) -> str:
    # Each share gets its own sibling directory under /mnt/nas so several
    # SMB shares can be mounted at the same time without nesting them below
    # another mounted share (e.g. main -> /mnt/nas/main, nas1 -> /mnt/nas/nas1).
    return os.path.join(MOUNT_ROOT, share_id)


def _share_source(share: dict) -> str:
    return f"//{share.get('host', '')}/{share.get('share', '')}"


def _validate_host(value) -> str:
    if not isinstance(value, str):
        raise SmbError("服务器地址格式错误")
    host = value.strip()
    if not host:
        raise SmbError("请填写服务器地址（NAS 的 IP 或主机名）")
    if len(host) > 253 or not HOST_RE.fullmatch(host) or ".." in host:
        raise SmbError("服务器地址格式错误（仅支持 IP 或主机名，不能包含斜杠或空格）")
    return host


def _validate_share_name(value) -> str:
    if not isinstance(value, str):
        raise SmbError("共享名格式错误")
    share = value.strip()
    if not share:
        raise SmbError("请填写共享名")
    if len(share) > 512 or share.startswith("/") or share.endswith("/"):
        raise SmbError("共享名格式错误（不能以斜杠开头或结尾）")
    if "\\" in share or _CTRL_RE.search(share):
        raise SmbError("共享名包含非法字符")
    parts = share.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise SmbError("共享名不能包含空路径或 ..")
    return share


def _validate_username(value) -> str:
    if not isinstance(value, str):
        raise SmbError("用户名格式错误")
    username = value.strip()
    if not username:
        username = "root"
    if len(username) > 128 or _CTRL_RE.search(username):
        raise SmbError("用户名格式错误或包含控制字符")
    return username


def _validate_password(value) -> str:
    if not isinstance(value, str):
        raise SmbError("密码格式错误")
    if len(value) > 512 or _CTRL_RE.search(value):
        raise SmbError("密码过长或包含控制字符")
    return value


def _validate_mountpoint(value, share_id: str, shares: list[dict], sid: str) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise SmbError("挂载点格式错误")
    raw = value.strip()
    if not raw:
        raw = _default_mountpoint(share_id)
    if not raw.startswith("/") or _CTRL_RE.search(raw):
        raise SmbError("挂载点必须是绝对路径，例如 /mnt/nas/music")
    if "\\" in raw:
        raise SmbError("挂载点不能包含反斜杠")
    mp = os.path.normpath(raw)
    root = os.path.normpath(MOUNT_ROOT)
    if mp == root:
        pass
    elif not mp.startswith(root.rstrip("/") + "/"):
        raise SmbError(f"挂载点必须位于 {MOUNT_ROOT} 目录下")
    if mp == "/" or mp.startswith("//"):
        raise SmbError("挂载点格式错误")
    for other in shares:
        if other.get("id") == sid:
            continue
        if os.path.normpath(other.get("mountpoint", "")) == mp:
            raise SmbError("这个挂载点已经是另一个共享的目录了，请换一个")
    return mp


def _normalize_share(
    payload: dict,
    share_id: str,
    shares: list[dict],
    *,
    existing: dict | None = None,
) -> dict:
    if not isinstance(payload, dict):
        raise SmbError("共享配置格式错误")
    enabled = _as_bool(payload.get("enabled", True), "启用状态")
    ro = _as_bool(payload.get("ro", False), "只读设置")
    host = _validate_host(payload.get("host", ""))
    share = _validate_share_name(payload.get("share", ""))
    username = _validate_username(payload.get("username", "root"))
    password = _validate_password(payload.get("password", ""))
    mountpoint = _validate_mountpoint(
        payload.get("mountpoint", ""), share_id, shares, share_id
    )
    vers = payload.get("vers", DEFAULT_VERS)
    if not isinstance(vers, str) or vers not in VERSIONS:
        raise SmbError("SMB 版本必须是 3.1.1、3.0 或 2.1")
    return {
        "id": share_id,
        "enabled": enabled,
        "host": host,
        "share": share,
        "username": username,
        "password": password,
        "mountpoint": mountpoint,
        "vers": vers,
        "ro": ro,
    }


def _load_config_unlocked(strict: bool = False) -> dict:
    cfg = {"shares": []}
    if not CONFIG_PATH.exists():
        return cfg
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception as exc:
        msg = f"读取 SMB 挂载配置失败：{exc}"
        if strict:
            raise SmbError(msg) from exc
        LOG.warning("%s", msg)
        return cfg
    if not isinstance(data, dict) or not isinstance(data.get("shares"), list):
        msg = "SMB 挂载配置文件格式错误"
        if strict:
            raise SmbError(msg)
        LOG.warning("%s", msg)
        return cfg
    shares: list[dict] = []
    seen_ids: set[str] = set()
    for raw in data["shares"]:
        if not isinstance(raw, dict):
            msg = "SMB 挂载配置包含无效条目"
            if strict:
                raise SmbError(msg)
            LOG.warning("%s", msg)
            continue
        sid = str(raw.get("id", "")).strip()
        if not ID_RE.fullmatch(sid) or sid in seen_ids:
            msg = f"SMB 挂载配置包含无效 ID：{sid!r}"
            if strict:
                raise SmbError(msg)
            LOG.warning("%s", msg)
            continue
        try:
            item = _normalize_share(raw, sid, shares)
        except SmbError as exc:
            msg = f"SMB 挂载配置条目 {sid} 无效：{exc}"
            if strict:
                raise SmbError(msg) from exc
            LOG.warning("%s", msg)
            continue
        seen_ids.add(sid)
        shares.append(item)
    cfg["shares"] = shares
    return cfg


def load_config(strict: bool = False) -> dict:
    try:
        with _config_lock(exclusive=False):
            return _load_config_unlocked(strict=strict)
    except SmbError:
        if strict:
            raise
        LOG.warning("无法读取 SMB 挂载配置，按空配置处理")
        return {"shares": []}


def _save_config_unlocked(cfg: dict) -> None:
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(cfg, ensure_ascii=False, indent=2) + "\n"
    tmp = CONFIG_PATH.with_name(
        f".{CONFIG_PATH.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    )
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, CONFIG_PATH)
        os.chmod(CONFIG_PATH, 0o600)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def public_share(share: dict) -> dict:
    out = {k: v for k, v in share.items() if k != "password"}
    out["has_password"] = bool(share.get("password"))
    out["source"] = _share_source(share)
    return out


def save_share(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise SmbError("共享配置格式错误")
    with _config_lock(exclusive=True):
        cfg = _load_config_unlocked(strict=True)
        shares = cfg["shares"]
        raw_id = payload.get("id")
        sid = str(raw_id).strip() if raw_id is not None else ""
        existing = None
        existing_idx = -1
        if sid:
            if not ID_RE.fullmatch(sid):
                raise SmbError("共享 ID 格式错误")
            for idx, item in enumerate(shares):
                if item["id"] == sid:
                    existing = item
                    existing_idx = idx
                    break
            if existing is None:
                raise SmbError("共享不存在或已被删除")
        else:
            if len(shares) >= MAX_SHARES:
                raise SmbError(f"最多只能添加 {MAX_SHARES} 个 SMB 共享")
            used = {item["id"] for item in shares}
            sid = "main" if "main" not in used else ""
            if not sid:
                n = 1
                while f"nas{n}" in used:
                    n += 1
                sid = f"nas{n}"
        raw = dict(payload)
        if existing is not None:
            if raw.get("clear_password") is True:
                raw["password"] = ""
            elif "password" not in raw or raw.get("password") in (None, ""):
                raw["password"] = existing.get("password", "")
            raw["id"] = sid
        else:
            if raw.get("password") is None:
                raw["password"] = ""
            raw["id"] = sid
        item = _normalize_share(raw, sid, shares, existing=existing)
        if existing is not None:
            shares[existing_idx] = item
        else:
            shares.append(item)
        _save_config_unlocked({"shares": shares})
    return public_share(item)


def delete_share(share_id: str) -> dict:
    sid = str(share_id or "").strip()
    if not ID_RE.fullmatch(sid):
        raise SmbError("共享 ID 格式错误")
    with _config_lock(exclusive=True):
        cfg = _load_config_unlocked(strict=True)
        shares = cfg["shares"]
        idx = -1
        for i, item in enumerate(shares):
            if item["id"] == sid:
                idx = i
                break
        if idx < 0:
            raise SmbError("共享不存在或已被删除")
        removed = shares.pop(idx)
        _save_config_unlocked({"shares": shares})
    return public_share(removed)


def _runtime_status_path() -> Path:
    return RUNTIME_DIR / "status.json"


def _daemon_state_path() -> Path:
    return RUNTIME_DIR / "state.json"


def _load_json_file(path: Path, default):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data
    except Exception:
        return default


def _write_json_file(path: Path, data) -> None:
    try:
        _runtime_dir()
        tmp = path.with_name(
            f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
        )
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                f.write("\n")
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    except OSError as exc:
        LOG.warning("写入运行状态失败：%s", exc)


def _runtime_status() -> dict:
    data = _load_json_file(_runtime_status_path(), {})
    return data if isinstance(data, dict) else {}


def _service_state() -> str:
    systemctl = shutil.which("systemctl") or "/usr/bin/systemctl"
    try:
        r = subprocess.run(
            [systemctl, "is-active", "ufi103s-nasmount"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        return (r.stdout or "").strip() or "unknown"
    except Exception:
        return "unknown"


def collect_status() -> dict:
    cfg = load_config(strict=False)
    cifs = cifs_info()
    mounts = _proc_mounts()
    runtime = _runtime_status()
    rt_shares = runtime.get("shares") if isinstance(runtime.get("shares"), dict) else {}
    out = []
    for share in cfg["shares"]:
        pub = public_share(share)
        mp = share["mountpoint"]
        expected = _share_source(share)
        info = mounts.get(os.path.normpath(mp))
        mounted = bool(
            info
            and info.get("fstype") == "cifs"
            and info.get("source", "").rstrip("/") == expected.rstrip("/")
        )
        foreign = bool(info and not mounted)
        rt = rt_shares.get(share["id"], {}) if isinstance(rt_shares, dict) else {}
        if not share["enabled"]:
            state = "disabled"
        elif mounted:
            state = "mounted"
        elif foreign:
            state = "conflict"
        elif not cifs["supported"]:
            state = "unsupported"
        else:
            state = str(rt.get("state") or "unmounted")
            if state in ("mounted", "disabled", "unsupported", "conflict"):
                state = "unmounted"
        pub.update(
            {
                "mounted": mounted,
                "mounted_source": info.get("source", "") if info else "",
                "mounted_fstype": info.get("fstype", "") if info else "",
                "state": state,
                "error": str(rt.get("error") or "") if not mounted else "",
                "last_attempt": rt.get("attempt_at"),
                "last_success": rt.get("success_at"),
            }
        )
        if foreign:
            pub["error"] = (
                f"挂载点被 {info.get('source', '')} ({info.get('fstype', '')}) 占用"
            )
        elif state == "unsupported":
            pub["error"] = cifs["reason"]
        out.append(pub)
    svc = _service_state()
    return {
        "cifs": cifs,
        "service": {"state": svc, "active": svc == "active"},
        "runtime_updated": runtime.get("updated"),
        "shares": out,
    }


def _resolve_mountpoint(mp: str) -> str:
    root = os.path.normpath(MOUNT_ROOT)
    norm = os.path.normpath(mp)
    if norm != root and not norm.startswith(root.rstrip("/") + "/"):
        raise SmbError(f"挂载点必须位于 {MOUNT_ROOT} 目录下")
    root_real = os.path.realpath(root)
    real = os.path.realpath(norm)
    if real != root_real and not real.startswith(root_real.rstrip("/") + "/"):
        raise SmbError("挂载点解析后不在允许目录内（可能是符号链接）")
    return norm


def _credential_path(share_id: str) -> Path:
    if not ID_RE.fullmatch(share_id):
        raise SmbError("共享 ID 格式错误")
    return RUNTIME_DIR / f"{share_id}.cred"


def write_credentials(share: dict) -> str:
    _runtime_dir()
    path = _credential_path(share["id"])
    content = (
        f"username={share['username']}\n"
        f"password={share['password']}\n"
    ).encode("utf-8")
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, content)
    finally:
        os.close(fd)
    return str(path)


def remove_credentials(share_id: str) -> None:
    try:
        path = _credential_path(share_id)
    except SmbError:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


def mount_options(share: dict) -> str:
    cred = str(_credential_path(share["id"]))
    if share["ro"]:
        mode = "ro,file_mode=0444,dir_mode=0555"
    else:
        mode = "rw,file_mode=0644,dir_mode=0755"
    return (
        f"vers={share['vers']},iocharset=utf8,{mode},hard,actimeo=0,"
        f"nolease,echo_interval=300,credentials={cred},noserverino"
    )


def _run_text(args: list[str], timeout: float) -> tuple[int, str, str]:
    try:
        r = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
    except subprocess.TimeoutExpired:
        return 124, "", "命令执行超时"
    except Exception as exc:
        return 127, "", str(exc)


def _error_summary(text: str) -> str:
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    if not lines:
        return ""
    for line in reversed(lines):
        low = line.lower()
        if any(
            word in low
            for word in (
                "error",
                "failed",
                "permission",
                "denied",
                "timeout",
                "timed out",
                "no such",
                "unreachable",
                "refused",
                "host is down",
                "mount",
            )
        ):
            return line[:240]
    return lines[-1][:240]


def _mpd_send(command: str, timeout: float = 2.0) -> tuple[bool, str]:
    cmd = (command or "").strip()
    if not cmd or "\n" in cmd or "\r" in cmd:
        return False, "无效的 MPD 命令"
    try:
        conn = socket.create_connection(MPD_ADDR, timeout=timeout)
    except OSError as exc:
        return False, str(exc)
    try:
        conn.settimeout(timeout)
        rf = conn.makefile("r", encoding="utf-8", errors="replace", newline="\n")
        try:
            greeting = rf.readline()
            if not greeting.startswith("OK MPD"):
                return False, "MPD 握手失败"
            conn.sendall((cmd + "\n").encode("utf-8"))
            lines = []
            while True:
                line = rf.readline()
                if line == "":
                    return False, "MPD 连接中断"
                line = line.rstrip("\r\n")
                if line == "OK":
                    return True, "\n".join(lines)
                if line.startswith("ACK "):
                    return False, line[4:]
                lines.append(line)
        finally:
            rf.close()
    except (OSError, TimeoutError) as exc:
        return False, str(exc)
    finally:
        conn.close()


def need_scan() -> bool:
    """Match OpenWrt nas-mount: do not scan unless the library actually changed.

    Scanning /srv/music traverses the SMB symlinks and wakes a sleeping NAS
    disk.  Only scan when the MPD database or stamp is missing, or when the
    user explicitly requested a rescan with /srv/music/.mpd/.rescan.
    """
    try:
        if MPD_DB_PATH.stat().st_size <= 0:
            return True
    except OSError:
        return True
    if not SCAN_STAMP.is_file():
        return True
    return RESCAN_FLAG.exists()


def trigger_mpd_scan() -> tuple[bool, str]:
    if not need_scan():
        LOG.info("MPD update skipped: library unchanged (touch %s to force)", RESCAN_FLAG)
        return False, "library unchanged"
    ok, msg = _mpd_send("update", timeout=4.0)
    if ok:
        try:
            SCAN_DIR.mkdir(parents=True, exist_ok=True)
            SCAN_STAMP.touch()
            try:
                RESCAN_FLAG.unlink()
            except FileNotFoundError:
                pass
        except OSError as exc:
            LOG.warning("failed to update MPD scan stamp: %s", exc)
        LOG.info("MPD update requested")
    else:
        LOG.info("MPD update skipped: %s", msg)
    return ok, msg


def _stop_mpd() -> None:
    _mpd_send("stop", timeout=2.0)


def mount_share(share: dict) -> tuple[bool, str]:
    info = cifs_info()
    if not info["supported"]:
        raise SmbError(info["reason"] or "当前系统不支持 CIFS 挂载")
    helper = info["helper"]
    mp = _resolve_mountpoint(share["mountpoint"])
    expected = _share_source(share)
    current = _mount_at(mp)
    if current:
        if (
            current.get("fstype") == "cifs"
            and current.get("source", "").rstrip("/") == expected.rstrip("/")
        ):
            return True, f"已挂载到 {mp}"
        raise SmbError(
            f"挂载点 {mp} 已被 {current.get('source', '')} "
            f"({current.get('fstype', '')}) 占用"
        )
    root = Path(os.path.normpath(MOUNT_ROOT))
    try:
        root.mkdir(parents=True, exist_ok=True)
        os.chmod(root, 0o755)
        target = Path(mp)
        target.mkdir(parents=True, exist_ok=True)
        _resolve_mountpoint(mp)
        if not target.is_dir():
            raise SmbError(f"挂载点不是目录：{mp}")
    except SmbError:
        raise
    except OSError as exc:
        raise SmbError(f"创建挂载点失败：{exc}") from exc
    cred_path = write_credentials(share)
    opts = mount_options(share)
    rc, out, err = _run_text(
        [helper, expected, mp, "-o", opts], timeout=30.0
    )
    if rc != 0:
        remove_credentials(share["id"])
        summary = _error_summary("\n".join(x for x in (err, out) if x))
        raise SmbError(
            f"挂载 {expected} 到 {mp} 失败"
            + (f"：{summary}" if summary else f"（退出码 {rc}）")
        )
    current = _mount_at(mp)
    if not (
        current
        and current.get("fstype") == "cifs"
        and current.get("source", "").rstrip("/") == expected.rstrip("/")
    ):
        remove_credentials(share["id"])
        raise SmbError(f"挂载命令已执行，但 {mp} 未显示为 CIFS 挂载")
    LOG.info("mounted %s -> %s (vers=%s, ro=%s)", expected, mp, share["vers"], share["ro"])
    return True, f"已挂载 {expected} 到 {mp}"


def unmount_mountpoint(
    mountpoint: str, expected_source: str | None = None, share_id: str | None = None
) -> tuple[bool, str]:
    mp = _resolve_mountpoint(mountpoint)
    current = _mount_at(mp)
    if not current:
        if share_id:
            remove_credentials(share_id)
        return True, "未挂载"
    if current.get("fstype") != "cifs":
        raise SmbError(
            f"挂载点 {mp} 不是 CIFS 挂载（{current.get('fstype', '')}），拒绝卸载"
        )
    if expected_source and (
        current.get("source", "").rstrip("/") != expected_source.rstrip("/")
    ):
        raise SmbError(
            f"挂载点 {mp} 当前来源 {current.get('source', '')} 与配置不一致，拒绝卸载"
        )
    _stop_mpd()
    umount = shutil.which("umount") or "/usr/bin/umount"
    last = ""
    for i in range(6):
        if i:
            time.sleep(1.0)
        rc, out, err = _run_text([umount, mp], timeout=10.0)
        last = "\n".join(x for x in (err, out) if x)
        if not _mount_at(mp):
            if share_id:
                remove_credentials(share_id)
            LOG.info("unmounted %s", mp)
            return True, f"已卸载 {mp}"
    _run_text([umount, "-l", mp], timeout=10.0)
    if not _mount_at(mp):
        if share_id:
            remove_credentials(share_id)
        LOG.info("lazy-unmounted %s", mp)
        return True, f"已卸载 {mp}"
    summary = _error_summary(last)
    raise SmbError(
        f"卸载 {mp} 失败" + (f"：{summary}" if summary else "")
    )


def unmount_share(share: dict) -> tuple[bool, str]:
    return unmount_mountpoint(
        share["mountpoint"], _share_source(share), share.get("id")
    )


def _share_hash(share: dict) -> str:
    raw = json.dumps(share, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _host_reachable(host: str, timeout: float = 1.5) -> bool:
    for port in (445, 139):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def _fail_log_throttled(sid: str, message: str) -> None:
    now = time.time()
    prev = _FAIL_LOG.get(sid)
    if prev and prev[0] == message and now - prev[1] < 300.0:
        return
    _FAIL_LOG[sid] = (message, now)
    LOG.warning("%s", message)


def _clear_fail_log(sid: str) -> None:
    _FAIL_LOG.pop(sid, None)


def _load_daemon_state() -> dict:
    data = _load_json_file(_daemon_state_path(), {})
    if not isinstance(data, dict):
        return {}
    out = {}
    for sid, item in data.items():
        if not isinstance(item, dict):
            continue
        if ID_RE.fullmatch(str(sid)) and isinstance(item.get("mountpoint"), str):
            out[sid] = {
                "hash": str(item.get("hash", "")),
                "mountpoint": os.path.normpath(item["mountpoint"]),
            }
    return out


def _save_daemon_state(state: dict) -> None:
    _write_json_file(_daemon_state_path(), state)


def _unmount_state_entry(sid: str, entry: dict) -> None:
    mp = entry.get("mountpoint", "")
    if not mp:
        remove_credentials(sid)
        return
    try:
        current = _mount_at(mp)
        if current:
            if current.get("fstype") == "cifs":
                unmount_mountpoint(mp, share_id=sid)
            else:
                LOG.warning(
                    "skip unmount %s: mounted as %s", mp, current.get("fstype", "")
                )
    except SmbError as exc:
        LOG.warning("unmount %s failed: %s", mp, exc)
    remove_credentials(sid)


def daemon_step(state: dict) -> dict:
    cfg = load_config(strict=True)
    shares = cfg["shares"]
    cifs = cifs_info()
    runtime: dict[str, dict] = {}
    seen: set[str] = set()
    changed_state = False
    scan_ready = False
    for share in shares:
        sid = share["id"]
        seen.add(sid)
        h = _share_hash(share)
        mp = share["mountpoint"]
        source = _share_source(share)
        prev = state.get(sid)
        if prev and (
            prev.get("hash") != h
            or prev.get("mountpoint") != mp
        ):
            _unmount_state_entry(sid, prev)
            prev = None
            changed_state = True
        if prev is None:
            state[sid] = {"hash": h, "mountpoint": mp}
            changed_state = True
        else:
            state[sid]["hash"] = h
            state[sid]["mountpoint"] = mp

        rt = {"attempt_at": time.time()}
        if not share["enabled"]:
            try:
                current = _mount_at(mp)
                if current and current.get("fstype") == "cifs":
                    if (
                        current.get("source", "").rstrip("/")
                        == source.rstrip("/")
                    ):
                        unmount_mountpoint(mp, source, sid)
                remove_credentials(sid)
            except SmbError as exc:
                LOG.warning("disable %s failed: %s", sid, exc)
                rt["error"] = str(exc)
            rt["state"] = "disabled"
            runtime[sid] = rt
            continue

        if not cifs["supported"]:
            rt["state"] = "unsupported"
            rt["error"] = cifs["reason"]
            runtime[sid] = rt
            continue

        try:
            current = _mount_at(mp)
        except Exception:
            current = None
        if current:
            if (
                current.get("fstype") == "cifs"
                and current.get("source", "").rstrip("/") == source.rstrip("/")
            ):
                rt["state"] = "mounted"
                rt["success_at"] = rt.get("attempt_at")
                runtime[sid] = rt
                _clear_fail_log(sid)
                scan_ready = True
                continue
            rt["state"] = "conflict"
            rt["error"] = (
                f"挂载点被 {current.get('source', '')} "
                f"({current.get('fstype', '')}) 占用"
            )
            runtime[sid] = rt
            _fail_log_throttled(sid, f"{sid}: {rt['error']}")
            continue

        try:
            _resolve_mountpoint(mp)
        except SmbError as exc:
            rt["state"] = "mount_failed"
            rt["error"] = str(exc)
            runtime[sid] = rt
            _fail_log_throttled(sid, f"{sid}: {exc}")
            continue

        if not _host_reachable(share["host"]):
            rt["state"] = "waiting_network"
            runtime[sid] = rt
            continue

        try:
            mount_share(share)
            rt["state"] = "mounted"
            rt["success_at"] = time.time()
            _clear_fail_log(sid)
            scan_ready = True
        except SmbError as exc:
            rt["state"] = "mount_failed"
            rt["error"] = str(exc)
            _fail_log_throttled(sid, f"{sid}: {exc}")
        runtime[sid] = rt

    for sid in list(state.keys()):
        if sid not in seen:
            _unmount_state_entry(sid, state.pop(sid))
            changed_state = True
            LOG.info("removed share %s", sid)

    if scan_ready and need_scan():
        trigger_mpd_scan()

    if changed_state:
        _save_daemon_state(state)
    rt_out = {"updated": time.time(), "shares": runtime}
    _write_json_file(_runtime_status_path(), rt_out)
    for sid in list(_FAIL_LOG.keys()):
        if sid not in seen:
            _FAIL_LOG.pop(sid, None)
    return rt_out


def daemon_main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    stop = threading.Event()

    def _stop(signum, _frame):
        LOG.info("signal %s received, stopping", signum)
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    _runtime_dir()
    state = _load_daemon_state()
    LOG.info("started (shares=%d, cifs_supported=%s)", len(load_config()["shares"]), cifs_info()["supported"])
    try:
        while not stop.is_set():
            try:
                daemon_step(state)
            except SmbError as exc:
                LOG.warning("daemon step failed: %s", exc)
            except Exception:
                LOG.exception("daemon step crashed")
            stop.wait(SLEEP_SECONDS)
    finally:
        for sid, entry in list(state.items()):
            _unmount_state_entry(sid, entry)
        _save_daemon_state({})
        LOG.info("stopped")
    return 0


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--once":
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s",
        )
        state = _load_daemon_state()
        try:
            result = daemon_step(state)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        except SmbError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            return 1
    return daemon_main()


if __name__ == "__main__":
    raise SystemExit(main())
