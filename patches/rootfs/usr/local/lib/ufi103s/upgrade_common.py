#!/usr/bin/env python3
"""Shared helpers for UFI103S SquashFS sysupgrade (web UI and CLI).

Runtime staging uses the external USB disk first (label ``ufi103s-usb``)
and falls back to the internal eMMC persist tree when the USB disk is
missing, unwritable, full, or fails read-back verification.
"""

from __future__ import annotations

import fcntl
import hashlib
import os
import re
import shutil
import sys
import time
from pathlib import Path

import usbstore

PERSIST = usbstore.PERSIST
UPGRADE_DIR = PERSIST / "upgrade"
SYSTEM_DIR = PERSIST / "system"
STATE_DIR = PERSIST / "state"
PENDING = UPGRADE_DIR / "pending"
PAYLOAD = UPGRADE_DIR / "root.squashfs.new"
PART_TMP = UPGRADE_DIR / "root.squashfs.new.part"

HEADER_SIZE = 4096
MAGIC = "UFI103S-SYSUPGRADE-V1"
MAX_ROOTFS = 512 * 1024 * 1024
SAFE_MAX_ROOTFS = 511 * 1024 * 1024
RELEASE_FILE = Path("/etc/ufi103s-release")
VERSION_RE = re.compile(r"^[A-Za-z0-9._+-]{1,80}$")
KERNEL_RE = re.compile(r"^[A-Za-z0-9._+-]{1,80}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class UpgradeError(Exception):
    pass


class RetryFallbackError(UpgradeError):
    """USB write/verify failed after streaming began; ask client to retry."""


def mark_usb_failed(reason: str = "") -> None:
    usbstore.mark_failure(reason)


def log_upgrade(message: str) -> None:
    print(f"{int(time.time())} upgrade: {message}", file=sys.stderr, flush=True)


def parse_kv_text(text: str) -> dict:
    out = {}
    for line in text.replace("\x00", "\n").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        out[key.strip()] = value.strip()
    return out


def read_kv(path: Path) -> dict:
    try:
        return parse_kv_text(path.read_text(encoding="ascii", errors="replace"))
    except OSError:
        return {}


def read_release() -> dict:
    return read_kv(RELEASE_FILE)


def current_kernel() -> str:
    rel = read_release()
    return rel.get("KERNEL") or os.uname().release


def current_info() -> dict:
    info = read_kv(SYSTEM_DIR / "current.info")
    rel = read_release()
    try:
        size = int(info.get("squashfs_size", "0") or 0)
    except ValueError:
        size = 0
    return {
        "version": info.get("version") or rel.get("VERSION") or "unknown",
        "kernel": info.get("kernel") or rel.get("KERNEL") or os.uname().release,
        "squashfs_size": size,
        "sha256": info.get("sha256", ""),
    }


def _upgrade_dirs() -> list[tuple[Path, str]]:
    dirs: list[tuple[Path, str]] = []
    root = usbstore.ensure()
    if root is not None:
        dirs.append((root / "upgrade", "usb"))
    dirs.append((UPGRADE_DIR, "emmc"))
    return dirs


def resolve_pending() -> tuple[Path, str] | None:
    """Return (upgrade_dir, storage) for the active pending manifest.

    A dead/unmounted external filesystem must not turn read-only status or
    page polling into HTTP 500 errors; unreadable candidates are skipped.
    """
    candidates: list[tuple[Path, str, dict]] = []
    for directory, storage in _upgrade_dirs():
        pending = directory / "pending"
        try:
            if not pending.is_file():
                continue
            text = pending.read_text(encoding="ascii", errors="replace")
        except FileNotFoundError:
            continue
        except OSError as exc:
            if storage == "usb":
                usbstore.mark_runtime_failure(f"usb pending read failed: {exc}")
            continue
        candidates.append((directory, storage, parse_kv_text(text)))
    if not candidates:
        return None
    if len(candidates) > 1:
        def sort_key(item):
            try:
                return int(item[2].get("created", "0") or "0")
            except ValueError:
                return 0
        candidates.sort(key=sort_key, reverse=True)
    directory, storage, _ = candidates[0]
    return directory, storage


def has_pending() -> bool:
    return resolve_pending() is not None


def pending_payload_path() -> Path | None:
    loc = resolve_pending()
    if loc is None:
        return None
    return loc[0] / "root.squashfs.new"


def pending_info() -> dict | None:
    loc = resolve_pending()
    if loc is None:
        return None
    directory, storage = loc
    data = read_kv(directory / "pending")
    if not data:
        return None
    try:
        data["size"] = int(data.get("size", "0"))
    except ValueError:
        data["size"] = 0
    try:
        data["payload_present"] = (directory / "root.squashfs.new").is_file()
    except OSError:
        data["payload_present"] = False
    data["storage"] = storage
    return data


def parse_header_bytes(data: bytes) -> dict:
    if len(data) != HEADER_SIZE:
        raise UpgradeError("固件头长度错误")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise UpgradeError("固件头不是 ASCII")
    lines = [line.strip() for line in text.replace("\x00", "\n").splitlines()]
    lines = [line for line in lines if line]
    if not lines or lines[0] != MAGIC:
        raise UpgradeError("不是 UFI103S sysupgrade 固件包")
    fields = {}
    for line in lines[1:]:
        if "=" not in line:
            raise UpgradeError("固件头字段格式错误")
        key, value = line.split("=", 1)
        key = key.strip()
        if key in fields:
            raise UpgradeError(f"固件头字段重复: {key}")
        fields[key] = value.strip()
    validate_header(fields)
    return fields


def validate_header(fields: dict, check_kernel: bool = True) -> None:
    if fields.get("format") != "squashfs":
        raise UpgradeError("仅支持 SquashFS 固件包")
    version = fields.get("version", "")
    kernel = fields.get("kernel", "")
    sha = fields.get("sha256", "")
    if not VERSION_RE.match(version):
        raise UpgradeError("固件版本字段无效")
    if not KERNEL_RE.match(kernel):
        raise UpgradeError("内核版本字段无效")
    if check_kernel and kernel != current_kernel():
        raise UpgradeError(
            f"内核版本不匹配：固件 {kernel}，当前 {current_kernel()}"
        )
    if not SHA_RE.match(sha):
        raise UpgradeError("SHA256 字段无效")
    try:
        size = int(fields.get("size", ""))
    except ValueError:
        raise UpgradeError("固件大小字段无效")
    if size <= 0 or size > SAFE_MAX_ROOTFS:
        raise UpgradeError("SquashFS 大小超出允许范围")
    fields["size"] = size


def make_header(version: str, kernel: str, sha256: str, size: int) -> bytes:
    fields = {
        "version": version,
        "kernel": kernel,
        "format": "squashfs",
        "size": str(size),
        "sha256": sha256,
    }
    validate_header(fields, check_kernel=False)
    text = MAGIC + "\n" + "\n".join(f"{k}={v}" for k, v in fields.items()) + "\n"
    raw = text.encode("ascii")
    if len(raw) > HEADER_SIZE:
        raise UpgradeError("header too large")
    return raw.ljust(HEADER_SIZE, b"\n")


def fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _lock_path() -> Path:
    run = Path("/run")
    if run.is_dir() and os.access(run, os.W_OK):
        return run / "ufi103s-upgrade.lock"
    return Path("/tmp/ufi103s-upgrade.lock")


def check_free_space(directory: Path, payload_size: int) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    st = os.statvfs(directory)
    free = st.f_bavail * st.f_frsize
    need = payload_size + 64 * 1024 * 1024
    if free < need:
        raise UpgradeError(
            f"暂存分区剩余空间不足：需要约 {need // (1024*1024)} MiB，"
            f"可用 {free // (1024*1024)} MiB"
        )


def _verify_file(path: Path, size: int, sha256: str) -> None:
    if path.stat().st_size != size:
        raise UpgradeError("暂存固件写入后大小不一致")
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as f:
        first = f.read(4)
        if first != b"hsqs":
            raise UpgradeError("固件内容不是 SquashFS 镜像")
        h.update(first)
        total += len(first)
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    if total != size:
        raise UpgradeError("暂存固件写入后大小不一致")
    if h.hexdigest() != sha256:
        raise UpgradeError("暂存固件写入后回读校验失败")


class Stager:
    """Stream a validated SquashFS payload into the U-first staging dir."""

    def __init__(self, header: dict):
        validate_header(dict(header))
        self.header = dict(header)
        self.size = int(header["size"])
        self.sha256 = header["sha256"]
        self.hash = hashlib.sha256()
        self.written = 0
        self.fp = None
        self.lock_fp = None
        self.top_four = b""
        self.upgrade_dir: Path | None = None
        self.storage: str = ""
        self.part_tmp: Path | None = None
        self.payload: Path | None = None
        self.pending: Path | None = None

    def __enter__(self):
        if has_pending():
            raise UpgradeError("已有待重启的升级包，请先重启升级或取消")
        lock_path = _lock_path()
        self.lock_fp = open(lock_path, "a+")
        try:
            fcntl.flock(self.lock_fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.lock_fp.close()
            self.lock_fp = None
            raise UpgradeError("另一个升级任务正在进行")
        try:
            if has_pending():
                raise UpgradeError("已有待重启的升级包，请先重启升级或取消")
            need = self.size + 64 * 1024 * 1024
            upgrade_dir, storage = usbstore.select_dir(
                "upgrade", required_free=need, probe=True
            )
            self.upgrade_dir = upgrade_dir
            self.storage = storage
            check_free_space(upgrade_dir, self.size)
            self.part_tmp = upgrade_dir / "root.squashfs.new.part"
            self.payload = upgrade_dir / "root.squashfs.new"
            self.pending = upgrade_dir / "pending"
            try:
                self.part_tmp.unlink()
            except FileNotFoundError:
                pass
            self.fp = open(self.part_tmp, "wb")
            log_upgrade(
                f"stage_start version={self.header['version']} "
                f"size={self.size} storage={self.storage}"
            )
            return self
        except Exception as exc:
            if self.storage == "usb":
                usbstore.mark_failure(f"stage open failed: {exc}")
            self.abort()
            log_upgrade(f"stage_error error={exc}")
            raise

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None:
            self.abort()
        else:
            self._release()
        return False

    def write(self, data: bytes) -> None:
        if self.fp is None:
            raise UpgradeError("upload not started")
        if not data:
            return
        if self.written + len(data) > self.size:
            raise UpgradeError("上传数据超过固件头声明的大小")
        if len(self.top_four) < 4:
            self.top_four += data[: 4 - len(self.top_four)]
        try:
            self.fp.write(data)
        except OSError as exc:
            if self.storage == "usb":
                usbstore.mark_failure(f"upload write failed: {exc}")
            raise
        self.hash.update(data)
        self.written += len(data)

    def finish(self) -> dict:
        try:
            if self.fp is None:
                raise UpgradeError("upload not started")
            if self.written != self.size:
                raise UpgradeError(
                    f"上传大小不匹配：收到 {self.written}，应为 {self.size}"
                )
            if self.top_four != b"hsqs":
                raise UpgradeError("固件内容不是 SquashFS 镜像")
            got = self.hash.hexdigest()
            if got != self.sha256:
                raise UpgradeError("SHA256 校验失败")
            self.fp.flush()
            os.fsync(self.fp.fileno())
            self.fp.close()
            self.fp = None
            assert self.part_tmp is not None
            assert self.payload is not None
            assert self.pending is not None
            assert self.upgrade_dir is not None
            try:
                _verify_file(self.part_tmp, self.size, self.sha256)
            except Exception as exc:
                if self.storage == "usb":
                    usbstore.mark_failure("upload read-back verification failed")
                    raise RetryFallbackError(
                        "U 盘写入后回读校验失败，正在改用内置存储自动重试"
                    ) from exc
                raise
            os.replace(self.part_tmp, self.payload)
            os.chmod(self.payload, 0o600)
            manifest = {
                "version": self.header["version"],
                "kernel": self.header["kernel"],
                "format": "squashfs",
                "size": str(self.size),
                "sha256": self.sha256,
                "created": str(int(time.time())),
                "storage": self.storage,
            }
            tmp = self.pending.with_name("pending.new")
            with open(tmp, "w", encoding="ascii") as f:
                for k, v in manifest.items():
                    f.write(f"{k}={v}\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.pending)
            fsync_dir(self.upgrade_dir)
            log_upgrade(
                f"stage_done version={self.header['version']} "
                f"size={self.size} storage={self.storage} sha256={self.sha256}"
            )
            return manifest
        except Exception as exc:
            try:
                if self.fp is not None:
                    self.fp.close()
            except OSError:
                pass
            self.fp = None
            try:
                if self.part_tmp is not None:
                    self.part_tmp.unlink()
            except OSError:
                pass
            log_upgrade(f"stage_failed error={exc}")
            raise
        finally:
            self._release()

    def abort(self) -> None:
        try:
            if self.fp is not None:
                self.fp.close()
        except OSError:
            pass
        self.fp = None
        try:
            if self.part_tmp is not None:
                self.part_tmp.unlink()
        except OSError:
            pass
        self._release()

    def _release(self) -> None:
        if self.lock_fp is not None:
            try:
                fcntl.flock(self.lock_fp.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                self.lock_fp.close()
            except OSError:
                pass
            self.lock_fp = None


def cancel_pending() -> bool:
    removed = False
    for directory, _storage in _upgrade_dirs():
        for name in ("root.squashfs.new.part", "root.squashfs.new", "pending", "pending.new"):
            p = directory / name
            try:
                p.unlink()
                removed = True
            except FileNotFoundError:
                pass
        fsync_dir(directory)
    if removed:
        log_upgrade("pending cancelled")
    return removed


def load_package_file(path: Path) -> tuple[bytes, dict, int]:
    with open(path, "rb") as f:
        header_bytes = f.read(HEADER_SIZE)
        header = parse_header_bytes(header_bytes)
        f.seek(0, os.SEEK_END)
        total = f.tell()
    if total != HEADER_SIZE + int(header["size"]):
        raise UpgradeError(
            f"固件文件大小不符：文件 {total} 字节，头部声明 {HEADER_SIZE + int(header['size'])} 字节"
        )
    return header_bytes, header, total


def stage_package_file(path: Path) -> dict:
    _, header, total = load_package_file(path)
    for attempt in range(2):
        stager = Stager(header)
        try:
            stager.__enter__()
            with open(path, "rb") as f:
                f.seek(HEADER_SIZE)
                remaining = int(header["size"])
                while remaining:
                    chunk = f.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise UpgradeError("读取固件文件时提前结束")
                    stager.write(chunk)
                    remaining -= len(chunk)
            return stager.finish()
        except RetryFallbackError:
            stager.abort()
            if attempt == 0:
                log_upgrade("cli_retry storage=emmc reason=usb_verify_failed")
                continue
            raise
        except OSError as exc:
            used_usb = getattr(stager, "storage", "") == "usb"
            stager.abort()
            if used_usb and attempt == 0:
                mark_usb_failed(f"cli upload write failed: {exc}")
                log_upgrade("cli_retry storage=emmc reason=usb_write_failed")
                continue
            raise
        except Exception:
            stager.abort()
            raise
    raise UpgradeError("暂存失败")


def status_json() -> dict:
    rel = read_release()
    cur = current_info()
    pend = pending_info()
    failed = read_kv(STATE_DIR / "upgrade_failed")
    last_up = read_kv(STATE_DIR / "last_upgrade")
    boot_ok = (STATE_DIR / "boot_ok").is_file()
    try:
        tries = int((STATE_DIR / "boot_tries").read_text().strip() or "0")
    except OSError:
        tries = 0
    except ValueError:
        tries = 0
    usb_state = usbstore.status()
    root = usbstore.ensure()
    return {
        "release": rel,
        "current": cur,
        "pending": pend,
        "failed": failed,
        "last_upgrade": last_up,
        "boot_ok": boot_ok,
        "boot_tries": tries,
        "storage": {
            "usb_ready": root is not None,
            "usb_state": usb_state["state"],
            "usb_failure": usb_state["failure"],
            "usb_probe": usb_state["probe"],
            "usb_mount": str(usbstore.USB_MOUNT),
            "usb_mode": usb_state["mode"],
            "usb_mode_enabled": usb_state["mode_enabled"],
            "usb_mode_uuid": usb_state["mode_info"].get("uuid", ""),
            "usb_mode_info": usb_state["mode_info"],
            "usb_boot": usb_state["boot"],
            "usb_fallback_active": usb_state.get("fallback_active", False),
            "usb_fallback": usb_state.get("fallback", {}),
            "usb_warning": usb_state["warning"],
        },
    }
