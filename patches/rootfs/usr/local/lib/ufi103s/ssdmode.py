#!/usr/bin/env python3
"""High-performance external SSD storage mode (overlay + OpenCode).

Default mode is pure eMMC: no external disk is probed or mounted by the
initramfs or rootfs.  Enabling this mode requires a single ext4 disk labelled
``ufi103s-ssd`` that passes a write/fsync/read performance check and has
enough free space for the overlay upper directory plus OpenCode data.

The panel action only validates the disk and writes ``state/ssd_pending``.
The real, consistent snapshot copy happens in the Lite initramfs on the next
boot, before the overlay is mounted and before any userspace service runs:

* enable  : eMMC overlay/upper + OpenCode home -> SSD, verify, set ssd_mode
* migrate : old SSD (or eMMC fallback) -> new SSD, verify, switch flag
* disable : SSD overlay/upper + OpenCode home -> eMMC, verify, clear flag

If an enabled SSD is missing or cannot be mounted at boot, the initramfs
falls back to eMMC, writes ``state/ssd_fallback`` and never silently switches
back to the old disk.  The user must explicitly disable (keeping the eMMC
fallback data) or migrate to a new disk.
"""

from __future__ import annotations

import fcntl
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

LIB_DIR = Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import usbstore  # noqa: E402

PERSIST = usbstore.PERSIST
STATE_DIR = PERSIST / "state"
SSD_LABEL = os.environ.get("UFI103S_SSD_LABEL", "ufi103s-ssd")
SSD_MOUNT = Path(os.environ.get("UFI103S_SSD_MOUNT", "/mnt/ufi103s-ssd"))
SSD_DATA_NAME = "ufi103s"
MODE_FILE = STATE_DIR / "ssd_mode"
FALLBACK_FILE = STATE_DIR / "ssd_fallback"
PENDING_FILE = STATE_DIR / "ssd_pending"
BOOT_FILE = STATE_DIR / "ssd_mode_boot"
LAST_OP_FILE = STATE_DIR / "ssd_last_op"

SSD_MAX_FSYNC_MS = float(os.environ.get("UFI103S_SSD_MAX_FSYNC_MS", "200"))
SSD_MIN_WRITE_MBPS = float(os.environ.get("UFI103S_SSD_MIN_WRITE_MBPS", "10"))
SSD_MIN_READ_MBPS = float(os.environ.get("UFI103S_SSD_MIN_READ_MBPS", "15"))
SSD_SPEED_BYTES = int(
    os.environ.get("UFI103S_SSD_SPEED_BYTES", str(16 * 1024 * 1024))
)
SSD_MIGRATION_MARGIN = int(
    os.environ.get("UFI103S_SSD_MIGRATION_MARGIN", str(512 * 1024 * 1024))
)
_ACTION_LOCK = threading.Lock()


class SsdModeError(Exception):
    pass


def _now() -> int:
    return int(time.time())


def _read_kv(path: Path) -> dict:
    out: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key:
            out[key] = value.strip()
    return out


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _write_text_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    _fsync_dir(path.parent)


def _write_kv(path: Path, fields: dict) -> None:
    _write_text_atomic(path, "".join(f"{k}={v}\n" for k, v in fields.items()))


def _clear_file(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass
    try:
        _fsync_dir(path.parent)
    except OSError:
        pass


def _log(message: str) -> None:
    print(f"{_now()} ssd-mode: {message}", file=sys.stderr, flush=True)


def _write_last_op(action: str, result: str, reason: str = "") -> None:
    try:
        _write_kv(
            LAST_OP_FILE,
            {
                "action": action,
                "result": result,
                "reason": reason,
                "time": _now(),
            },
        )
    except OSError:
        pass


def _lock_path() -> Path:
    usbstore._ensure_run_dir()
    return usbstore.RUN_DIR / "ufi103s-ssd-mode.lock"


class _OpLock:
    def __enter__(self):
        self.fp = open(_lock_path(), "a+")
        try:
            fcntl.flock(self.fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.fp.close()
            self.fp = None
            raise SsdModeError("另一个外置存储任务正在进行")
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.fp is not None:
            try:
                fcntl.flock(self.fp.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                self.fp.close()
            except OSError:
                pass
        return False


def mode_enabled() -> bool:
    return MODE_FILE.is_file()


def mode_info() -> dict:
    return _read_kv(MODE_FILE) if mode_enabled() else {}


def fallback_active() -> bool:
    return mode_enabled() and FALLBACK_FILE.is_file()


def fallback_info() -> dict:
    return _read_kv(FALLBACK_FILE) if fallback_active() else {}


def pending_info() -> dict:
    return _read_kv(PENDING_FILE) if PENDING_FILE.is_file() else {}


def _mount_source(target: Path) -> str:
    try:
        text = Path("/proc/self/mounts").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    target_s = str(target)
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1].replace("\\040", " ") == target_s:
            return parts[0]
    return ""


def _mounts_for_dev(dev: str) -> list[str]:
    try:
        text = Path("/proc/self/mounts").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    real = os.path.realpath(dev)
    out: list[str] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and os.path.realpath(parts[0]) == real:
            out.append(parts[1].replace("\\040", " "))
    return out


def _mount_at(dev: str, mountpoint: Path) -> None:
    mountpoint.mkdir(parents=True, exist_ok=True)
    try:
        res = usbstore._run(
            ["mount", "-t", "ext4", "-o", "rw,noatime,lazytime", dev, str(mountpoint)],
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SsdModeError(f"挂载外接 SSD 失败：{exc}") from exc
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        raise SsdModeError(f"挂载外接 SSD 失败：{detail or res.returncode}")


def _unmount_at(mountpoint: Path) -> None:
    try:
        res = usbstore._run(["umount", str(mountpoint)], timeout=10)
        if res.returncode != 0:
            usbstore._run(["umount", "-l", str(mountpoint)], timeout=6)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _dir_size(path: Path) -> int:
    total = 0
    seen: set[tuple[int, int]] = set()
    if not path.exists():
        return 0
    for root, dirs, files in os.walk(path, followlinks=False):
        for name in files:
            p = Path(root) / name
            try:
                st = p.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            key = (st.st_dev, st.st_ino)
            if key in seen:
                continue
            seen.add(key)
            total += st.st_size
    return total


def _emmc_sources() -> tuple[Path, Path]:
    return PERSIST / "overlay" / "upper", PERSIST / "state" / "aa" / "opencode"


def _ssd_sources() -> tuple[Path, Path]:
    root = SSD_MOUNT / SSD_DATA_NAME
    return root / "overlay" / "upper", root / "opencode"


def _source_bytes_for_enable() -> int:
    upper, opencode = _emmc_sources()
    return _dir_size(upper) + _dir_size(opencode)


def _source_bytes_for_disable() -> int:
    upper, opencode = _ssd_sources()
    return _dir_size(upper) + _dir_size(opencode)


def _active_ssd_mounted() -> bool:
    src = _mount_source(SSD_MOUNT)
    if not src:
        return False
    info = mode_info()
    uuid = info.get("uuid", "")
    if not uuid:
        return False
    try:
        from_device = usbstore._ext4_info(os.path.realpath(src))
    except OSError:
        from_device = None
    if not from_device or from_device.get("uuid") != uuid:
        return False
    return True


def _check_no_pending() -> None:
    if PENDING_FILE.is_file():
        info = pending_info()
        raise SsdModeError(
            f"存在待重启应用的外置存储任务（{info.get('action', '未知')}），"
            "请先重启设备或取消该任务"
        )


def _check_no_active_upgrade() -> None:
    try:
        import upgrade_common as uc

        if uc.has_pending():
            raise SsdModeError("存在待重启的升级包，请先重启升级或取消")
    except ImportError:
        pass
    for directory in (PERSIST / "upgrade",):
        if not directory.is_dir():
            continue
        for name in ("pending", "pending.new", "root.squashfs.new", "root.squashfs.new.part"):
            if (directory / name).exists():
                raise SsdModeError("升级目录仍有文件，请先完成或取消升级")


def _candidate_disks() -> list[dict]:
    return usbstore.list_usb_ext4(label=SSD_LABEL)


def _single_target(exclude_uuid: str = "", exclude_src: str = "") -> dict:
    candidates = _candidate_disks()
    targets: list[dict] = []
    excluded_real = os.path.realpath(exclude_src) if exclude_src else ""
    for info in candidates:
        uuid = info.get("uuid", "")
        dev = info.get("dev", "")
        if not dev:
            continue
        if exclude_uuid and uuid == exclude_uuid:
            continue
        if excluded_real and os.path.realpath(dev) == excluded_real:
            continue
        targets.append(info)
    if not targets:
        raise SsdModeError(
            f"未检测到外接 SSD：需要单个 ext4 文件系统且卷标为 {SSD_LABEL}"
            + ("（换盘时旧盘保持接入并接入新盘）" if exclude_uuid else "")
        )
    if len(targets) != 1:
        raise SsdModeError("检测到多个外接 SSD，请只保留一个目标盘后再操作")
    info = targets[0]
    dev = info.get("dev", "")
    if not info.get("uuid"):
        raise SsdModeError("无法读取外接 SSD 的 UUID")
    mounted = _mounts_for_dev(dev)
    if mounted:
        raise SsdModeError(f"目标 SSD 已被挂载（{mounted[0]}），请先卸载后再操作")
    return info


def _speed_test(root: Path) -> dict:
    """Check fsync latency plus a small sequential write/read throughput."""
    root.mkdir(parents=True, exist_ok=True)
    try:
        usb_stats = usbstore.probe_writable(root)
        try:
            (root / usbstore.PROBE_FILE).unlink()
        except OSError:
            pass
    except OSError as exc:
        raise SsdModeError(f"SSD 写入测试失败：{exc}") from exc
    size = max(1024 * 1024, SSD_SPEED_BYTES)
    block = os.urandom(1024 * 1024)
    size = (size // len(block)) * len(block)
    probe = root / ".ufi103s-ssd-speed.tmp"
    h = hashlib.sha256()
    t0 = time.monotonic()
    try:
        with open(probe, "wb") as f:
            remaining = size
            while remaining > 0:
                n = min(remaining, len(block))
                f.write(block[:n])
                h.update(block[:n])
                remaining -= n
            f.flush()
            os.fsync(f.fileno())
        t1 = time.monotonic()
        rh = hashlib.sha256()
        with open(probe, "rb") as f:
            # Drop the just-written pages from the page cache so the measured
            # read throughput reflects the disk rather than RAM.
            if hasattr(os, "posix_fadvise") and hasattr(os, "POSIX_FADV_DONTNEED"):
                try:
                    os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
                except OSError:
                    pass
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                rh.update(chunk)
        t2 = time.monotonic()
        if rh.digest() != h.digest():
            raise SsdModeError("SSD 读写回读校验失败")
    except OSError as exc:
        raise SsdModeError(f"SSD 性能测试失败：{exc}") from exc
    finally:
        try:
            probe.unlink()
        except OSError:
            pass
    write_s = max(1e-6, t1 - t0)
    read_s = max(1e-6, t2 - t1)
    write_mbps = (size / (1024 * 1024)) / write_s
    read_mbps = (size / (1024 * 1024)) / read_s
    stats = {
        "fsync_ms": usb_stats.get("fsync_ms", 0.0),
        "write_mbps": round(write_mbps, 1),
        "read_mbps": round(read_mbps, 1),
        "test_bytes": size,
    }
    if float(stats["fsync_ms"]) > SSD_MAX_FSYNC_MS:
        raise SsdModeError(
            f"SSD 性能不达标：fsync {stats['fsync_ms']}ms，超过 {SSD_MAX_FSYNC_MS:g}ms 上限"
        )
    if write_mbps < SSD_MIN_WRITE_MBPS:
        raise SsdModeError(
            f"SSD 性能不达标：顺序写入 {stats['write_mbps']}MB/s，低于 {SSD_MIN_WRITE_MBPS:g}MB/s"
        )
    if read_mbps < SSD_MIN_READ_MBPS:
        raise SsdModeError(
            f"SSD 性能不达标：顺序读取 {stats['read_mbps']}MB/s，低于 {SSD_MIN_READ_MBPS:g}MB/s"
        )
    return stats


def _check_space(free_bytes: int, need_bytes: int, where: str) -> None:
    required = need_bytes + SSD_MIGRATION_MARGIN
    if free_bytes < required:
        raise SsdModeError(
            f"{where}可用空间不足：需要 {required} 字节（含 {SSD_MIGRATION_MARGIN} 字节余量），"
            f"可用 {free_bytes} 字节"
        )


def _test_target(dev: str, need_bytes: int, where: str) -> dict:
    usbstore._ensure_run_dir()
    tmp = usbstore.RUN_DIR / "ufi103s-ssd-check"
    _unmount_at(tmp)
    try:
        tmp.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SsdModeError(f"无法创建 SSD 检查挂载点：{exc}") from exc
    _mount_at(dev, tmp)
    try:
        root = tmp / SSD_DATA_NAME
        root.mkdir(parents=True, exist_ok=True)
        stats = _speed_test(root)
        st = os.statvfs(root)
        free = int(st.f_bavail) * int(st.f_frsize)
        _check_space(free, need_bytes, where)
        stats["free_bytes"] = free
        return stats
    finally:
        _unmount_at(tmp)
        try:
            tmp.rmdir()
        except OSError:
            pass


def _write_pending(action: str, target_uuid: str = "") -> None:
    fields = {
        "action": action,
        "target_uuid": target_uuid,
        "target_label": SSD_LABEL,
        "created": _now(),
    }
    _write_kv(PENDING_FILE, fields)
    _log(f"staged action={action} target_uuid={target_uuid}")


def enable() -> dict:
    with _ACTION_LOCK, _OpLock():
        if mode_enabled():
            raise SsdModeError("已启用高性能外置模式；更换新盘请使用迁移，或先回退 eMMC")
        _check_no_pending()
        _check_no_active_upgrade()
        _clear_file(FALLBACK_FILE)
        target = _single_target()
        dev = target["dev"]
        uuid = target["uuid"]
        need = _source_bytes_for_enable()
        stats = _test_target(dev, need, "外接 SSD ")
        _write_pending("enable", uuid)
        message = (
            "外接 SSD 检查通过，已生成迁移任务；请点击“重启并应用”。"
            "设备将在启动早期迁移整个 overlay 与应用数据并校验，失败会自动继续使用 eMMC"
        )
        _log(f"action=enable staged uuid={uuid} need={need} stats={stats}")
        return {
            "ok": True,
            "action": "enable",
            "pending": True,
            "reboot_required": True,
            "uuid": uuid,
            "device": dev,
            "probe": stats,
            "message": message,
        }


def disable(force: bool = False) -> dict:
    with _ACTION_LOCK, _OpLock():
        if not mode_enabled():
            raise SsdModeError("当前未启用高性能外置模式")
        _check_no_pending()
        if fallback_active():
            _clear_file(MODE_FILE)
            _clear_file(FALLBACK_FILE)
            _write_last_op("disable", "ok", "fallback 数据保留在 eMMC")
            _log("action=disable fallback-preserved")
            return {
                "ok": True,
                "action": "disable",
                "preserved_fallback": True,
                "reboot_required": False,
                "message": "已关闭高性能外置模式并保留 eMMC 回退数据；当前及以后均使用 eMMC 默认模式",
            }
        if not _active_ssd_mounted():
            if not force:
                raise SsdModeError(
                    "当前外接 SSD 未挂载，无法迁移回 eMMC；如确认保留 eMMC 数据并强制关闭，请使用强制回退"
                )
            _clear_file(MODE_FILE)
            _clear_file(FALLBACK_FILE)
            _write_last_op("disable", "ok", "forced")
            _log("action=disable forced")
            return {
                "ok": True,
                "action": "disable",
                "forced": True,
                "reboot_required": False,
                "message": "已强制关闭高性能外置模式（保留 eMMC 数据，未迁移 SSD 数据）",
            }
        _check_no_active_upgrade()
        need = _source_bytes_for_disable()
        st = os.statvfs(PERSIST)
        free = int(st.f_bavail) * int(st.f_frsize)
        _check_space(free, need, "eMMC ")
        _write_pending("disable")
        message = (
            "已生成回退任务；请点击“重启并应用”。"
            "设备将在启动早期把 SSD 上的整个 overlay 与应用数据迁移回 eMMC 并校验，成功后关闭外置模式"
        )
        _log(f"action=disable staged need={need}")
        return {
            "ok": True,
            "action": "disable",
            "pending": True,
            "reboot_required": True,
            "message": message,
        }


def migrate() -> dict:
    with _ACTION_LOCK, _OpLock():
        if not mode_enabled():
            raise SsdModeError("尚未启用高性能外置模式，请直接启用")
        _check_no_pending()
        _check_no_active_upgrade()
        old = mode_info()
        old_uuid = old.get("uuid", "")
        fallback = fallback_active()
        if fallback:
            upper, opencode = _emmc_sources()
        else:
            if not _active_ssd_mounted():
                raise SsdModeError(
                    "当前外接 SSD 未挂载，无法确认迁移源；请先重启让系统进入回退状态，再迁移到新盘"
                )
            upper, opencode = _ssd_sources()
        need = _dir_size(upper) + _dir_size(opencode)
        exclude_src = _mount_source(SSD_MOUNT)
        target = _single_target(exclude_uuid=old_uuid, exclude_src=exclude_src)
        dev = target["dev"]
        uuid = target["uuid"]
        stats = _test_target(dev, need, "新外接 SSD ")
        _write_pending("migrate", uuid)
        message = (
            "新 SSD 检查通过，已生成换盘迁移任务；请点击“重启并应用”。"
            "请在重启时保持新盘接入（旧盘可用时一并接入，便于迁移后清理旧盘旧数据）"
        )
        _log(f"action=migrate staged old={old_uuid} target={uuid} need={need} stats={stats}")
        return {
            "ok": True,
            "action": "migrate",
            "pending": True,
            "reboot_required": True,
            "uuid": uuid,
            "device": dev,
            "probe": stats,
            "message": message,
        }


def cancel_pending() -> dict:
    with _ACTION_LOCK, _OpLock():
        if not PENDING_FILE.is_file():
            return {"ok": True, "action": "cancel", "message": "没有待应用的外置存储任务"}
        info = pending_info()
        _clear_file(PENDING_FILE)
        _log(f"action=cancel pending_action={info.get('action', '')}")
        return {
            "ok": True,
            "action": "cancel",
            "message": "已取消待应用的外置存储任务",
        }


def status() -> dict:
    enabled = mode_enabled()
    info = mode_info() if enabled else {}
    fallback = fallback_active()
    fbinfo = fallback_info() if fallback else {}
    pending = pending_info() if PENDING_FILE.is_file() else {}
    boot = _read_kv(BOOT_FILE)
    last_op = _read_kv(LAST_OP_FILE)
    source = _mount_source(SSD_MOUNT)
    mounted = bool(source)
    active = bool(enabled and not fallback and _active_ssd_mounted())
    opencode_mount = str(PERSIST / "state" / "aa" / "opencode")
    opencode_bound = bool(_mount_source(Path(opencode_mount)))
    if not enabled:
        state = "pending" if pending else "disabled"
    elif fallback:
        state = "fallback"
    elif pending:
        state = "pending"
    elif active:
        state = "ready"
    else:
        state = "error"
    warning = ""
    if enabled and fallback:
        reason = fbinfo.get("reason") or boot.get("reason") or "外接 SSD 不可用"
        warning = (
            f"高性能外置模式已启用，但外接 SSD 不可用，已回退 eMMC：{reason}。"
            "回退数据保留在 eMMC，SSD 恢复后不会静默切回；请迁移到新盘或显式回退并保留回退数据"
        )
    elif enabled and not fallback and not active:
        if mounted:
            warning = "高性能外置模式已启用，但挂载的外接 SSD 与记录的 UUID 不一致；请重启设备或迁移到新盘"
        else:
            warning = "高性能外置模式已启用，但当前外接 SSD 未挂载；请重启设备或迁移到新盘"
    elif active and not opencode_bound:
        warning = "外接 SSD 已挂载，但应用数据未检测到绑定挂载；建议重启设备"
    elif boot.get("result") == "fallback" and enabled and not fallback:
        warning = "本次启动外接 SSD 不可用，已回退 eMMC"
    return {
        "enabled": enabled,
        "mode_info": info,
        "mode_file": str(MODE_FILE),
        "fallback_active": bool(fallback),
        "fallback": fbinfo,
        "pending": pending,
        "pending_active": bool(pending),
        "boot": boot,
        "last_op": last_op,
        "mounted": mounted,
        "source": source,
        "mount": str(SSD_MOUNT),
        "active": active,
        "opencode_bound": opencode_bound,
        "label": SSD_LABEL,
        "state": state,
        "warning": warning,
    }


def main(argv: list[str]) -> int:
    action = argv[1] if len(argv) > 1 else "status"
    try:
        if action == "status":
            print(json_dumps(status()))
            return 0
        if action == "enable":
            result = enable()
        elif action == "disable":
            result = disable(force="--force" in argv[2:])
        elif action == "migrate":
            result = migrate()
        elif action == "cancel":
            result = cancel_pending()
        else:
            print(
                "usage: ssdmode.py {status|enable|disable [--force]|migrate|cancel}",
                file=sys.stderr,
            )
            return 2
    except SsdModeError as exc:
        result = {"ok": False, "error": str(exc), "message": str(exc)}
        print(json_dumps(result))
        return 1
    print(json_dumps(result))
    return 0 if result.get("ok") else 1


def json_dumps(data) -> str:
    import json

    return json.dumps(data, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
