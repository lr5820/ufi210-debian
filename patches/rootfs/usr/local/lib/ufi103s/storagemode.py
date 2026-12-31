#!/usr/bin/env python3
"""Runtime-selectable external USB storage mode (default: eMMC only).

The mode flag lives on eMMC at ``state/usb_mode``.  Without that flag neither
the Lite initramfs nor the rootfs touches any U disk.  Enabling requires the
U disk to be present, mountable, writable/fast enough, and the managed
upgrade staging data to be copied and verified before the flag is written.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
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
MODE_FILE = usbstore.MODE_FILE
MIGRATION_MARGIN = 64 * 1024 * 1024
_ACTION_LOCK = threading.Lock()


class StorageModeError(Exception):
    pass


def _now() -> int:
    return int(time.time())


def _op_path() -> Path:
    usbstore._ensure_run_dir()
    return usbstore.RUN_DIR / "ufi103s-storage-mode.op"


def _lock_path() -> Path:
    usbstore._ensure_run_dir()
    return usbstore.RUN_DIR / "ufi103s-storage-mode.lock"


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


def _kv_text(fields: dict) -> str:
    return "".join(f"{k}={v}\n" for k, v in fields.items())


def _log(message: str) -> None:
    print(f"{_now()} storage-mode: {message}", file=sys.stderr, flush=True)


def _op_write(action: str, state: str, message: str, *, started: int | None = None, error: str = "") -> None:
    data = {
        "action": action,
        "state": state,
        "message": message,
        "error": error,
        "started": int(started or _now()),
        "finished": int(_now()) if state != "running" else 0,
        "pid": os.getpid(),
    }
    try:
        _write_text_atomic(_op_path(), json.dumps(data, ensure_ascii=False) + "\n")
    except OSError:
        pass


def operation_status() -> dict:
    path = _op_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    if data.get("state") == "running":
        pid = data.get("pid")
        if isinstance(pid, int) and pid > 0:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                data["state"] = "error"
                data["error"] = "任务已中断"
                data["message"] = "任务已中断"
                data["finished"] = int(time.time())
            except PermissionError:
                pass
    return data


class _ModeLock:
    def __enter__(self):
        self.fp = open(_lock_path(), "a+")
        try:
            fcntl.flock(self.fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.fp.close()
            self.fp = None
            raise StorageModeError("另一个存储模式任务正在进行")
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


class _UpgradeLock:
    """Hold the same lock used by the firmware stager (no concurrent upload)."""

    def __enter__(self):
        import upgrade_common as uc

        path = uc._lock_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.fp = open(path, "a+")
        try:
            fcntl.flock(self.fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.fp.close()
            self.fp = None
            raise StorageModeError("固件升级/上传任务正在进行")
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


def _check_no_active_upgrade() -> None:
    import upgrade_common as uc

    if uc.has_pending():
        raise StorageModeError("存在待重启的升级包，请先重启升级或取消")
    dirs = [PERSIST / "upgrade"]
    if usbstore.mode_enabled():
        dirs.append(usbstore.USB_DATA / "upgrade")
    for directory in dirs:
        if not directory.is_dir():
            continue
        for name in ("pending", "pending.new", "root.squashfs.new", "root.squashfs.new.part"):
            if (directory / name).exists():
                raise StorageModeError("升级目录仍有文件，请先完成或取消升级")


def _candidate_disks() -> list[dict]:
    candidates = usbstore.list_usb_ext4(label=usbstore.USB_LABEL)
    if not candidates:
        dev = usbstore.find_device()
        if dev:
            info = usbstore._ext4_info(dev)
            if info:
                candidates = [info]
    return candidates


def _request_host_role() -> bool:
    """Switch the shared USB OTG port to host mode for runtime U disk use."""
    helper = Path("/usr/local/sbin/ufi103s-usb-mode")
    if not (helper.is_file() and os.access(helper, os.X_OK)):
        return False
    try:
        res = _run([str(helper), "host"], timeout=15)
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _scan_candidates_for_enable() -> list[dict]:
    candidates = _candidate_disks()
    if candidates:
        return candidates
    if _request_host_role():
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            time.sleep(0.4)
            candidates = _candidate_disks()
            if candidates:
                return candidates
    return candidates


def _mount_source(mountpoint: Path) -> str:
    target = str(mountpoint)
    try:
        with open("/proc/self/mounts", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 3 and parts[1].replace("\\040", " ") == target:
                    return parts[0]
    except OSError:
        pass
    return ""


def _device_mounted_anywhere(dev: str) -> bool:
    real = os.path.realpath(dev)
    try:
        with open("/proc/self/mounts", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 3:
                    if os.path.realpath(parts[0]) == real:
                        return True
    except OSError:
        pass
    return False


def _run(cmd: list[str], timeout: float = 15) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def _mount_at(dev: str, mountpoint: Path) -> None:
    mountpoint.mkdir(parents=True, exist_ok=True)
    try:
        res = _run(
            ["mount", "-t", "ext4", "-o", "rw,noatime,lazytime", dev, str(mountpoint)],
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise StorageModeError(f"挂载 U 盘失败：{exc}") from exc
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        raise StorageModeError(f"挂载 U 盘失败：{detail or res.returncode}")


def _unmount_at(mountpoint: Path, lazy: bool = False) -> None:
    cmd = ["umount"] + (["-l"] if lazy else []) + [str(mountpoint)]
    try:
        res = _run(cmd, timeout=10)
        if res.returncode != 0 and not lazy:
            _run(["umount", "-l", str(mountpoint)], timeout=6)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _usb_root_for(mountpoint: Path) -> Path:
    root = mountpoint / "ufi103s"
    usbstore.ensure_dirs(root)
    return root


def _check_usb_performance(root: Path) -> dict:
    try:
        stats = usbstore.probe_writable(root / "logs")
    except OSError as exc:
        raise StorageModeError(f"U 盘写入测试失败：{exc}") from exc
    limit = float(usbstore.PROBE_FSYNC_LIMIT_MS)
    if float(stats.get("fsync_ms", 0.0)) > limit:
        raise StorageModeError(
            f"U 盘性能不达标：fsync {stats.get('fsync_ms')}ms，超过 {int(limit)}ms 上限"
        )
    return stats


def _managed_path(root: Path, _is_emmc: bool, key: tuple[str, str]) -> Path:
    _kind, name = key
    return root / "upgrade" / name


def _list_managed(root: Path, _is_emmc: bool) -> dict[tuple[str, str], Path]:
    result: dict[tuple[str, str], Path] = {}
    up = root / "upgrade"
    if up.is_dir():
        try:
            for p in sorted(up.iterdir()):
                if p.is_file() and not p.name.endswith(".migrate.tmp"):
                    result[("upgrade", p.name)] = p
        except OSError:
            pass
    return result


def _dirs_for_keys(root: Path, _is_emmc: bool, keys) -> set[Path]:
    dirs = set()
    for kind, _name in keys:
        if kind == "upgrade":
            dirs.add(root / "upgrade")
    return dirs


def _copy_verify(src: Path, dst: Path) -> int:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(dst.name + ".migrate.tmp")
    h = hashlib.sha256()
    size = 0
    try:
        with open(src, "rb") as rf, open(tmp, "wb") as wf:
            while True:
                chunk = rf.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                wf.write(chunk)
                size += len(chunk)
            wf.flush()
            os.fsync(wf.fileno())
        st = src.stat()
        if size != st.st_size:
            raise StorageModeError(f"迁移数据大小不一致：{src.name}")
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        verify = hashlib.sha256()
        vsize = 0
        with open(tmp, "rb") as rf:
            while True:
                chunk = rf.read(1024 * 1024)
                if not chunk:
                    break
                verify.update(chunk)
                vsize += len(chunk)
        if vsize != size or verify.hexdigest() != h.hexdigest():
            raise StorageModeError(f"迁移数据回读校验失败：{src.name}")
        os.replace(tmp, dst)
        return size
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _sync_managed(
    source_root: Path,
    source_is_emmc: bool,
    target_root: Path,
    target_is_emmc: bool,
    progress=None,
) -> tuple[dict[tuple[str, str], Path], dict]:
    usbstore.ensure_dirs(target_root)
    source = _list_managed(source_root, source_is_emmc)
    total = sum(p.stat().st_size for p in source.values())
    free = shutil.disk_usage(target_root).free
    if free < total + MIGRATION_MARGIN:
        raise StorageModeError(
            f"目标存储可用空间不足：需要 {total + MIGRATION_MARGIN} 字节，可用 {free} 字节"
        )
    copied = 0
    files = 0
    for key in sorted(source):
        src = source[key]
        dst = _managed_path(target_root, target_is_emmc, key)
        if progress:
            progress(f"正在迁移 {key[0]}/{key[1]}（{files + 1}/{len(source)}）")
        copied += _copy_verify(src, dst)
        files += 1
    target_dirs = _dirs_for_keys(target_root, target_is_emmc, source.keys())
    for directory in target_dirs:
        _fsync_dir(directory)
    # Remove stale managed files at the target so upgrade staging cannot
    # silently diverge from the selected active store.
    target_now = _list_managed(target_root, target_is_emmc)
    stale = [p for key, p in target_now.items() if key not in source]
    for path in stale:
        try:
            path.unlink()
        except OSError:
            pass
    for directory in _dirs_for_keys(target_root, target_is_emmc, target_now.keys()) | target_dirs:
        _fsync_dir(directory)
    summary = {
        "files": files,
        "bytes": copied,
        "removed_stale": len(stale),
        "source_keys": [f"{k[0]}/{k[1]}" for k in sorted(source)],
    }
    return source, summary


def _remove_managed(source: dict[tuple[str, str], Path], is_emmc: bool, root: Path) -> int:
    removed = 0
    for path in source.values():
        try:
            path.unlink()
            removed += 1
        except OSError:
            pass
    for directory in _dirs_for_keys(root, is_emmc, source.keys()):
        _fsync_dir(directory)
    return removed


def _restore_gadget_role() -> bool:
    """Return the shared OTG port to the default network gadget after disable."""
    helper = Path("/usr/local/sbin/ufi103s-usb-mode")
    if not (helper.is_file() and os.access(helper, os.X_OK)):
        return False
    try:
        res = _run([str(helper), "gadget"], timeout=15)
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _cleanup_managed_on_device(dev: str, skip_dev: str = "") -> int:
    """Best-effort removal of stale managed files from a replaced old U disk."""
    if not dev:
        return 0
    if skip_dev and os.path.realpath(dev) == os.path.realpath(skip_dev):
        return 0
    tmp_mount = usbstore.RUN_DIR / "ufi103s-storage-old-clean"
    _unmount_at(tmp_mount)
    _mount_at(dev, tmp_mount)
    try:
        root = tmp_mount / "ufi103s"
        managed = _list_managed(root, False)
        if not managed:
            return 0
        return _remove_managed(managed, False, root)
    finally:
        _unmount_at(tmp_mount)
        try:
            tmp_mount.rmdir()
        except OSError:
            pass


def _write_mode_flag(uuid: str, label: str, source: str) -> None:
    old = usbstore.mode_info() if usbstore.mode_enabled() else {}
    fields = {
        "mode": "usb",
        "label": label or usbstore.USB_LABEL,
        "uuid": uuid,
        "enabled_at": old.get("enabled_at") or str(_now()),
        "updated_at": str(_now()),
        "source": source,
    }
    _write_text_atomic(MODE_FILE, _kv_text(fields))


def _clear_mode_flag() -> None:
    try:
        MODE_FILE.unlink()
    except OSError:
        pass
    _fsync_dir(MODE_FILE.parent)


def _clear_runtime_markers() -> None:
    for path in (usbstore.READY_PATH, usbstore.FAIL_PATH):
        try:
            path.unlink()
        except OSError:
            pass


def _run_operation(action: str, func) -> dict:
    started = _now()
    _op_write(action, "running", "正在检查 U 盘与迁移前提条件…", started=started)

    def progress(message: str) -> None:
        _op_write(action, "running", message, started=started)

    try:
        result = func(progress)
        message = result.get("message", "操作完成")
        _op_write(action, "ok", message, started=started)
        _log(f"action={action} result=ok {message}")
        result.setdefault("ok", True)
        result.setdefault("message", message)
        return result
    except Exception as exc:
        message = str(exc) or exc.__class__.__name__
        _op_write(action, "error", message, started=started, error=message)
        _log(f"action={action} result=error {message}")
        return {"ok": False, "error": message, "message": message}


def enable(progress=None) -> dict:
    progress = progress or (lambda _msg: None)
    with _ModeLock(), _UpgradeLock():
        if usbstore.mode_enabled():
            raise StorageModeError("已启用 U 盘模式；更换新盘请使用迁移，或先回退 eMMC")
        _check_no_active_upgrade()
        # A stale marker cannot apply while the mode flag is off; eMMC is the
        # source and will be superseded only after verified migration.
        usbstore.clear_fallback()
        progress("正在查找 U 盘（ext4，卷标 ufi103s-usb）…")
        candidates = _scan_candidates_for_enable()
        if len(candidates) != 1:
            if not candidates:
                raise StorageModeError("未检测到 U 盘：需要 ext4 文件系统且卷标为 ufi103s-usb")
            raise StorageModeError("检测到多个 U 盘，请只保留一个后再启用")
        info = candidates[0]
        dev = info["dev"]
        uuid = info["uuid"]
        if not uuid:
            raise StorageModeError("无法读取 U 盘 UUID")
        existing = _mount_source(usbstore.USB_MOUNT)
        mounted_by_us = False
        if existing:
            if os.path.realpath(existing) != os.path.realpath(dev):
                raise StorageModeError(f"挂载点 {usbstore.USB_MOUNT} 已被其他设备占用：{existing}")
        else:
            progress("正在挂载 U 盘并测试写入性能…")
            _mount_at(dev, usbstore.USB_MOUNT)
            mounted_by_us = True
        try:
            root = _usb_root_for(usbstore.USB_MOUNT)
            stats = _check_usb_performance(root)
            progress("U 盘检查通过，正在迁移 eMMC 数据并校验…")
            source, summary = _sync_managed(PERSIST, True, root, False, progress)
            progress("校验通过，正在写入运行期 U 盘模式开关…")
            usbstore.clear_fallback()
            _write_mode_flag(uuid, info.get("label") or usbstore.USB_LABEL, "emmc")
            usbstore._clear_failure()
            ready = usbstore.probe(force=True, wait_device=0)
            if ready is None:
                _clear_mode_flag()
                usbstore.clear_fallback()
                _clear_runtime_markers()
                reason = usbstore.status().get("failure", "未知原因")
                raise StorageModeError(f"U 盘启用校验失败：{reason}")
            removed = _remove_managed(source, True, PERSIST)
            summary.update(
                {
                    "ok": True,
                    "action": "enable",
                    "uuid": uuid,
                    "device": dev,
                    "probe": stats,
                    "source_removed": removed,
                    "message": "U 盘模式已启用，数据迁移与校验通过",
                }
            )
            return summary
        except Exception:
            if not usbstore.mode_enabled():
                usbstore.clear_fallback()
                if mounted_by_us:
                    usbstore._unmount_usb()
                _restore_gadget_role()
            raise


def disable(progress=None, force: bool = False) -> dict:
    progress = progress or (lambda _msg: None)
    with _ModeLock(), _UpgradeLock():
        if not usbstore.mode_enabled():
            raise StorageModeError("当前已是 eMMC 模式")
        had_fallback = usbstore.fallback_active()
        if had_fallback:
            # eMMC fallback data is authoritative for this boot.  Never mount
            # or overwrite it with the stale U disk copy; keep it and turn the
            # runtime mode off so the next boot is plain default eMMC mode.
            progress("检测到 eMMC 回退数据，正在保留回退数据并关闭 U 盘模式…")
            _clear_mode_flag()
            usbstore.clear_fallback()
            _clear_runtime_markers()
            usbstore._clear_failure()
            if _mount_source(usbstore.USB_MOUNT):
                usbstore._unmount_usb()
            _restore_gadget_role()
            message = (
                "已回退到 eMMC 模式：已保留 eMMC 回退数据并关闭 U 盘模式；"
                "如需继续用原 U 盘，可重新启用并迁移校验"
            )
            _log(f"action=disable result=ok {message}")
            return {
                "ok": True,
                "action": "disable",
                "preserved_fallback": True,
                "message": message,
            }
        progress("正在检查当前 U 盘状态…")
        root = usbstore.ensure()
        if root is None:
            root = usbstore.probe(force=True, wait_device=2)
        if root is None and not force:
            reason = usbstore.status().get("failure", "U 盘不可用")
            raise StorageModeError(
                f"当前 U 盘不可用，无法迁移回 eMMC：{reason}。"
                "如确认强制回退（保留 eMMC 回退数据），请使用强制回退"
            )
        if root is not None:
            _check_no_active_upgrade()
            progress("正在迁移 U 盘数据回 eMMC 并校验…")
            source, summary = _sync_managed(root, False, PERSIST, True, progress)
            progress("校验通过，正在关闭 U 盘模式…")
            _clear_mode_flag()
            usbstore.clear_fallback()
            _clear_runtime_markers()
            usbstore._clear_failure()
            removed = _remove_managed(source, False, root)
            usbstore._unmount_usb()
            _restore_gadget_role()
            summary.update(
                {
                    "ok": True,
                    "action": "disable",
                    "source_removed": removed,
                    "message": "已回退到 eMMC 模式，数据迁移与校验通过",
                }
            )
            return summary
        # U disk unavailable without prior fallback data: explicit forced
        # fallback keeps eMMC data as-is and disables all future probing.
        progress("U 盘不可用，正在强制关闭 U 盘模式并保留 eMMC 数据…")
        _clear_mode_flag()
        usbstore.clear_fallback()
        _clear_runtime_markers()
        usbstore._clear_failure()
        if _mount_source(usbstore.USB_MOUNT):
            usbstore._unmount_usb()
        _restore_gadget_role()
        summary = {
            "ok": True,
            "action": "disable",
            "forced": True,
            "message": "U 盘不可用，已强制回退到 eMMC 模式（保留 eMMC 回退数据，未迁移 U 盘数据）",
        }
        return summary


def migrate(progress=None) -> dict:
    """Copy verified managed data to a newly attached U disk and switch to it.

    The old U disk normally stays attached so its managed data is the source.
    If the old disk is unavailable, or a previous boot fell back to eMMC, the
    eMMC fallback data is the source instead.  After a successful switch the
    managed files left on the old disk are cleaned so they cannot be mistaken
    for current data or selected as a future target.
    """
    progress = progress or (lambda _msg: None)
    with _ModeLock(), _UpgradeLock():
        if not usbstore.mode_enabled():
            raise StorageModeError("尚未启用 U 盘模式，请直接启用")
        old_info = usbstore.mode_info()
        old_uuid = old_info.get("uuid", "")
        old_flag_text = ""
        try:
            old_flag_text = MODE_FILE.read_text(encoding="utf-8")
        except OSError:
            pass
        fallback_before = usbstore.fallback_active()
        root = None
        if not fallback_before:
            progress("正在确认旧 U 盘…")
            root = usbstore.ensure()
            if root is None:
                root = usbstore.probe(force=True, wait_device=2)
        old_available = root is not None
        # Capture the fallback marker only after the initial probe, since a
        # missing old disk just marks eMMC fallback during that probe.
        fallback_was_active = usbstore.fallback_active()
        old_fallback_text = ""
        if fallback_was_active:
            try:
                old_fallback_text = usbstore.FALLBACK_FILE.read_text(encoding="utf-8")
            except OSError:
                pass
        _check_no_active_upgrade()
        current_source = (_mount_source(usbstore.USB_MOUNT) or "") if old_available else ""
        current_dev = (
            os.path.realpath(current_source) if current_source.startswith("/") else ""
        )
        candidates = _candidate_disks()
        old_attached_dev = ""
        for cand in candidates:
            if old_uuid and cand.get("uuid") == old_uuid:
                old_attached_dev = cand.get("dev", "")
                break
        if old_available and current_dev:
            old_attached_dev = current_dev
        targets = []
        for cand in candidates:
            dev = cand.get("dev", "")
            if old_available:
                if current_dev and os.path.realpath(dev) == current_dev:
                    continue
                if old_uuid and cand.get("uuid") == old_uuid:
                    continue
            elif old_uuid and cand.get("uuid") == old_uuid:
                continue
            targets.append(cand)
        if len(targets) != 1:
            if not targets:
                raise StorageModeError(
                    "未检测到新 U 盘：新盘需为 ext4、卷标 ufi103s-usb；"
                    "旧盘可用时请同时接入旧盘和新盘"
                )
            raise StorageModeError("检测到多个候选新 U 盘，请只接入一个新盘")
        target = targets[0]
        tdev = target["dev"]
        tuuid = target["uuid"]
        if not tuuid:
            raise StorageModeError("无法读取新 U 盘 UUID")
        if _device_mounted_anywhere(tdev):
            raise StorageModeError("新 U 盘当前已被挂载，请先卸载后再迁移")
        usbstore._ensure_run_dir()
        tmp_mount = usbstore.RUN_DIR / "ufi103s-storage-target"
        _unmount_at(tmp_mount)
        progress("正在挂载新 U 盘并测试写入性能…")
        _mount_at(tdev, tmp_mount)
        mounted_tmp = True
        try:
            troot = _usb_root_for(tmp_mount)
            stats = _check_usb_performance(troot)
            if old_available:
                progress("新 U 盘检查通过，正在迁移旧 U 盘数据并校验…")
                source_root, source_is_emmc = root, False
            else:
                progress("旧 U 盘不可用，正在用 eMMC 回退数据迁移到新 U 盘并校验…")
                source_root, source_is_emmc = PERSIST, True
            _source_map, summary = _sync_managed(
                source_root, source_is_emmc, troot, False, progress
            )
            _unmount_at(tmp_mount)
            mounted_tmp = False
            progress("校验通过，正在切换到新 U 盘…")
            if _mount_source(usbstore.USB_MOUNT):
                res = _run(["umount", str(usbstore.USB_MOUNT)], timeout=12)
                if res.returncode != 0:
                    detail = (res.stderr or res.stdout or "").strip()
                    raise StorageModeError(f"无法卸载旧 U 盘：{detail or res.returncode}")
            _clear_runtime_markers()
            try:
                usbstore.clear_fallback()
                _write_mode_flag(
                    tuuid,
                    target.get("label") or usbstore.USB_LABEL,
                    "emmc-fallback" if not old_available else "old-usb",
                )
                ready = usbstore.probe(force=True, wait_device=5)
                if ready is None:
                    raise StorageModeError(usbstore.status().get("failure", "未知原因"))
            except Exception as exc:
                # Restore the previous mode flag and persistent fallback state.
                try:
                    if old_flag_text:
                        _write_text_atomic(MODE_FILE, old_flag_text)
                    else:
                        _clear_mode_flag()
                except OSError:
                    pass
                usbstore.clear_fallback()
                if old_fallback_text:
                    try:
                        _write_text_atomic(usbstore.FALLBACK_FILE, old_fallback_text)
                    except OSError:
                        if fallback_was_active:
                            usbstore.mark_fallback("migrate target switch failed", "migrate")
                elif fallback_was_active:
                    usbstore.mark_fallback("migrate target switch failed", "migrate")
                _clear_runtime_markers()
                usbstore._clear_failure()
                if old_available and not usbstore.fallback_active():
                    usbstore.probe(force=True, wait_device=5)
                detail = str(exc) or exc.__class__.__name__
                raise StorageModeError(f"新 U 盘切换校验失败，已恢复旧盘：{detail}") from exc
            source_removed = 0
            if source_is_emmc:
                emmc_source = _list_managed(PERSIST, True)
                source_removed = _remove_managed(emmc_source, True, PERSIST)
            cleanup_removed = 0
            cleanup_error = ""
            if old_attached_dev:
                try:
                    cleanup_removed = _cleanup_managed_on_device(
                        old_attached_dev, skip_dev=tdev
                    )
                except Exception as exc:
                    cleanup_error = str(exc) or exc.__class__.__name__
                    _log(f"action=migrate warning old-usb cleanup failed: {cleanup_error}")
            if cleanup_error:
                message = (
                    "已迁移到新 U 盘并校验通过，但清理旧盘旧数据失败（请格式化旧盘）"
                )
            elif fallback_was_active:
                message = (
                    "旧 U 盘不可用，已用 eMMC 回退数据迁移到新 U 盘并校验通过，已切换启用"
                )
            elif not old_available:
                message = (
                    "旧 U 盘不可用，已用 eMMC 回退数据迁移到新 U 盘并校验通过，已切换启用"
                )
            else:
                message = "已迁移到新 U 盘，迁移与校验通过并切换启用"
            summary.update(
                {
                    "ok": True,
                    "action": "migrate",
                    "uuid": tuuid,
                    "device": tdev,
                    "probe": stats,
                    "source_removed": source_removed,
                    "old_cleanup_removed": cleanup_removed,
                    "old_cleanup_error": cleanup_error,
                    "message": message,
                }
            )
            return summary
        finally:
            if mounted_tmp:
                _unmount_at(tmp_mount)
            try:
                tmp_mount.rmdir()
            except OSError:
                pass

def start_async(action: str, force: bool = False) -> dict:
    """Start enable/disable/migrate in a daemon thread for the web UI."""
    if action not in ("enable", "disable", "migrate"):
        raise StorageModeError("未知的存储模式操作")
    with _ACTION_LOCK:
        if operation_status().get("state") == "running":
            raise StorageModeError("已有存储模式任务正在进行，请等待完成")

        def worker() -> None:
            if action == "enable":
                _run_operation(action, enable)
            elif action == "disable":
                _run_operation(action, lambda p=None: disable(p, force=force))
            else:
                _run_operation(action, migrate)

        _op_write(action, "running", "正在准备存储模式操作…", started=_now())
        threading.Thread(target=worker, daemon=True).start()
    return {
        "ok": True,
        "action": action,
        "state": "running",
        "message": "存储模式操作已启动",
    }


def status() -> dict:
    return {
        "storage": usbstore.status(),
        "operation": operation_status(),
        "mode_file": str(MODE_FILE),
    }


def main(argv: list[str]) -> int:
    action = argv[1] if len(argv) > 1 else "status"
    if action == "status":
        print(json.dumps(status(), ensure_ascii=False, indent=2))
        return 0
    if action not in ("enable", "disable", "migrate"):
        print(
            "usage: storagemode.py {status|enable|disable [--force]|migrate}",
            file=sys.stderr,
        )
        return 2

    def operation(progress=None):
        if action == "disable":
            return disable(progress, force="--force" in argv[2:])
        if action == "enable":
            return enable(progress)
        return migrate(progress)

    result = _run_operation(action, operation)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
