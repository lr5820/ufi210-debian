#!/usr/bin/env python3
"""U-first external USB storage helper for UFI103S (eMMC fallback).

The USB disk is expected to be ext4 with label ``ufi103s-usb`` and is
mounted at ``/mnt/ufi103s-usb``.  All persistent runtime data lives below
``/mnt/ufi103s-usb/ufi103s/{upgrade,logs,state,overlay}``; a legacy
``backup`` directory may still exist for layout compatibility but is no
longer written or cleaned up by this helper.  Custom log text is not
persisted here; the ``logs`` directory is only used for write probing.

Boot-time probing is deliberately asynchronous and conservative:

* ``probe`` runs as a background service (``probe --daemon``) so a slow or
  missing U disk never delays boot, web UI, boot confirmation, or systemd.
* A probe performs only one small write/fsync/read-back on ``logs``; there
  is no unlink+fsync of the directory and no per-directory probing.
* A probe that takes too long to fsync the file is quarantined for the rest
  of this boot (runtime data falls back to eMMC).  The next boot retries.
* Fast-path callers (``ensure``) only check the ready marker and mount
  table, and never block on USB I/O or wait for an in-progress probe.

Every operation is best-effort: if the USB disk is absent, cannot be
mounted, is not writable, is too slow, or lacks space, callers fall back
to the eMMC persist tree under /mnt/ufi103s.  Boot-critical tiny files
remain on eMMC.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

PERSIST = Path(os.environ.get("UFI103S_PERSIST", "/mnt/ufi103s"))
USB_LABEL = os.environ.get("UFI103S_USB_LABEL", "ufi103s-usb")
USB_MOUNT = Path(os.environ.get("UFI103S_USB_MOUNT", "/mnt/ufi103s-usb"))
USB_DATA = USB_MOUNT / "ufi103s"
SUBDIRS = ("upgrade", "backup", "logs", "state", "overlay")
MODE_FILE = PERSIST / "state" / "usb_mode"
BOOT_FILE = PERSIST / "state" / "usb_mode_boot"
FALLBACK_FILE = PERSIST / "state" / "usb_fallback"

FALLBACK_DIRS = {
    "upgrade": PERSIST / "upgrade",
    "backup": PERSIST / "backup",
    "logs": PERSIST / "state",
    "state": PERSIST / "state",
    "overlay": PERSIST / "overlay",
}

RUN_DIR = Path(os.environ.get("UFI103S_RUN_DIR", "/run"))
LOCK_PATH = RUN_DIR / "ufi103s-usbstore.lock"
FAIL_PATH = RUN_DIR / "ufi103s-usbstore.fail"
READY_PATH = RUN_DIR / "ufi103s-usbstore.ready"
MOUNT_TIMEOUT = 12
DEVICE_WAIT = 20.0
PROBE_SIZE = 64 * 1024
PROBE_FILE = ".ufi103s-probe"
PROBE_FSYNC_LIMIT_MS = float(
    os.environ.get("UFI103S_USB_PROBE_MAX_MS", "5000")
)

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


def mode_enabled() -> bool:
    """True only when the runtime eMMC flag enables external USB storage."""
    return MODE_FILE.is_file()


def mode_info() -> dict:
    info = _read_kv(MODE_FILE)
    info.setdefault("mode", "usb")
    return info


def boot_info() -> dict:
    return _read_kv(BOOT_FILE)


def fallback_active() -> bool:
    """True when eMMC fallback data from an unavailable U disk is unresolved."""
    return FALLBACK_FILE.is_file()


def fallback_info() -> dict:
    return _read_kv(FALLBACK_FILE) if fallback_active() else {}


def mark_fallback(reason: str = "", source: str = "runtime") -> None:
    """Persist the eMMC-fallback marker on eMMC so recovery stays explicit."""
    if not mode_enabled():
        return
    FALLBACK_FILE.parent.mkdir(parents=True, exist_ok=True)
    info = {
        "reason": reason or "usb_unavailable",
        "source": source,
        "time": str(int(time.time())),
    }
    tmp = FALLBACK_FILE.with_name(FALLBACK_FILE.name + ".tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            for key, value in info.items():
                f.write(f"{key}={value}\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, FALLBACK_FILE)
        try:
            dfd = os.open(str(FALLBACK_FILE.parent), os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass


def clear_fallback() -> None:
    try:
        FALLBACK_FILE.unlink()
    except OSError:
        pass
    try:
        dfd = os.open(str(FALLBACK_FILE.parent), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _ext4_info(dev: str) -> dict | None:
    """Read ext4 label/UUID (and magic) directly from an unmounted device."""
    try:
        with open(dev, "rb") as f:
            f.seek(1024)
            sb = f.read(1024)
    except OSError:
        return None
    if len(sb) < 0x88:
        return None
    if struct.unpack_from("<H", sb, 0x38)[0] != 0xEF53:
        return None
    uuid_bytes = sb[0x68:0x78]
    label_bytes = sb[0x78:0x88]
    uuid = (
        f"{uuid_bytes[0:4].hex()}-{uuid_bytes[4:6].hex()}-"
        f"{uuid_bytes[6:8].hex()}-{uuid_bytes[8:10].hex()}-"
        f"{uuid_bytes[10:16].hex()}"
    )
    label = label_bytes.split(b"\x00", 1)[0].decode("utf-8", "replace")
    return {"dev": os.path.realpath(dev), "uuid": uuid, "label": label}


def list_usb_ext4(label: str | None = USB_LABEL, uuid: str | None = None) -> list[dict]:
    """Return USB block devices whose ext4 label/UUID match the filter."""
    found: dict[str, dict] = {}
    try:
        names = sorted(p.name for p in Path("/sys/class/block").iterdir())
    except OSError:
        names = []
    candidates: list[str] = []
    for name in names:
        if not name.startswith("sd"):
            continue
        candidates.append(f"/dev/{name}")
    for symlink in ("/dev/disk/by-label", "/dev/disk/by-uuid"):
        try:
            for p in Path(symlink).iterdir():
                if p.exists():
                    candidates.append(str(p.resolve()))
        except OSError:
            pass
    for dev in candidates:
        real = os.path.realpath(dev)
        if real in found:
            continue
        try:
            if not Path(real).is_block_device() or not _is_usb_block_device(real):
                continue
        except OSError:
            continue
        info = _ext4_info(real)
        if not info:
            continue
        if label is not None and info.get("label") != label:
            continue
        if uuid is not None and info.get("uuid") != uuid:
            continue
        found[real] = info
    return [found[k] for k in sorted(found)]


def _ensure_run_dir() -> Path:
    global RUN_DIR, LOCK_PATH, FAIL_PATH, READY_PATH
    try:
        RUN_DIR.mkdir(parents=True, exist_ok=True)
        if os.access(RUN_DIR, os.W_OK):
            return RUN_DIR
    except OSError:
        pass
    RUN_DIR = Path("/tmp")
    LOCK_PATH = RUN_DIR / "ufi103s-usbstore.lock"
    FAIL_PATH = RUN_DIR / "ufi103s-usbstore.fail"
    READY_PATH = RUN_DIR / "ufi103s-usbstore.ready"
    return RUN_DIR


def _is_mounted() -> bool:
    target = str(USB_MOUNT)
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                fields = line.split()
                if len(fields) < 5:
                    continue
                # mountinfo field 5 is the mount point (escaped form).
                if fields[4].replace("\\040", " ") == target:
                    return True
    except OSError:
        return False
    return False


def _mount_source() -> str:
    target = str(USB_MOUNT)
    try:
        with open("/proc/self/mounts", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                if parts[1].replace("\\040", " ") == target:
                    return parts[0]
    except OSError:
        pass
    return ""


def _recent_failure() -> bool:
    """A failure marker lasts for this boot (RUN_DIR is on tmpfs)."""
    return FAIL_PATH.is_file()


def _failure_reason() -> str:
    try:
        text = FAIL_PATH.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    return text.split(" ", 1)[1] if " " in text else ""


def _mark_failure(reason: str = "", source: str = "probe") -> None:
    _ensure_run_dir()
    try:
        READY_PATH.unlink()
    except OSError:
        pass
    try:
        FAIL_PATH.write_text(f"{int(time.time())} {reason}\n", encoding="utf-8")
    except OSError:
        pass
    if mode_enabled():
        mark_fallback(reason or "usb_unavailable", source)


def _clear_failure() -> None:
    try:
        FAIL_PATH.unlink()
    except OSError:
        pass


def _write_ready(info: dict) -> None:
    _ensure_run_dir()
    tmp = READY_PATH.with_name(READY_PATH.name + ".tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(info, f, sort_keys=True)
            f.write("\n")
            f.flush()
        os.replace(tmp, READY_PATH)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass


def _ready_info() -> dict:
    try:
        data = json.loads(READY_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _ready_root() -> Path | None:
    if fallback_active() or _recent_failure() or not READY_PATH.is_file():
        return None
    if not _is_mounted():
        return None
    info = _ready_info()
    source = _mount_source()
    expected = str(info.get("source") or "")
    if expected and source and expected != source:
        return None
    return USB_DATA


def mark_failure(reason: str = "") -> None:
    """Mark USB storage failed for this boot and detach it lazily."""
    _mark_failure(reason)
    if _is_mounted():
        _unmount_usb(lazy=True)


def mark_runtime_failure(reason: str = "") -> None:
    """Record a runtime USB I/O error without blocking on umount.

    Read-only/web status paths call this when a ready mounted disk starts
    returning I/O errors.  The fallback marker immediately stops further use
    of the dead mount; a stale mount is detached at the next boot or by an
    explicit storage operation.
    """
    _mark_failure(reason or "usb_io_error", "runtime")


def _run(cmd: list[str], timeout: float = 5) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _is_usb_block_device(dev: str) -> bool:
    name = os.path.basename(os.path.realpath(dev))
    resolved = os.path.realpath(f"/sys/class/block/{name}")
    if not resolved or not resolved.startswith("/sys/"):
        return False
    if any("usb" in part.lower() for part in Path(resolved).parts):
        return True
    for p in (Path(resolved), Path(resolved).parent):
        try:
            if (p / "removable").read_text(encoding="ascii").strip() == "1":
                return True
        except OSError:
            pass
    return False


def find_device() -> str | None:
    info = mode_info() if mode_enabled() else {}
    uuid = info.get("uuid", "")
    if uuid:
        matches = list_usb_ext4(label=USB_LABEL, uuid=uuid)
        if matches:
            return matches[0]["dev"]
        return None
    matches = list_usb_ext4(label=USB_LABEL)
    if matches:
        return matches[0]["dev"]
    by_label = Path("/dev/disk/by-label") / USB_LABEL
    candidates: list[str] = []
    if by_label.exists():
        candidates.append(str(by_label.resolve()))
    findfs = shutil.which("findfs") or "/sbin/findfs"
    try:
        res = _run([findfs, f"LABEL={USB_LABEL}"], timeout=3)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                line = line.strip()
                if line:
                    candidates.append(line)
    except (OSError, subprocess.TimeoutExpired):
        pass
    for dev in candidates:
        try:
            if not Path(dev).is_block_device():
                continue
        except OSError:
            continue
        if not _is_usb_block_device(dev):
            continue
        return os.path.realpath(dev)
    return None


def _wait_device(seconds: float) -> str | None:
    deadline = time.monotonic() + max(0.0, seconds)
    while True:
        dev = find_device()
        if dev is not None:
            return dev
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.25)


def ensure_dirs(root: Path | None = None) -> Path:
    base = root if root is not None else USB_DATA
    base.mkdir(parents=True, exist_ok=True)
    for name in SUBDIRS:
        (base / name).mkdir(parents=True, exist_ok=True)
    return base


def free_bytes(path: Path) -> int:
    st = os.statvfs(path)
    return int(st.f_bavail) * int(st.f_frsize)


def probe_writable(path: Path, size: int = PROBE_SIZE) -> dict:
    """Overwrite a fixed small probe file with write+fsync+read-back.

    The fixed name avoids creating/removing a directory entry every boot and
    there is deliberately no directory fsync after the probe.
    """
    path.mkdir(parents=True, exist_ok=True)
    payload = bytes((i % 251) for i in range(size))
    want = hashlib.sha256(payload).hexdigest()
    probe = path / PROBE_FILE
    t0 = time.monotonic()
    with open(probe, "wb") as f:
        f.write(payload)
        f.flush()
        t1 = time.monotonic()
        os.fsync(f.fileno())
        t2 = time.monotonic()
    with open(probe, "rb") as f:
        got = hashlib.sha256(f.read()).hexdigest()
    t3 = time.monotonic()
    if got != want:
        raise OSError("probe read-back mismatch")
    return {
        "total_ms": round((t3 - t0) * 1000.0, 1),
        "write_ms": round((t1 - t0) * 1000.0, 1),
        "fsync_ms": round((t2 - t1) * 1000.0, 1),
        "read_ms": round((t3 - t2) * 1000.0, 1),
    }


class _Lock:
    def __init__(self, nonblocking: bool = False) -> None:
        self.fp = None
        self.acquired = False
        self.nonblocking = nonblocking

    def __enter__(self):
        _ensure_run_dir()
        self.fp = open(LOCK_PATH, "a+")
        flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if self.nonblocking else 0)
        try:
            fcntl.flock(self.fp.fileno(), flags)
            self.acquired = True
        except BlockingIOError:
            self.fp.close()
            self.fp = None
            self.acquired = False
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
            self.fp = None
        self.acquired = False
        return False


def _mount_device(dev: str) -> None:
    USB_MOUNT.mkdir(parents=True, exist_ok=True)
    res = _run(
        [
            "mount",
            "-t",
            "ext4",
            "-o",
            "rw,noatime,lazytime",
            dev,
            str(USB_MOUNT),
        ],
        timeout=MOUNT_TIMEOUT,
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        raise OSError(f"mount {dev} failed: {detail or res.returncode}")


def _unmount_usb(lazy: bool = False) -> None:
    if not _is_mounted():
        return
    cmd = ["umount"] + (["-l"] if lazy else []) + [str(USB_MOUNT)]
    try:
        res = _run(cmd, timeout=8)
        if res.returncode != 0 and not lazy:
            _run(["umount", "-l", str(USB_MOUNT)], timeout=4)
    except (OSError, subprocess.TimeoutExpired):
        pass


def probe(force: bool = False, wait_device: float = DEVICE_WAIT) -> Path | None:
    """Mount and validate the USB disk once.  Intended to run in background."""
    if not mode_enabled() or fallback_active():
        return None
    _ensure_run_dir()
    if not force:
        root = _ready_root()
        if root is not None:
            return root
        if _recent_failure():
            return None

    with _Lock(nonblocking=not force) as lock:
        if not lock.acquired:
            # Another probe owns this boot's USB transition.
            return _ready_root()
        if not force:
            root = _ready_root()
            if root is not None:
                return root
            if _recent_failure():
                return None
        if force:
            _clear_failure()
        try:
            READY_PATH.unlink()
        except OSError:
            pass

        start = time.monotonic()
        dev = _mount_source() or ""
        if not _is_mounted():
            try:
                dev = _wait_device(wait_device) or ""
            except (OSError, subprocess.TimeoutExpired) as exc:
                _mark_failure(f"find device failed: {exc}")
                return None
            if not dev:
                _mark_failure(f"no usb block device labeled {USB_LABEL}")
                return None
            try:
                _mount_device(dev)
            except (OSError, subprocess.TimeoutExpired) as exc:
                _unmount_usb()
                _mark_failure(str(exc))
                return None
        try:
            root = ensure_dirs()
            stats = probe_writable(root / "logs")
            if float(stats.get("fsync_ms", 0.0)) > PROBE_FSYNC_LIMIT_MS:
                raise OSError(
                    f"probe fsync too slow: {stats.get('fsync_ms')}ms "
                    f"> {int(PROBE_FSYNC_LIMIT_MS)}ms"
                )
        except OSError as exc:
            _unmount_usb()
            _mark_failure(str(exc))
            return None
        except Exception as exc:
            _unmount_usb()
            _mark_failure(f"probe error: {exc}")
            return None

        info = {
            "root": str(root),
            "source": dev or _mount_source(),
            "mount": str(USB_MOUNT),
            "label": USB_LABEL,
            "uuid": mode_info().get("uuid", ""),
            "total_ms": round((time.monotonic() - start) * 1000.0, 1),
            "probe": stats,
            "ready_at": int(time.time()),
        }
        _clear_failure()
        _write_ready(info)
        # READY is now visible to fast-path callers.
        return root


def ensure(wait: float = 0.0, force: bool = False) -> Path | None:
    """Return /mnt/ufi103s-usb/ufi103s only when the probe is ready.

    This is a fast, non-blocking check.  An explicit ``force`` performs a
    synchronous probe (used only by manual CLI / tests).
    """
    if not mode_enabled() or fallback_active():
        return None
    if force:
        return probe(force=True, wait_device=max(DEVICE_WAIT, wait))
    root = _ready_root()
    if root is not None or wait <= 0:
        return root
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        if _recent_failure():
            return None
        root = _ready_root()
        if root is not None:
            return root
        time.sleep(0.25)
    return _ready_root()


def fallback_dir(kind: str) -> Path:
    if kind not in FALLBACK_DIRS:
        raise ValueError(f"unknown storage kind: {kind}")
    return FALLBACK_DIRS[kind]


def select_dir(
    kind: str,
    required_free: int = 0,
    probe: bool = False,
) -> tuple[Path, str]:
    """Return (directory, 'usb'|'emmc') using U-first with eMMC fallback.

    ``probe`` is retained for API compatibility; USB readiness already
    includes the boot-time write/fsync/read-back validation.
    """
    if kind not in SUBDIRS:
        raise ValueError(f"unknown storage kind: {kind}")
    root = ensure()
    if root is not None:
        udir = root / kind
        try:
            udir.mkdir(parents=True, exist_ok=True)
            if required_free > 0 and free_bytes(udir) < required_free:
                mark_failure("insufficient usb free space; using eMMC fallback")
            else:
                return udir, "usb"
        except OSError:
            mark_failure("usb directory access failed")
    fdir = fallback_dir(kind)
    fdir.mkdir(parents=True, exist_ok=True)
    return fdir, "emmc"


def status() -> dict:
    enabled = mode_enabled()
    fallback = fallback_active() if enabled else False
    root = ensure() if enabled else None
    info = _ready_info() if root is not None else {}
    failed = _recent_failure() if enabled else False
    if not enabled:
        state = "disabled"
    elif fallback:
        state = "fallback"
    elif root is not None:
        state = "ready"
    elif failed:
        state = "failed"
    else:
        state = "pending"
    boot = boot_info()
    fbinfo = fallback_info() if fallback else {}
    warning = ""
    if enabled and fallback:
        reason = fbinfo.get("reason") or (_failure_reason() if failed else "U 盘不可用")
        warning = (
            f"U 盘模式已启用，但 U 盘不可用，已回退 eMMC：{reason}。"
            "回退数据已保留在 eMMC，U 盘恢复后不会静默切回；"
            "请先回退到 eMMC 再重新启用，或接入新 U 盘迁移切换"
        )
    elif enabled and state == "failed":
        warning = (
            "U 盘模式已启用，但 U 盘不可用，已回退 eMMC："
            + (_failure_reason() if failed else "未知原因")
        )
    elif enabled and boot.get("result") == "fallback":
        warning = "本次启动时 U 盘模式已启用，但 U 盘不可用，已回退 eMMC"
    return {
        "mounted": _is_mounted(),
        "source": _mount_source(),
        "mount": str(USB_MOUNT),
        "root": str(root) if root else None,
        "label": USB_LABEL,
        "ready": root is not None,
        "state": state,
        "failure": _failure_reason() if failed else "",
        "probe": info,
        "mode": "usb" if enabled else "emmc",
        "mode_enabled": enabled,
        "mode_info": mode_info() if enabled else {},
        "boot": boot,
        "fallback_active": bool(enabled and fallback),
        "fallback": fbinfo,
        "warning": warning,
    }


def _daemon_probe() -> int:
    """Fork once for systemd Type=forking and probe in the background."""
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except OSError:
        pass
    try:
        pid = os.fork()
    except OSError:
        # Fall back to a tiny detached shell launch if fork is unavailable.
        try:
            subprocess.Popen(
                [
                    "/usr/bin/python3",
                    os.path.realpath(__file__),
                    "probe",
                    "--foreground",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            _mark_failure(f"background probe launch failed: {exc}")
            return 1
        return 0
    if pid > 0:
        return 0
    try:
        os.setsid()
    except OSError:
        pass
    try:
        devnull = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            try:
                os.dup2(devnull, fd)
            except OSError:
                pass
        if devnull > 2:
            os.close(devnull)
    except OSError:
        pass
    try:
        probe(force=True)
    except Exception as exc:  # never leave systemd with a failed unit
        _mark_failure(f"background probe crashed: {exc}")
    finally:
        os._exit(0)


def _main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else "root"
    args = argv[2:]
    if cmd == "root":
        wait = 0.0
        force = False
        for arg in args:
            if arg == "--force":
                force = True
            else:
                try:
                    wait = max(wait, float(arg))
                except ValueError:
                    pass
        root = ensure(wait=wait, force=force)
        if root is None:
            return 1
        print(root)
        return 0
    if cmd == "probe":
        if "--daemon" in args:
            return _daemon_probe()
        root = probe(force=True)
        if root is None:
            return 1
        print(root)
        return 0
    if cmd == "status":
        print(json.dumps(status(), ensure_ascii=False))
        return 0
    if cmd == "dir":
        if len(args) < 1:
            print("usage: usbstore.py dir <kind> [required_free_bytes] [probe]", file=sys.stderr)
            return 2
        kind = args[0]
        required = int(args[1]) if len(args) > 1 else 0
        probe_flag = len(args) > 2 and args[2] == "probe"
        path, storage = select_dir(kind, required_free=required, probe=probe_flag)
        print(path)
        print(storage, file=sys.stderr)
        return 0
    print(
        "usage: usbstore.py {root [wait] [--force]|probe [--daemon]|status|dir <kind> ...}",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
