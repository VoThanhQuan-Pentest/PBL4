"""Owner-only local evidence helpers for human OTP acceptance flows."""
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "observability/runtime"


def private_directory(path):
    candidate = Path(path).absolute()
    if (RUNTIME.is_symlink() or ".." in candidate.parts
            or not candidate.is_relative_to(RUNTIME.absolute())):
        raise ValueError("LOCAL_OTP_EVIDENCE_MUST_STAY_UNDER_RUNTIME")
    current = RUNTIME
    if current.exists() and current.is_symlink():
        raise ValueError("LOCAL_OTP_EVIDENCE_SYMLINK_REFUSED")
    current.mkdir(mode=0o700, parents=True, exist_ok=True)
    for part in candidate.relative_to(RUNTIME.absolute()).parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("LOCAL_OTP_EVIDENCE_SYMLINK_REFUSED")
        if current.exists() and not current.is_dir():
            raise ValueError("LOCAL_OTP_EVIDENCE_DIRECTORY_REQUIRED")
        current.mkdir(mode=0o700, exist_ok=True)
        info = current.stat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("LOCAL_OTP_EVIDENCE_DIRECTORY_NOT_PRIVATE")
    return candidate


def publish(path, value):
    path = Path(path).absolute()
    parent = private_directory(path.parent)
    if path.is_symlink():
        raise ValueError("LOCAL_OTP_EVIDENCE_SYMLINK_REFUSED")
    temporary = parent / (path.name + ".next")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
