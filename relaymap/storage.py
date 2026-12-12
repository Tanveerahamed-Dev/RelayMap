"""Read bounded, ordinary files in stable local directories."""

import ntpath
import os
import re
import stat
from pathlib import Path, PureWindowsPath


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _plain(info):
    return not (stat.S_ISLNK(info.st_mode) or
                getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _reserved(part):
    if hasattr(ntpath, "isreserved"):
        return ntpath.isreserved(part)
    return PureWindowsPath(part).is_reserved()


def _check_dirs(folder):
    for directory in (*reversed(folder.parents), folder):
        info = directory.lstat()
        _require(_plain(info) and stat.S_ISDIR(info.st_mode), "unsafe_local_folder")


def _folder_path(folder, *, strict=False):
    folder = Path(folder)
    _require(not folder.drive or (folder.is_absolute() and
                                 re.fullmatch(r"[A-Za-z]:", folder.drive)), "unsafe_local_folder")
    folder = folder.absolute()
    _require(folder.anchor not in ("//", "\\\\"), "unsafe_local_folder")
    if os.name == "nt":
        import ctypes
        _require(re.fullmatch(r"[A-Za-z]:\\", folder.anchor), "unsafe_local_folder")
        # Local removable, fixed, optical and RAM drives only.
        _require(ctypes.windll.kernel32.GetDriveTypeW(folder.anchor) in (2, 3, 5, 6),
                 "unsafe_local_folder")
    for part in folder.parts[1:]:
        if not strict and part == "..":
            continue
        _require(not re.search(r'[<>:"/\\|?*\x00-\x1f]|[. ]$', part)
                 and not _reserved(part), "unsafe_local_folder")
    return folder


def local_folder(folder, *, strict=False):
    folder = _folder_path(folder, strict=strict)
    _check_dirs(folder)
    return folder


def local_output(path):
    """Validate a user-chosen local basename as well as its existing parent."""
    target=_folder_path(path,strict=True)
    _check_dirs(target.parent)
    return target


def create_local_folder(folder):
    """Create a new local output directory, checking ancestors before any write."""
    path = _folder_path(folder)
    for parent in reversed(path.parents):
        try:
            info = parent.lstat()
        except FileNotFoundError:
            parent.mkdir(mode=0o700)
            info = parent.lstat()
        _require(_plain(info) and stat.S_ISDIR(info.st_mode), "unsafe_local_folder")
    path.mkdir(mode=0o700, exist_ok=False)
    return local_folder(path)


def local_read(path, limit, expected=None):
    """Read a fixed local filename, verifying the opened object before using it."""
    local_folder(path.parent)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    _require(_plain(info) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
             "unsafe_local_file")
    if info.st_size > limit:
        return "output_limit"
    if expected is not None and info.st_size != expected:
        return "size_mismatch"
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        _require(os.path.samestat(info, opened) and opened.st_nlink == 1,
                 "local_file_changed")
        data = stream.read(info.st_size + 1)
        after = os.fstat(stream.fileno())
    _check_dirs(path.parent)
    _require(len(data) == info.st_size == after.st_size
             and info.st_mtime_ns == after.st_mtime_ns
             and os.path.samestat(after, path.lstat()), "local_file_changed")
    return data
