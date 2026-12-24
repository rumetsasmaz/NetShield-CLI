"""File integrity monitoring: did anything in this folder change?

`snapshot` records a SHA-256 for every file, `compare` shows what was added,
removed or modified since. Typical use: record your website's files after a
clean deployment, download them again later and compare.

The baseline is only as trustworthy as the place you keep it: whoever can
change the files must not be able to change the baseline. `fingerprint` gives
a short value to write down elsewhere and check against.
"""

import fnmatch
import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

FORMAT_VERSION = 1
DEFAULT_EXCLUDES = (".git", "__pycache__")


class IntegrityError(ValueError):
    pass


@dataclass
class Snapshot:
    root: str
    created: str
    excludes: list = field(default_factory=list)
    files: dict = field(default_factory=dict)        # relative path -> {"sha256", "size"}
    unreadable: dict = field(default_factory=dict)   # relative path -> reason


@dataclass
class Changes:
    added: list = field(default_factory=list)
    removed: list = field(default_factory=list)
    modified: list = field(default_factory=list)
    unreadable: list = field(default_factory=list)
    unchanged: int = 0

    @property
    def clean(self):
        # A file that cannot be read cannot be vouched for, so it is not "clean".
        return not (self.added or self.removed or self.modified or self.unreadable)

    def to_dict(self):
        return {**asdict(self), "clean": self.clean}


def hash_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        while chunk := file.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _excluded(relative, patterns):
    parts = relative.split("/")
    return any(fnmatch.fnmatchcase(relative, p) or any(fnmatch.fnmatchcase(part, p) for part in parts)
               for p in patterns)


def snapshot(root, excludes=(), skip=()):
    """Hash every file below root. Links are not followed. `skip`: absolute paths to leave out."""
    root = Path(root)
    if not root.is_dir():
        raise IntegrityError(f"not a folder: {root}")
    patterns = list(dict.fromkeys([*DEFAULT_EXCLUDES, *excludes]))
    skipped = {os.path.normcase(os.path.abspath(p)) for p in skip}
    result = Snapshot(root=str(root.resolve()), excludes=patterns,
                      created=datetime.now(timezone.utc).isoformat(timespec="seconds"))

    def folder_error(error):
        relative = Path(error.filename or root).relative_to(root).as_posix()
        result.unreadable[relative + "/"] = error.strerror or str(error)

    for folder, folders, names in os.walk(root, onerror=folder_error, followlinks=False):
        base = Path(folder)
        folders[:] = sorted(f for f in folders
                            if not _excluded((base / f).relative_to(root).as_posix(), patterns))
        for name in sorted(names):
            path = base / name
            relative = path.relative_to(root).as_posix()
            if _excluded(relative, patterns) or os.path.normcase(os.path.abspath(path)) in skipped:
                continue
            try:
                if path.is_symlink():            # record where it points, do not follow it
                    target = os.readlink(path)
                    result.files[relative] = {"sha256": "link:" + target, "size": 0}
                else:
                    result.files[relative] = {"sha256": hash_file(path), "size": path.stat().st_size}
            except OSError as error:
                result.unreadable[relative] = error.strerror or str(error)
    return result


def compare(baseline, current):
    changes = Changes()
    for path, entry in current.files.items():
        if path not in baseline.files:
            # Unreadable when the baseline was made: its content was never known.
            changes.added.append(path)
        elif baseline.files[path]["sha256"] != entry["sha256"]:
            changes.modified.append(path)
        else:
            changes.unchanged += 1
    unreadable_folders = tuple(p for p in current.unreadable if p.endswith("/"))
    for path in baseline.files:
        if path in current.files:
            continue
        hidden = path in current.unreadable or (unreadable_folders and path.startswith(unreadable_folders))
        if not hidden:                            # "cannot read" is not the same as "gone"
            changes.removed.append(path)
    changes.unreadable = sorted(current.unreadable)
    for group in (changes.added, changes.removed, changes.modified):
        group.sort()
    return changes


def fingerprint(snap):
    """One value for the whole baseline: changes if any recorded path or hash changes."""
    digest = hashlib.sha256()
    for path in sorted(snap.files):
        digest.update(json.dumps([path, snap.files[path]["sha256"]]).encode())
    return digest.hexdigest()


def save_baseline(snap, path, overwrite=False):
    path = Path(path)
    if path.exists() and not overwrite:
        raise IntegrityError(f"{path} already exists; use --update to replace it with the current state")
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps({"version": FORMAT_VERSION, **asdict(snap)}, indent=1), encoding="utf-8")
    os.replace(temporary, path)                   # never leaves a half-written baseline


def load_baseline(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if data["version"] != FORMAT_VERSION:
            raise IntegrityError(f"{path}: unsupported baseline version {data['version']}")
        files = {str(k): {"sha256": str(v["sha256"]), "size": int(v["size"])} for k, v in data["files"].items()}
        return Snapshot(root=str(data["root"]), created=str(data["created"]), files=files,
                        excludes=[str(e) for e in data["excludes"]], unreadable=dict(data["unreadable"]))
    except FileNotFoundError:
        raise IntegrityError(f"no baseline at {path}; create one with 'integrity init'") from None
    except (json.JSONDecodeError, UnicodeDecodeError, KeyError, TypeError, AttributeError) as error:
        raise IntegrityError(f"{path} is not a valid baseline ({type(error).__name__})") from None


def report_lines(baseline, changes, limit=200):
    lines = [("title", f"Compared with the baseline of {baseline.created} ({len(baseline.files)} files)")]
    for role, mark, label, paths in (("error", "M", "modified", changes.modified),
                                     ("warn", "+", "added", changes.added),
                                     ("warn", "-", "removed", changes.removed),
                                     ("error", "?", "unreadable", changes.unreadable)):
        if paths:
            lines.append(("plain", ""))
            lines.append((role, f"{len(paths)} {label}:"))
            lines += [(role, f"  {mark} {path}") for path in paths[:limit]]
            if len(paths) > limit:
                lines.append((role, f"  ... and {len(paths) - limit} more (--format json lists all)"))
    lines.append(("plain", ""))
    lines.append(("ok", f"No changes: {changes.unchanged} files are identical.") if changes.clean
                 else ("info", f"{changes.unchanged} files unchanged."))
    return lines
