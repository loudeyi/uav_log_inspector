"""统一的数据模型、严格 1 GiB LRU 缓存、动态模块发现与稀疏行索引。"""

from __future__ import annotations

from array import array
from collections import OrderedDict
from dataclasses import dataclass, field
import fcntl
import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
import zipfile


DEFAULT_CACHE_DIR = os.path.expanduser("~/.cache/uav_log_inspector")
DEFAULT_MAX_CACHE_BYTES = 1024 * 1024 * 1024  # 1 GiB hard cap

_PRIORITY_MODULES = {
    "app_planner",
    "app_brain",
    "sr75_can",
    "app_fpv",
    "app_forward_video",
    "app_backend_video",
}
_KNOWN_MODULE_DIRS = {"sr75_can", "snapshot", "rid", "Nelog"}
_BINARY_EXTS = {
    ".bag", ".nelog", ".mmap1", ".bin", ".so", ".o", ".png", ".jpg",
    ".jpeg", ".gif", ".mp4", ".h264", ".h265", ".avi", ".wav", ".pyc", ".db",
}
_BINARY_MAGICS = (
    b"#ROSBAG",
    b"ZZ\x00\x00",
    b"nelog\x01",
    b"NEFS\x00",
    b"\x7fELF",
    b"\x89PNG",
    b"\xff\xd8\xff",
    b"PK\x03\x04",
    b"\x28\xb5\x2f\xfd",
)
_IGNORE_NAMES = {".git", "__pycache__", ".DS_Store"}
_RE_UAV_ID = re.compile(r"(UAV\d+)", re.IGNORECASE)


@dataclass
class SourceMeta:
    source_path: str
    source_type: str  # "dir" | "zip"
    display_name: str
    uav_id: Optional[str]
    root_dir: str
    cache_key: Optional[str] = None
    total_files: int = 0
    text_files: int = 0
    binary_files: int = 0
    zero_files: int = 0
    total_text_bytes: int = 0
    archive_year: int = 2026
    window_start_cst: Optional[float] = None


@dataclass
class LogFile:
    rel_path: str
    abs_path: str
    module: str
    size_bytes: int
    kind: str  # "text" | "binary" | "zero" | "canfd" | "nested_diag"
    has_nul: bool = False
    error_count: int = 0
    warn_count: int = 0


@dataclass
class ModuleGroup:
    name: str
    files: List[LogFile] = field(default_factory=list)
    priority: int = 0
    error_count: int = 0
    warn_count: int = 0
    anomaly_count: int = 0


@dataclass
class SearchHit:
    module: str
    rel_path: str
    line_no: int
    level: str
    text: str


@dataclass
class Anomaly:
    severity: str  # "critical" | "high" | "medium" | "low"
    score: float
    layer: int  # 1=rule, 2=drain3 rare, 3=structural
    module: str
    sub_tag: str
    rel_path: str
    line_no: int
    count: int
    time_cst: str
    title: str
    reason: str
    sample: str
    template: str = ""
    is_pre_ntp: bool = False


@dataclass
class AnalysisResult:
    meta: SourceMeta
    modules: List[ModuleGroup]
    anomalies: List[Anomaly]
    sub_tags_by_module: Dict[str, List[str]]
    elapsed_sec: float = 0.0


def _dir_size(path: str) -> int:
    total = 0
    if not os.path.exists(path):
        return 0
    for root, _dirs, files in os.walk(path):
        for fn in files:
            try:
                total += os.path.getsize(os.path.join(root, fn))
            except OSError:
                pass
    return total


class CacheManager:
    """严格上限 1 GiB 的 LRU 缓存管理器，超限时优先清理最早访问的早期日志。"""

    def __init__(
        self,
        cache_dir: Optional[str] = None,
        max_bytes: int = DEFAULT_MAX_CACHE_BYTES,
    ) -> None:
        self.cache_dir = os.path.abspath(os.path.expanduser(cache_dir or DEFAULT_CACHE_DIR))
        self.max_bytes = max(1, int(max_bytes))
        self._manifest_path = os.path.join(self.cache_dir, "manifest.json")
        self._lock_path = os.path.join(self.cache_dir, ".cache.lock")
        self._lock = threading.RLock()
        os.makedirs(self.cache_dir, exist_ok=True)

    def _with_lock(self, fn: Callable[[Dict[str, Any]], Any]) -> Any:
        with self._lock:
            os.makedirs(self.cache_dir, exist_ok=True)
            with open(self._lock_path, "a+") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
                try:
                    data = self._read_manifest()
                    res = fn(data)
                    self._write_manifest(data)
                    return res
                finally:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def _read_manifest(self) -> Dict[str, Any]:
        if not os.path.isfile(self._manifest_path):
            return {"entries": {}}
        try:
            with open(self._manifest_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("entries"), dict):
                return data
        except Exception:
            pass
        return {"entries": {}}

    def _write_manifest(self, data: Dict[str, Any]) -> None:
        tmp = self._manifest_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, self._manifest_path)

    def compute_key(self, source_path: str) -> str:
        abs_p = os.path.abspath(source_path)
        try:
            st = os.stat(abs_p)
            raw = f"{abs_p}|{st.st_size}|{st.st_mtime_ns}"
        except OSError:
            raw = abs_p
        return hashlib.sha1(raw.encode("utf-8", errors="replace")).hexdigest()[:16]

    def _reconcile_unlocked(self, data: Dict[str, Any]) -> None:
        entries = data["entries"]
        known_dirs = set()
        dead_keys = []
        for k, ent in list(entries.items()):
            d = ent.get("dir", "")
            if not d or not os.path.isdir(d):
                dead_keys.append(k)
            else:
                known_dirs.add(os.path.abspath(d))
        for k in dead_keys:
            entries.pop(k, None)

        # Clean orphaned subdirectories not tracked in manifest
        for name in os.listdir(self.cache_dir):
            if name in ("manifest.json", "manifest.json.tmp", ".cache.lock"):
                continue
            full = os.path.abspath(os.path.join(self.cache_dir, name))
            if full not in known_dirs:
                if os.path.isdir(full):
                    shutil.rmtree(full, ignore_errors=True)
                else:
                    try:
                        os.remove(full)
                    except OSError:
                        pass

    def _evict_unlocked(
        self,
        data: Dict[str, Any],
        needed_bytes: int = 0,
        protect_key: Optional[str] = None,
    ) -> None:
        self._reconcile_unlocked(data)
        entries = data["entries"]
        total = sum(int(e.get("size_bytes", 0)) for e in entries.values())
        if total + needed_bytes <= self.max_bytes:
            return
        ordered = sorted(
            entries.items(),
            key=lambda kv: (float(kv[1].get("last_accessed_at", 0.0)), float(kv[1].get("created_at", 0.0))),
        )
        for key, ent in ordered:
            if total + needed_bytes <= self.max_bytes:
                break
            if protect_key and key == protect_key:
                continue
            d = ent.get("dir", "")
            if d and os.path.isdir(d):
                shutil.rmtree(d, ignore_errors=True)
            total -= int(ent.get("size_bytes", 0))
            entries.pop(key, None)

    def get_entry_dir(self, key: str) -> Optional[str]:
        def op(data: Dict[str, Any]) -> Optional[str]:
            ent = data["entries"].get(key)
            if not ent:
                return None
            d = ent.get("dir", "")
            if not d or not os.path.isdir(d):
                data["entries"].pop(key, None)
                return None
            ent["last_accessed_at"] = time.time()
            return d

        return self._with_lock(op)

    def prepare_space(self, needed_bytes: int) -> None:
        self._with_lock(lambda data: self._evict_unlocked(data, max(0, int(needed_bytes))))

    def register_entry(
        self,
        key: str,
        source_path: str,
        entry_dir: str,
        size_bytes: Optional[int] = None,
    ) -> Dict[str, Any]:
        def op(data: Dict[str, Any]) -> Dict[str, Any]:
            abs_dir = os.path.abspath(entry_dir)
            actual = _dir_size(abs_dir) if size_bytes is None else int(size_bytes)
            now = time.time()
            prev = data["entries"].get(key)
            entry = {
                "key": key,
                "source_path": os.path.abspath(source_path),
                "dir": abs_dir,
                "size_bytes": actual,
                "created_at": float(prev["created_at"]) if prev else now,
                "last_accessed_at": now,
            }
            data["entries"][key] = entry
            self._evict_unlocked(data, 0, protect_key=key)
            return dict(entry)

        return self._with_lock(op)

    def get_stats(self) -> Dict[str, Any]:
        def op(data: Dict[str, Any]) -> Dict[str, Any]:
            self._reconcile_unlocked(data)
            entries = sorted(
                data["entries"].values(),
                key=lambda e: -float(e.get("last_accessed_at", 0.0)),
            )
            used = sum(int(e.get("size_bytes", 0)) for e in entries)
            return {
                "cache_dir": self.cache_dir,
                "used_bytes": used,
                "max_bytes": self.max_bytes,
                "entry_count": len(entries),
                "entries": [dict(e) for e in entries],
            }

        return self._with_lock(op)

    def clear_all(self) -> int:
        def op(data: Dict[str, Any]) -> int:
            used = sum(int(e.get("size_bytes", 0)) for e in data["entries"].values())
            for name in os.listdir(self.cache_dir):
                if name in ("manifest.json", "manifest.json.tmp", ".cache.lock"):
                    continue
                full = os.path.join(self.cache_dir, name)
                if os.path.isdir(full):
                    shutil.rmtree(full, ignore_errors=True)
                else:
                    try:
                        os.remove(full)
                    except OSError:
                        pass
            data["entries"] = {}
            return used

        return self._with_lock(op)


def _is_module_dir_name(name: str) -> bool:
    return name.startswith("app_") or name in _KNOWN_MODULE_DIRS


def _infer_module(rel_path: str, fallback: str = "(root)") -> str:
    norm = rel_path.replace("\\", "/").lstrip("/")
    parts = [p for p in norm.split("/") if p]
    if len(parts) <= 1:
        return fallback or "(root)"
    if _is_module_dir_name(parts[0]):
        return parts[0]
    for i in range(1, len(parts) - 1):
        if _is_module_dir_name(parts[i]):
            return parts[i]
    return parts[0]


def is_binary_sample(sample: bytes, filename: str = "") -> Tuple[bool, bool]:
    """基于魔数与容忍 NUL 的 UTF-8 检测区分文本与二进制（返回 (is_binary, has_nul)）。"""
    ext = os.path.splitext(filename.lower())[1]
    if ext in _BINARY_EXTS:
        return (True, b"\x00" in sample)
    if not sample:
        return (False, False)
    has_nul = b"\x00" in sample
    if sample.startswith(_BINARY_MAGICS):
        return (True, has_nul)
    if len(sample) >= 8 and b"\x28\xb5\x2f\xfd" in sample[:16]:
        return (True, has_nul)
    # 容忍断电填充的 \x00：先去掉 NUL 再检查有效文本比例
    stripped = sample.replace(b"\x00", b"") if has_nul else sample
    if len(stripped) < len(sample) * 0.5:
        return (True, has_nul)
    try:
        text = stripped.decode("utf-8", errors="ignore")
    except Exception:
        return (True, has_nul)
    if not text:
        return (True, has_nul)
    printable = sum(1 for ch in text if ch in "\t\r\n" or ord(ch) >= 32)
    return (printable / len(text) < 0.85, has_nul)


def _is_diag_tarball(rel_path: str, size_bytes: int) -> bool:
    name = os.path.basename(rel_path).lower()
    if not (name.endswith(".tar.gz") or name.endswith(".tgz")):
        return False
    return ("diag" in name) or (size_bytes < 10 * 1024 * 1024)


def _extract_diag_tarball(
    tar_fileobj: Any,
    tar_rel: str,
    module: str,
    dest_root: str,
    max_remaining: int,
) -> Tuple[List[LogFile], int]:
    out: List[LogFile] = []
    used = 0
    bundle = os.path.basename(tar_rel)
    bundle_dir = os.path.join(dest_root, hashlib.sha1(tar_rel.encode("utf-8")).hexdigest()[:10])
    try:
        with tarfile.open(fileobj=tar_fileobj, mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile() or member.size <= 0:
                    continue
                norm = member.name.replace("\\", "/").lstrip("/")
                if ".." in norm.split("/") or norm.startswith("/"):
                    continue
                base = os.path.basename(norm).lower()
                if not (
                    base == "summary.txt"
                    or base.endswith((".txt", ".log", ".conf", ".json"))
                ):
                    continue
                if used + member.size > max_remaining:
                    break
                fobj = tf.extractfile(member)
                if fobj is None:
                    continue
                data = fobj.read()
                is_bin, has_nul = is_binary_sample(data[:4096], base)
                if is_bin:
                    continue
                target = os.path.join(bundle_dir, norm)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "wb") as wf:
                    wf.write(data)
                used += len(data)
                out.append(
                    LogFile(
                        rel_path=f"{tar_rel}::{norm}",
                        abs_path=target,
                        module=module,
                        size_bytes=len(data),
                        kind="nested_diag",
                        has_nul=has_nul,
                    )
                )
    except (tarfile.TarError, OSError, EOFError):
        pass
    return out, used


def _parse_archive_meta_hint(display_name: str) -> Tuple[Optional[str], int, Optional[float]]:
    mu = _RE_UAV_ID.search(display_name)
    uav_id = mu.group(1).upper() if mu else None
    year = 2026
    win_start = None
    mt = re.search(r"(20\d{2})-(\d{2})-(\d{2})\s+(\d{2})_(\d{2})_(\d{2})", display_name)
    if mt:
        try:
            import datetime
            dt = datetime.datetime(
                int(mt.group(1)), int(mt.group(2)), int(mt.group(3)),
                int(mt.group(4)), int(mt.group(5)), int(mt.group(6)),
                tzinfo=datetime.timezone(datetime.timedelta(hours=8)),
            )
            year = dt.year
            win_start = dt.timestamp()
        except Exception:
            pass
    return uav_id, year, win_start


def _build_groups(by_mod: Dict[str, List[LogFile]]) -> List[ModuleGroup]:
    groups: List[ModuleGroup] = []
    for name, files in by_mod.items():
        files.sort(key=lambda f: (0 if f.kind in ("text", "canfd", "nested_diag") else 1, f.rel_path))
        groups.append(
            ModuleGroup(
                name=name,
                files=files,
                priority=1 if name in _PRIORITY_MODULES else 0,
            )
        )
    groups.sort(key=lambda g: (-g.priority, g.name.lower()))
    return groups


def discover_source(
    path: str,
    cache_manager: Optional[CacheManager] = None,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Tuple[SourceMeta, List[ModuleGroup]]:
    """动态发现目录或 .zip 压缩包内的全部模块与文本日志（零硬编码模块名，遵守 1 GiB 缓存上限）。"""
    abs_path = os.path.abspath(os.path.expanduser(path))
    if not os.path.exists(abs_path):
        raise FileNotFoundError(f"路径不存在: {abs_path}")

    cm = cache_manager or CacheManager()
    is_zip = os.path.isfile(abs_path) and abs_path.lower().endswith(".zip")
    display_name = os.path.basename(abs_path.rstrip("/\\"))
    if is_zip and display_name.lower().endswith(".zip"):
        display_name = display_name[:-4]
    uav_id, year, win_start = _parse_archive_meta_hint(display_name)

    if not is_zip:
        root_dir = abs_path
        # 自动剥离单层包装目录（但保留 app_* 等模块目录名）
        while True:
            entries = [e for e in os.listdir(root_dir) if e not in _IGNORE_NAMES and not e.startswith("._")]
            if len(entries) == 1:
                only = os.path.join(root_dir, entries[0])
                if os.path.isdir(only) and not _is_module_dir_name(entries[0]):
                    root_dir = only
                    continue
            break
        fallback_mod = os.path.basename(root_dir.rstrip("/\\"))
        if not _is_module_dir_name(fallback_mod):
            fallback_mod = "(root)"
        return _discover_dir(abs_path, root_dir, display_name, uav_id, year, win_start, fallback_mod, cm, progress_cb, cancel_event)

    return _discover_zip(abs_path, display_name, uav_id, year, win_start, cm, progress_cb, cancel_event)


def _discover_dir(
    source_path: str,
    root_dir: str,
    display_name: str,
    uav_id: Optional[str],
    year: int,
    win_start: Optional[float],
    fallback_mod: str,
    cm: CacheManager,
    progress_cb: Optional[Callable[[str, int, int], None]],
    cancel_event: Optional[threading.Event],
) -> Tuple[SourceMeta, List[ModuleGroup]]:
    all_files: List[Tuple[str, str]] = []
    for dp, dirs, fns in os.walk(root_dir):
        dirs[:] = sorted(d for d in dirs if d not in _IGNORE_NAMES and not d.startswith("._"))
        for fn in sorted(fns):
            if fn in _IGNORE_NAMES or fn.startswith("._"):
                continue
            af = os.path.join(dp, fn)
            rf = os.path.relpath(af, root_dir).replace(os.sep, "/")
            all_files.append((rf, af))

    by_mod: Dict[str, List[LogFile]] = {}
    text_cnt = bin_cnt = zero_cnt = text_bytes = 0
    diag_key = "_diag_" + cm.compute_key(source_path)
    diag_root = os.path.join(cm.cache_dir, diag_key)
    diag_used = 0
    total = len(all_files)

    for idx, (rf, af) in enumerate(all_files, 1):
        if cancel_event is not None and cancel_event.is_set():
            break
        if progress_cb and (idx == 1 or idx % 100 == 0 or idx == total):
            progress_cb("扫描文件", idx, total)
        try:
            sz = os.path.getsize(af)
        except OSError:
            continue
        mod = _infer_module(rf, fallback_mod)
        if sz == 0:
            zero_cnt += 1
            by_mod.setdefault(mod, []).append(LogFile(rf, af, mod, 0, "zero"))
            continue
        if _is_diag_tarball(rf, sz):
            rem = max(0, cm.max_bytes - diag_used)
            if rem > 0:
                cm.prepare_space(min(sz * 4, rem))
                with open(af, "rb") as tfh:
                    nested, nused = _extract_diag_tarball(tfh, rf, mod, diag_root, rem)
                diag_used += nused
                for nf in nested:
                    text_cnt += 1
                    text_bytes += nf.size_bytes
                    by_mod.setdefault(mod, []).append(nf)
            bin_cnt += 1
            by_mod.setdefault(mod, []).append(LogFile(rf, af, mod, sz, "binary"))
            continue
        try:
            with open(af, "rb") as fh:
                sample = fh.read(4096)
        except OSError:
            continue
        is_bin, has_nul = is_binary_sample(sample, rf)
        if is_bin:
            bin_cnt += 1
            by_mod.setdefault(mod, []).append(LogFile(rf, af, mod, sz, "binary", has_nul))
        else:
            kind = "canfd" if (rf.lower().endswith(".data") and "can" in mod.lower()) else "text"
            text_cnt += 1
            text_bytes += sz
            by_mod.setdefault(mod, []).append(LogFile(rf, af, mod, sz, kind, has_nul))

    if diag_used > 0 and os.path.isdir(diag_root):
        cm.register_entry(diag_key, source_path, diag_root, size_bytes=diag_used)

    meta = SourceMeta(
        source_path=source_path,
        source_type="dir",
        display_name=display_name,
        uav_id=uav_id,
        root_dir=root_dir,
        total_files=total,
        text_files=text_cnt,
        binary_files=bin_cnt,
        zero_files=zero_cnt,
        total_text_bytes=text_bytes,
        archive_year=year,
        window_start_cst=win_start,
    )
    return meta, _build_groups(by_mod)


def _discover_zip(
    zip_path: str,
    display_name: str,
    uav_id: Optional[str],
    year: int,
    win_start: Optional[float],
    cm: CacheManager,
    progress_cb: Optional[Callable[[str, int, int], None]],
    cancel_event: Optional[threading.Event],
) -> Tuple[SourceMeta, List[ModuleGroup]]:
    cache_key = cm.compute_key(zip_path)
    entry_dir = cm.get_entry_dir(cache_key)
    if entry_dir is not None and os.path.isdir(entry_dir):
        meta, groups = _discover_dir(
            zip_path, entry_dir, display_name, uav_id, year, win_start, "(root)", cm, progress_cb, cancel_event
        )
        meta.source_type = "zip"
        meta.cache_key = cache_key
        return meta, groups

    entry_dir = os.path.join(cm.cache_dir, cache_key)
    os.makedirs(entry_dir, exist_ok=True)
    by_mod: Dict[str, List[LogFile]] = {}
    text_cnt = bin_cnt = zero_cnt = text_bytes = total = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        # 判断是否存在单层外包目录
        top_parts = {i.filename.replace("\\", "/").lstrip("/").split("/")[0] for i in infos if "/" in i.filename}
        wrapper = ""
        if len(top_parts) == 1:
            only = next(iter(top_parts))
            if not _is_module_dir_name(only):
                wrapper = only + "/"

        to_extract: List[Tuple[int, zipfile.ZipInfo, str, str, bool]] = []
        est_bytes = 0
        for idx, info in enumerate(infos, 1):
            if cancel_event is not None and cancel_event.is_set():
                break
            rel = info.filename.replace("\\", "/").lstrip("/")
            if wrapper and rel.startswith(wrapper):
                rel = rel[len(wrapper):]
            if not rel or ".." in rel.split("/"):
                continue
            total += 1
            mod = _infer_module(rel)
            if info.file_size == 0:
                zero_cnt += 1
                by_mod.setdefault(mod, []).append(LogFile(rel, "", mod, 0, "zero"))
                continue
            if _is_diag_tarball(rel, info.file_size):
                to_extract.append((0, info, rel, "diag_tar", False))
                est_bytes += min(info.file_size * 4, 16 * 1024 * 1024)
                continue
            ext = os.path.splitext(rel.lower())[1]
            if ext in _BINARY_EXTS:
                bin_cnt += 1
                by_mod.setdefault(mod, []).append(LogFile(rel, "", mod, info.file_size, "binary"))
                continue
            with zf.open(info, "r") as zfh:
                sample = zfh.read(4096)
            is_bin, has_nul = is_binary_sample(sample, rel)
            if is_bin:
                bin_cnt += 1
                by_mod.setdefault(mod, []).append(LogFile(rel, "", mod, info.file_size, "binary", has_nul))
            else:
                kind = "canfd" if (ext == ".data" and "can" in mod.lower()) else "text"
                prio = 2 if kind == "canfd" else 1
                to_extract.append((prio, info, rel, kind, has_nul))
                est_bytes += info.file_size

        # 严格按 1 GiB 上限提前淘汰最早缓存；若单包解压文本本身超过上限，优先保留非 CANFD 核心日志
        cm.prepare_space(min(est_bytes, cm.max_bytes))
        to_extract.sort(key=lambda t: (t[0], t[2]))
        budget = cm.max_bytes
        extracted_bytes = 0
        diag_root = os.path.join(entry_dir, "_nested_diag")

        n_ext = len(to_extract)
        for idx, (_prio, info, rel, kind, has_nul) in enumerate(to_extract, 1):
            if cancel_event is not None and cancel_event.is_set():
                break
            if progress_cb and (idx == 1 or idx % 50 == 0 or idx == n_ext):
                progress_cb("解压文本日志", idx, n_ext)
            mod = _infer_module(rel)
            rem = budget - extracted_bytes
            if rem <= 0:
                bin_cnt += 1
                by_mod.setdefault(mod, []).append(LogFile(rel, "", mod, info.file_size, "binary", has_nul))
                continue
            if kind == "diag_tar":
                with zf.open(info, "r") as zfh:
                    raw_tar = zfh.read()
                nested, nused = _extract_diag_tarball(io.BytesIO(raw_tar), rel, mod, diag_root, rem)
                extracted_bytes += nused
                for nf in nested:
                    text_cnt += 1
                    text_bytes += nf.size_bytes
                    by_mod.setdefault(mod, []).append(nf)
                continue
            if info.file_size > rem:
                continue
            out_path = os.path.join(entry_dir, rel)
            os.makedirs(os.path.dirname(out_path), exist_ok=True)
            with zf.open(info, "r") as src, open(out_path, "wb") as dst:
                shutil.copyfileobj(src, dst, length=1024 * 1024)
            extracted_bytes += info.file_size
            text_cnt += 1
            text_bytes += info.file_size
            by_mod.setdefault(mod, []).append(LogFile(rel, out_path, mod, info.file_size, kind, has_nul))

    cm.register_entry(cache_key, zip_path, entry_dir, size_bytes=extracted_bytes)
    meta = SourceMeta(
        source_path=zip_path,
        source_type="zip",
        display_name=display_name,
        uav_id=uav_id,
        root_dir=entry_dir,
        cache_key=cache_key,
        total_files=total,
        text_files=text_cnt,
        binary_files=bin_cnt,
        zero_files=zero_cnt,
        total_text_bytes=text_bytes,
        archive_year=year,
        window_start_cst=win_start,
    )
    return meta, _build_groups(by_mod)


class SparseLineIndex:
    """稀疏字节偏移索引（每 64 行记录一个偏移），支持百 MB 单文件毫秒级随机跳转。"""

    def __init__(self, abs_path: str, stride: int = 64) -> None:
        self.abs_path = abs_path
        self.stride = max(1, int(stride))
        self._offsets = array("Q")
        self._line_count = 0
        self._built = False

    def build(self) -> int:
        offsets = array("Q", [0])
        line_no = 0
        pos = 0
        chunk_size = 1024 * 1024
        last_byte = b"\n"
        with open(self.abs_path, "rb") as fh:
            while True:
                buf = fh.read(chunk_size)
                if not buf:
                    break
                last_byte = buf[-1:]
                idx = buf.find(b"\n")
                while idx != -1:
                    line_no += 1
                    if line_no % self.stride == 0:
                        offsets.append(pos + idx + 1)
                    idx = buf.find(b"\n", idx + 1)
                pos += len(buf)
        if pos > 0 and last_byte != b"\n":
            line_no += 1
        self._offsets = offsets
        self._line_count = line_no
        self._built = True
        return line_no

    @property
    def line_count(self) -> int:
        if not self._built:
            self.build()
        return self._line_count

    def read_range(self, start_line: int, count: int) -> List[Tuple[int, str]]:
        if not self._built:
            self.build()
        if self._line_count <= 0 or count <= 0:
            return []
        s = max(1, int(start_line))
        if s > self._line_count:
            return []
        end = min(self._line_count, s + count - 1)
        anchor_idx = (s - 1) // self.stride
        anchor_line = anchor_idx * self.stride + 1
        anchor_off = self._offsets[anchor_idx]
        out: List[Tuple[int, str]] = []
        with open(self.abs_path, "rb") as fh:
            fh.seek(anchor_off)
            cur = anchor_line
            while cur <= end:
                raw = fh.readline()
                if not raw:
                    break
                if cur >= s:
                    txt = raw.rstrip(b"\r\n").decode("utf-8", errors="replace")
                    if "\x00" in txt:
                        txt = txt.replace("\x00", "␀")
                    out.append((cur, txt))
                cur += 1
        return out


class IndexPool:
    """有限容量的 SparseLineIndex LRU 缓存池。"""

    def __init__(self, max_entries: int = 32, stride: int = 64) -> None:
        self._max = max(1, int(max_entries))
        self._stride = stride
        self._pool: "OrderedDict[str, SparseLineIndex]" = OrderedDict()
        self._lock = threading.Lock()

    def get(self, abs_path: str) -> SparseLineIndex:
        with self._lock:
            idx = self._pool.get(abs_path)
            if idx is not None:
                self._pool.move_to_end(abs_path)
                return idx
        idx = SparseLineIndex(abs_path, stride=self._stride)
        idx.build()
        with self._lock:
            self._pool[abs_path] = idx
            while len(self._pool) > self._max:
                self._pool.popitem(last=False)
        return idx

    def clear(self) -> None:
        with self._lock:
            self._pool.clear()
