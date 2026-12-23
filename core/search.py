"""基于 GNU grep / ripgrep 的极速统一检索封装（零 Python 逐行循环瓶颈）。"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
from typing import Any, Dict, List, Optional, Pattern, Set, Tuple

import yaml

from .loader import LogFile, ModuleGroup, SearchHit, SourceMeta


_LEVEL_QUICK_RE = re.compile(
    r"(?:\b(FATAL|ERROR|ERR|WARN|WARNING|INFO|DEBUG)\b|\[(I|W|E|F)\]|<(INFO|WARN|ERROR)>|\t(info|warn|error|fatal)\t)",
    re.IGNORECASE,
)


def load_rules(rules_path: Optional[str] = None) -> Dict[str, Any]:
    if rules_path is None:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        rules_path = os.path.join(root, "config", "rules.yaml")
    if os.path.isfile(rules_path):
        try:
            with open(rules_path, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def _compile_noise(rules: Optional[Dict[str, Any]]) -> Tuple[Pattern[str], List[Pattern[str]]]:
    r = rules if rules is not None else load_rules()
    zg_raw = r.get("zero_value_guard_regex") or (
        r"(?:err|error|err_code|fail|failure|lost|drop|dropped|warning|warn|fault|faultbits|invalid)"
        r"\s*[:=]\s*(?:0+(?:\.0+)?%?|0x0+|none|false|null)\b"
    )
    zg = re.compile(zg_raw, re.IGNORECASE)
    benign: List[Pattern[str]] = []
    for pat in (r.get("benign_regexes") or []):
        try:
            benign.append(re.compile(pat, re.IGNORECASE))
        except re.error:
            pass
    return zg, benign


def is_noise_line(line: str, rules: Optional[Dict[str, Any]] = None) -> bool:
    zg, benign = _compile_noise(rules)
    for bp in benign:
        if bp.search(line):
            return True
    if zg.search(line):
        stripped = zg.sub(" ", line)
        if not re.search(r"\b(?:error|err|fail|failed|timeout|fatal|disconnect|mismatch|rejected)\b", stripped, re.IGNORECASE):
            return True
    return False


def _quick_level(line: str) -> str:
    m = _LEVEL_QUICK_RE.search(line[:120])
    if not m:
        return ""
    tok = (m.group(1) or m.group(2) or m.group(3) or m.group(4) or "").upper()
    return {"E": "ERROR", "ERR": "ERROR", "W": "WARN", "WARNING": "WARN", "I": "INFO", "F": "FATAL"}.get(tok, tok)


def _normalize_grep_ere(pattern: str) -> str:
    """将常见的 PCRE 简写 (\\d, \\D) 转为 GNU grep -E 支持的等价表达式。"""
    out: List[str] = []
    i = 0
    n = len(pattern)
    in_class = False
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if not in_class and nxt == "d":
                out.append("[0-9]")
            elif not in_class and nxt == "D":
                out.append("[^0-9]")
            elif in_class and nxt == "d":
                out.append("0-9")
            else:
                out.append(ch + nxt)
            i += 2
            continue
        if ch == "[" and not in_class:
            in_class = True
        elif ch == "]" and in_class:
            in_class = False
        out.append(ch)
        i += 1
    return "".join(out)


def _split_query(raw: str, is_regex: bool) -> Tuple[List[str], List[str]]:
    """支持空格分隔多关键词，以及以 `-词` 书写的排除词。"""
    raw = (raw or "").strip()
    if not raw:
        return [], []
    if is_regex:
        return [raw], []
    inc: List[str] = []
    exc: List[str] = []
    for tok in raw.split():
        if tok.startswith("-") and len(tok) > 1:
            exc.append(tok[1:])
        else:
            inc.append(tok)
    return inc, exc


def search_source(
    meta: SourceMeta,
    modules: List[ModuleGroup],
    query: str,
    regex: bool = False,
    case_sensitive: bool = False,
    and_mode: bool = False,
    exclude_terms: Optional[List[str]] = None,
    suppress_noise: bool = True,
    scope_modules: Optional[Set[str]] = None,
    scope_file: Optional[str] = None,
    max_hits: int = 5000,
    rules: Optional[Dict[str, Any]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> List[SearchHit]:
    """调用 ripgrep（若已安装）或系统 GNU grep 极速检索日志，返回统一 SearchHit 列表。"""
    inc_terms, inline_exc = _split_query(query, regex)
    excludes = [e for e in list(exclude_terms or []) + inline_exc if e]
    if not inc_terms:
        return []

    target_files: List[LogFile] = []
    file_by_abs: Dict[str, LogFile] = {}
    for mod in modules:
        if scope_modules is not None and mod.name not in scope_modules:
            continue
        for fe in mod.files:
            if fe.kind not in ("text", "canfd", "nested_diag") or not fe.abs_path or not os.path.isfile(fe.abs_path):
                continue
            if scope_file and fe.rel_path != scope_file:
                continue
            target_files.append(fe)
            file_by_abs[fe.abs_path] = fe
    if not target_files:
        return []

    zg_re, benign_res = _compile_noise(rules) if suppress_noise else (None, [])
    flags = 0 if case_sensitive else re.IGNORECASE
    extra_and = inc_terms[1:] if (and_mode and not regex) else []
    extra_and_low = [t if case_sensitive else t.lower() for t in extra_and]
    exc_cmp = [t if case_sensitive else t.lower() for t in excludes]

    rg_bin = shutil.which("rg")
    hits: List[SearchHit] = []
    batch_size = 200

    for start in range(0, len(target_files), batch_size):
        if (cancel_event is not None and cancel_event.is_set()) or len(hits) >= max_hits:
            break
        batch = [fe.abs_path for fe in target_files[start : start + batch_size]]

        if rg_bin:
            cmd = [rg_bin, "--no-heading", "--with-filename", "--line-number", "--text", "--color=never"]
            if not case_sensitive:
                cmd.append("-i")
            if not regex:
                cmd.append("-F")
            if and_mode and not regex:
                cmd.extend(["-e", inc_terms[0]])
            else:
                for t in inc_terms:
                    cmd.extend(["-e", t])
            cmd.append("--")
            cmd.extend(batch)
        else:
            cmd = ["grep", "-a", "-n", "-H", "--color=never"]
            if not case_sensitive:
                cmd.append("-i")
            cmd.append("-E" if regex else "-F")
            if and_mode and not regex:
                cmd.extend(["-e", inc_terms[0]])
            else:
                for t in inc_terms:
                    cmd.extend(["-e", _normalize_grep_ere(t) if regex else t])
            cmd.append("--")
            cmd.extend(batch)

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            break

        try:
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                if cancel_event is not None and cancel_event.is_set():
                    proc.terminate()
                    break
                line = raw_line.rstrip(b"\r\n").decode("utf-8", errors="replace")
                if "\x00" in line:
                    line = line.replace("\x00", "␀")
                # Parse <abs_path>:<line_no>:<text>
                m = re.match(r"^(.*?):(\d+):(.*)$", line)
                if not m:
                    continue
                fpath, ln_s, text = m.group(1), m.group(2), m.group(3)
                cmp_txt = text if case_sensitive else text.lower()
                if extra_and_low and not all(t in cmp_txt for t in extra_and_low):
                    continue
                if exc_cmp and any(t in cmp_txt for t in exc_cmp):
                    continue
                if suppress_noise and zg_re is not None:
                    if any(bp.search(text) for bp in benign_res):
                        continue
                    if zg_re.search(text):
                        stripped = zg_re.sub(" ", text)
                        if not re.search(
                            r"\b(?:error|err|fail|failed|timeout|fatal|disconnect|mismatch|rejected)\b",
                            stripped,
                            flags,
                        ):
                            continue
                fe = file_by_abs.get(fpath)
                if fe is None:
                    continue
                hits.append(
                    SearchHit(
                        module=fe.module,
                        rel_path=fe.rel_path,
                        line_no=int(ln_s),
                        level=_quick_level(text),
                        text=text,
                    )
                )
                if len(hits) >= max_hits:
                    proc.terminate()
                    break
        finally:
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except Exception:
                pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    return hits
