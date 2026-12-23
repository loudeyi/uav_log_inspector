"""精简高效的 3 层异常检测引擎：规则层 + 官方 Drain3 模板稀有度 + 结构层（含快照/CANFD/诊断包）。"""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
import datetime
import math
import multiprocessing as mp
import os
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Pattern, Set, Tuple

from .loader import AnalysisResult, Anomaly, LogFile, ModuleGroup, SourceMeta
from .search import load_rules

try:
    from drain3 import TemplateMiner
    from drain3.template_miner_config import TemplateMinerConfig
    _HAS_DRAIN3 = True
except Exception:
    TemplateMiner = None  # type: ignore
    TemplateMinerConfig = None  # type: ignore
    _HAS_DRAIN3 = False


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_SEV_BASE = {"critical": 100.0, "high": 65.0, "medium": 32.0, "low": 12.0}
_TZ_CST = datetime.timezone(datetime.timedelta(hours=8))

_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f]")
_RE_GO_ZAP = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.(\d+))?\t(info|warn|error|fatal)\t([^\t]*)\t(.*)$", re.I)
_RE_CPP = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.(\d+))?\s+\d+\s+\d+\s+\[([IWEF])\]\s+(\S+)\s+(.*)$")
_RE_ROS = re.compile(r"^(\d{10})\.(\d{6})\[(INFO|WARN|ERROR|DEBUG|FATAL)\](.*)$")
_RE_RK = re.compile(r"^\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?\+08:00[^\]]*\]<(INFO|WARN|ERROR|DEBUG)>(.*)$")
_RE_GST = re.compile(r"^\d+:\d{2}:\d{2}\.\d+\s+\d+\s+\S+\s+(WARN|ERROR|FIXME|INFO|DEBUG)\s+(\S+)\s+(.*)$")
_RE_MTX = re.compile(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s+(INF|WAR|ERR)\s*(.*)$")
_RE_EVT = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(\S+)\s*(.*)$")
_RE_BRACKETS = re.compile(r"^((?:\[[^\]]{1,36}\])+)\s*(.*)$")
_RE_MIDLINE_SPLICE = re.compile(r"^.{10,}?[A-Za-z0-9_\]\)](?!\s*[=:,\"'])\s*\[?(20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")
_RE_SNAP_TS = re.compile(r"snapshot[/\\](\d{8}_\d{6})[/\\]")
_RE_CANFD = re.compile(r"^(\d+)\s+(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})\.(\d{3})\s+\S+\s+(0x[0-9a-fA-F]+)\s+(.*)$")

_RE_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_RE_URL = re.compile(r"\b(?:https?|rtsp|rtmp|udp|tcp)://[^\s\"'<>]+")
_RE_TIME = re.compile(r"\b\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b|\b\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\b")
_RE_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_RE_HEX = re.compile(r"\b0[xX][0-9a-fA-F]+\b")
_RE_PATH = re.compile(r"(?<![A-Za-z0-9_:/])/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]{2,}")
_RE_NUM = re.compile(r"(?<![A-Za-z0-9_.-])[+-]?\d+(?:\.\d+)?%?(?![A-Za-z0-9_])")

_RARE_SIGNAL_RE = re.compile(
    r"(?:\b(?:fatal|segfault|sigsegv|sigabrt|oom|panic|backtrace|error|err|fail|failed|"
    r"failure|timeout|timed out|reject|rejected|mismatch|disconnect|disconnected|abort|"
    r"exception|overflow|stall|abnormal|fault|crash|watchdog|forced to stop|"
    r"camera_disconnect|iq_state_drift|apply_cancelled|connected=false|CMODE\(196608\)|"
    r"\+CIEV:\s*2,0|\^DWFI:3|i/o timeout|use of closed network connection|"
    r"Send data FAIL|EVENT:AT_LOST|EVENT:SIG_LOW|DIPAN|radar frame error)\b|"
    r"(?:失败|异常|超时|断开|错误|重启|告警|崩溃|丢帧|故障|强制停止|断连))",
    re.I,
)


def mask_message(text: str) -> str:
    if not text:
        return ""
    s = text.strip()
    if "-" in s and len(s) >= 36:
        s = _RE_UUID.sub("<UUID>", s)
    if "://" in s:
        s = _RE_URL.sub("<URL>", s)
    if s.count(":") >= 2:
        s = _RE_TIME.sub("<TIME>", s)
    if s.count(".") >= 3:
        s = _RE_IP.sub("<IP>", s)
    if "0x" in s or "0X" in s:
        s = _RE_HEX.sub("<HEX>", s)
    if " /" in s or "=/" in s or s.startswith("/"):
        s = _RE_PATH.sub("<PATH>", s)
    return _RE_NUM.sub("<NUM>", s)


def _utc_to_cst_str(ts_str: str, frac: str = "") -> Tuple[str, bool]:
    """将 YYYY-MM-DD HH:MM:SS (UTC) 快速转换为 CST 字符串并检测 Pre-NTP。"""
    is_pre = ts_str.startswith("2023-11-21")
    ms = (frac or "000")[:3].ljust(3, "0")
    try:
        dt = datetime.datetime(
            int(ts_str[0:4]), int(ts_str[5:7]), int(ts_str[8:10]),
            int(ts_str[11:13]), int(ts_str[14:16]), int(ts_str[17:19]),
            tzinfo=datetime.timezone.utc,
        ).astimezone(_TZ_CST)
        return f"{dt.strftime('%Y-%m-%d %H:%M:%S')}.{ms}", is_pre
    except Exception:
        return ts_str, is_pre


def _extract_ros_tag(rest: str) -> Tuple[str, str]:
    m = _RE_BRACKETS.match(rest)
    if not m:
        return "", rest.strip()
    raw_tags = re.findall(r"\[([^\]]+)\]", m.group(1))
    # 跳过纯数字前缀（如 [ERROR][1][sdf map] -> sdf map）
    meaningful = [t.strip() for t in raw_tags if t.strip() and not t.strip().isdigit()]
    if not meaningful:
        return "", m.group(2).strip()
    if len(meaningful) >= 2 and meaningful[0] in ("FPV", "MIPI") and not meaningful[1].startswith("EVENT:"):
        return f"{meaningful[0]}/{meaningful[1]}", m.group(2).strip()
    return meaningful[0], m.group(2).strip()


def parse_line_fast(raw: str, rel_path: str = "", module: str = "") -> Tuple[str, str, str, str, bool]:
    """轻量高速解析：返回 (level, sub_tag, message, time_cst, is_pre_ntp)。"""
    clean = _CTRL_RE.sub("", raw).rstrip("\r\n") if ("\x00" in raw or "\x1b" in raw or any(ord(c) < 32 and c not in "\t\r\n" for c in raw[:12])) else raw.rstrip("\r\n")
    if not clean:
        return "", "", "", "", False

    m = _RE_GO_ZAP.match(clean)
    if m:
        lvl = m.group(3).upper()
        src = m.group(4).split(":")[0].strip()
        msg = m.group(5).strip()
        cst, pre = _utc_to_cst_str(m.group(1), m.group(2) or "")
        return lvl, src, msg, cst, pre

    m = _RE_CPP.match(clean)
    if m:
        lvl = {"I": "INFO", "W": "WARN", "E": "ERROR", "F": "FATAL"}[m.group(3)]
        src = m.group(4).split("(")[0].strip()
        msg = m.group(5).strip()
        cst, pre = _utc_to_cst_str(m.group(1), m.group(2) or "")
        return lvl, src, msg, cst, pre

    m = _RE_ROS.match(clean)
    if m:
        sec = int(m.group(1))
        usec = m.group(2)
        lvl = m.group(3)
        sub_tag, msg = _extract_ros_tag(m.group(4))
        is_pre = sec < 1705000000
        try:
            dt = datetime.datetime.fromtimestamp(sec, tz=_TZ_CST)
            cst = f"{dt.strftime('%Y-%m-%d %H:%M:%S')}.{usec[:3]}"
        except Exception:
            cst = ""
        return lvl, sub_tag, msg, cst, is_pre

    m = _RE_RK.match(clean)
    if m:
        ts = m.group(1).replace("T", " ")
        ms = (m.group(2) or "000")[:3].ljust(3, "0")
        lvl = m.group(3)
        rest = m.group(4).strip()
        is_pre = ts.startswith("2026-10-12")
        sub_tag = ""
        mc = re.search(r"\[(camera\d+)\]", rest)
        if mc:
            sub_tag = mc.group(1)
        else:
            sub_tag, rest = _extract_ros_tag(rest)
            if not sub_tag:
                rest = m.group(4).strip()
        return lvl, sub_tag, rest, f"{ts}.{ms}", is_pre

    m = _RE_GST.match(clean)
    if m:
        lvl = "WARN" if m.group(1) == "FIXME" else m.group(1)
        return lvl, m.group(2), m.group(3).strip(), "", False

    m = _RE_MTX.match(clean)
    if m:
        lvl = {"INF": "INFO", "WAR": "WARN", "ERR": "ERROR"}[m.group(2)]
        sub_tag, msg = _extract_ros_tag(m.group(3))
        return lvl, sub_tag, msg, m.group(1).replace("/", "-"), False

    m = _RE_EVT.match(clean)
    if m:
        cst, pre = _utc_to_cst_str(m.group(1))
        return "INFO", m.group(2), f"{m.group(2)} {m.group(3)}".strip(), cst, pre

    # 通用回退（如 rk3576 kern.log 等）
    low = clean.lower()
    lvl = "ERROR" if ("error" in low or "err:" in low) else ("WARN" if "warn" in low else "")
    sub_tag = ""
    if "rkcif-mipi" in low:
        mt = re.search(r"(rkcif-mipi-[a-z0-9]+)", clean, re.I)
        if mt:
            sub_tag = mt.group(1)
    return lvl, sub_tag, clean.strip(), "", False


class _Rules:
    def __init__(self, raw: Dict[str, Any]) -> None:
        zg = raw.get("zero_value_guard_regex") or (
            r"(?:err|error|err_code|fail|failure|lost|drop|dropped|warning|warn|fault|faultbits|invalid)"
            r"\s*[:=]\s*(?:0+(?:\.0+)?%?|0x0+|none|false|null)\b"
        )
        self.zero_re: Pattern[str] = re.compile(zg, re.I)
        self.tiers: List[Tuple[str, float, Pattern[str]]] = []
        fp = raw.get("fault_patterns") or {}
        for sev in ("critical", "high", "medium"):
            pats = fp.get(sev) or []
            if pats:
                combined = "(?:" + "|".join(f"(?:{p})" for p in pats) + ")"
                self.tiers.append((sev, _SEV_BASE[sev], re.compile(combined, re.I)))
        benign = raw.get("benign_regexes") or []
        self.benign_re: Optional[Pattern[str]] = (
            re.compile("(?:" + "|".join(f"(?:{p})" for p in benign) + ")", re.I) if benign else None
        )
        self.collapse_min = int(raw.get("collapse_min_count", 8))
        self.collapse_tags = [str(t).lower() for t in (raw.get("collapse_tags") or [])]
        snap = raw.get("snapshot") or {}
        self.cpu_spike = float(snap.get("cpu_spike_pct", 80.0))
        self.disk_full = float(snap.get("disk_full_pct", 85.0))
        self.ignore_mounts = set(snap.get("ignore_mountpoints") or ["/root-ro", "/ro", "/snap"])
        self.ignore_fstypes = set(snap.get("ignore_fs_types") or ["squashfs", "tmpfs", "devtmpfs", "overlay"])
        self.reboot_min_pids = int(snap.get("full_board_reboot_min_pids", 5))
        canfd = raw.get("canfd") or {}
        self.canfd_gap = float(canfd.get("dropout_gap_sec", 2.0))


def _level_bucket(level: str) -> str:
    if level in ("FATAL", "ERROR"):
        return "ERR"
    if level == "WARN":
        return "WARN"
    return "OTHER"


def _make_drain3_miner() -> Any:
    if not _HAS_DRAIN3:
        return None
    cfg = TemplateMinerConfig()
    cfg.drain_depth = 4
    cfg.drain_sim_th = 0.5
    cfg.drain_max_children = 100
    cfg.profiling_enabled = False
    return TemplateMiner(config=cfg)


def _classify_line(clean: str, level: str, rules: _Rules) -> Tuple[Optional[str], float, str]:
    if level == "DEBUG":
        return None, 0.0, ""
    if rules.benign_re is not None and rules.benign_re.search(clean):
        return None, 0.0, ""
    target = clean
    if rules.zero_re.search(clean):
        target = rules.zero_re.sub(" ", clean)
    for sev, base, rx in rules.tiers:
        if rx.search(target):
            # 防止 INFO 级别的普通 initialize/warn 字样被误抬成 high
            if sev == "high" and level == "INFO" and "initialize " in target.lower():
                continue
            return sev, base, f"匹配{sev.upper()}故障规则"
    if level in ("FATAL", "ERROR"):
        return "high", 65.0, f"显式 {level} 级别日志"
    if level == "WARN":
        return "medium", 32.0, "显式 WARN 级别日志"
    return None, 0.0, ""


def _analyze_regular_module(mod_name: str, files: List[LogFile], raw_rules: Dict[str, Any]) -> Tuple[List[Anomaly], Dict[str, int], Dict[str, int], List[str]]:
    rules = _Rules(raw_rules)
    anomalies: List[Anomaly] = []
    file_errs: Dict[str, int] = {}
    file_warns: Dict[str, int] = {}
    sub_tags: Set[str] = set()

    text_files = [f for f in files if f.kind in ("text", "nested_diag") and f.abs_path and os.path.isfile(f.abs_path)]
    if not text_files:
        return anomalies, file_errs, file_warns, []

    total_bytes = sum(max(1, f.size_bytes) for f in text_files)
    bytes_done = 0
    total_lines = 0

    # Layer 1 分组（按模板折叠高频刷屏）
    l1_groups: Dict[str, Dict[str, Any]] = {}
    # Layer 2 Drain3（按 level_bucket 分桶 + 精确掩码去重加速，保证 INFO/ERROR 绝不合并且 3.5M 行秒级完成）
    mask_stats: Dict[Tuple[str, str], Dict[str, Any]] = {}
    splice_count = 0

    for fe in text_files:
        fe_err = 0
        fe_warn = 0
        if fe.kind == "nested_diag" and os.path.basename(fe.rel_path).lower() == "summary.txt":
            anomalies.extend(_analyze_diag_summary(mod_name, fe))
            continue

        try:
            with open(fe.abs_path, "rb") as fh:
                for line_no, raw_b in enumerate(fh, 1):
                    bytes_done += len(raw_b)
                    total_lines += 1
                    raw = raw_b.decode("utf-8", errors="replace").replace("\x00", "")
                    if not raw.strip():
                        continue
                    lvl, st, msg, cst, is_pre = parse_line_fast(raw, fe.rel_path, mod_name)
                    if st:
                        sub_tags.add(st)
                    if lvl in ("ERROR", "FATAL"):
                        fe_err += 1
                    elif lvl == "WARN":
                        fe_warn += 1

                    # Layer 3: 行内断电截断拼接检测
                    if splice_count < 10 and _RE_MIDLINE_SPLICE.match(raw):
                        splice_count += 1
                        anomalies.append(
                            Anomaly(
                                severity="high",
                                score=78.0,
                                layer=3,
                                module=mod_name,
                                sub_tag=st,
                                rel_path=fe.rel_path,
                                line_no=line_no,
                                count=1,
                                time_cst=cst,
                                title=f"疑似断电重启行内截断拼接: {msg[:70] or raw[:70]}",
                                reason="同一行中段直接拼接了新的时间戳，常见于异常掉电或硬复位导致日志未落盘",
                                sample=raw.strip()[:260],
                                is_pre_ntp=is_pre,
                            )
                        )

                    clean = raw.strip()
                    msg_for_tpl = msg or clean
                    masked = mask_message(msg_for_tpl)
                    bkt = _level_bucket(lvl)
                    mkey = (bkt, masked)
                    mst = mask_stats.get(mkey)
                    if mst is None:
                        mask_stats[mkey] = {
                            "count": 1,
                            "lvl": lvl,
                            "st": st,
                            "rel": fe.rel_path,
                            "ln": line_no,
                            "cst": cst,
                            "pre": is_pre,
                            "msg": msg_for_tpl[:140],
                            "sample": clean[:260],
                            "pos": min(1.0, bytes_done / max(total_bytes, 1)),
                        }
                    else:
                        mst["count"] += 1

                    # Layer 1 规则分类
                    sev, score, reason = _classify_line(clean, lvl, rules)
                    if sev is None:
                        continue
                    is_deprior = any(t in clean.lower() for t in rules.collapse_tags)
                    grp = l1_groups.get(masked)
                    if grp is None:
                        l1_groups[masked] = {
                            "severity": sev,
                            "score": score,
                            "reason": reason,
                            "sub_tag": st,
                            "rel": fe.rel_path,
                            "ln": line_no,
                            "cst": cst,
                            "pre": is_pre,
                            "count": 1,
                            "deprior": is_deprior,
                            "first_cst": cst,
                            "last_cst": cst,
                            "msg": msg_for_tpl[:120],
                            "sample": clean[:260],
                            "events": [(fe.rel_path, line_no, cst, is_pre, st, msg_for_tpl[:120], clean[:260])],
                        }
                    else:
                        grp["count"] += 1
                        if cst:
                            grp["last_cst"] = cst
                        if len(grp["events"]) < 3:
                            grp["events"].append((fe.rel_path, line_no, cst, is_pre, st, msg_for_tpl[:120], clean[:260]))
        except OSError:
            continue
        file_errs[fe.rel_path] = fe_err
        file_warns[fe.rel_path] = fe_warn

    # Materialize L1
    l1_locs: Dict[Tuple[str, int], Anomaly] = {}
    for tpl, grp in l1_groups.items():
        cnt = grp["count"]
        sev = grp["severity"]
        score = grp["score"]
        if grp["deprior"] and cnt >= rules.collapse_min:
            score = max(14.0, score * 0.45)
        if cnt <= 3:
            for r_rel, r_ln, r_cst, r_pre, r_st, r_msg, r_samp in grp["events"]:
                title = r_msg if cnt == 1 else f"{r_msg[:88]} (共{cnt}次)"
                a = Anomaly(
                    severity=sev,
                    score=score + (4.0 if cnt == 1 else 0.0),
                    layer=1,
                    module=mod_name,
                    sub_tag=r_st,
                    rel_path=r_rel,
                    line_no=r_ln,
                    count=1,
                    time_cst=r_cst,
                    title=title,
                    reason=grp["reason"],
                    sample=r_samp,
                    template=tpl,
                    is_pre_ntp=r_pre,
                )
                anomalies.append(a)
                l1_locs[(r_rel, r_ln)] = a
        else:
            a = Anomaly(
                severity=sev,
                score=score,
                layer=1,
                module=mod_name,
                sub_tag=grp["sub_tag"],
                rel_path=grp["rel"],
                line_no=grp["ln"],
                count=cnt,
                time_cst=grp["cst"],
                title=f"[折叠 ×{cnt}] {grp['msg'][:90]}",
                reason=f"{grp['reason']}；同类模板共重复 {cnt} 次 (首: {grp['first_cst'] or '-'} / 末: {grp['last_cst'] or '-'})",
                sample=grp["sample"],
                template=tpl,
                is_pre_ntp=grp["pre"],
            )
            anomalies.append(a)
            l1_locs[(grp["rel"], grp["ln"])] = a

    # Layer 2: 使用官方 Drain3 对去重后的掩码模板聚类，按稀有度抓出「突兀」异常
    miners: Dict[str, Any] = {}
    cluster_meta: Dict[Tuple[str, int], Dict[str, Any]] = {}
    if _HAS_DRAIN3:
        for (bkt, masked), info in mask_stats.items():
            miner = miners.get(bkt)
            if miner is None:
                miner = _make_drain3_miner()
                miners[bkt] = miner
            res = miner.add_log_message(masked)
            cid = res["cluster_id"]
            ckey = (bkt, cid)
            cm = cluster_meta.get(ckey)
            if cm is None:
                cluster_meta[ckey] = {
                    **info,
                    "template": res["template_mined"],
                }
            else:
                cm["count"] += info["count"]
                if info["pos"] < cm["pos"]:
                    cm["pos"] = info["pos"]
    else:
        for i, ((bkt, masked), info) in enumerate(mask_stats.items(), 1):
            cluster_meta[(bkt, i)] = {**info, "template": masked}

    for (_bkt, _cid), cm in cluster_meta.items():
        cnt = cm["count"]
        if cnt > 5 or total_lines < 50:
            continue
        samp = cm["sample"]
        if rules.benign_re is not None and rules.benign_re.search(samp):
            continue
        if rules.zero_re.search(samp):
            stripped = rules.zero_re.sub(" ", samp)
            if not _RARE_SIGNAL_RE.search(stripped) and cm["lvl"] not in ("ERROR", "FATAL"):
                continue
        rarity = -math.log10(max(cnt, 1) / max(total_lines, 1))
        if 0.015 > cm["pos"] or cm["pos"] > 0.985:
            rarity *= 0.45
        has_sig = bool(_RARE_SIGNAL_RE.search(samp))
        if not ((rarity >= 2.0 and has_sig) or (rarity >= 3.2 and cnt <= 2 and 0.02 <= cm["pos"] <= 0.98)):
            continue
        loc = (cm["rel"], cm["ln"])
        if loc in l1_locs:
            # 与 L1 重复的位置不画两行，直接给 L1 条目补充稀有度背书
            l1_locs[loc].score += min(10.0, rarity * 2.0)
            l1_locs[loc].reason += f" ｜ Drain3稀有度 {rarity:.2f} ({cnt}/{total_lines}行)"
            continue
        sev = "high" if (cm["lvl"] in ("ERROR", "FATAL") or "forced to stop" in samp.lower()) else "medium"
        score = (62.0 if sev == "high" else 38.0) + min(15.0, rarity * 2.5)
        anomalies.append(
            Anomaly(
                severity=sev,
                score=round(score, 1),
                layer=2,
                module=mod_name,
                sub_tag=cm["st"],
                rel_path=cm["rel"],
                line_no=cm["ln"],
                count=cnt,
                time_cst=cm["cst"],
                title=f"[突兀 ×{cnt}] {cm['msg'][:90]}",
                reason=f"Drain3 稀有模板 ({cnt}/{total_lines} 行，位于 {cm['pos']:.0%}，稀有度 {rarity:.2f})",
                sample=samp,
                template=cm["template"],
                is_pre_ntp=cm["pre"],
            )
        )

    return anomalies, file_errs, file_warns, sorted(sub_tags)


def _analyze_diag_summary(mod_name: str, fe: LogFile) -> List[Anomaly]:
    out: List[Anomaly] = []
    try:
        with open(fe.abs_path, "r", encoding="utf-8", errors="replace") as fh:
            kv: Dict[str, str] = {}
            for raw in fh:
                if "=" in raw:
                    k, v = raw.strip().split("=", 1)
                    kv[k.strip()] = v.strip()
        bundle = fe.rel_path.split("::")[0]
        reasons: List[str] = []
        if kv.get("trigger_reason"):
            reasons.append(f"trigger={kv['trigger_reason']}")
        resets = int(kv.get("usb_device_reset_lines", "0") or 0)
        carriers = int(kv.get("usb0_carrier_changes", "0") or 0)
        skipped = int(kv.get("budget_skipped_files", "0") or 0)
        if resets > 0:
            reasons.append(f"usb_device_reset_lines={resets}")
        if carriers > 0:
            reasons.append(f"usb0_carrier_changes={carriers}")
        if skipped > 0:
            reasons.append(f"budget_skipped_files={skipped}")
        if reasons:
            out.append(
                Anomaly(
                    severity="high" if (resets >= 10 or carriers >= 6 or "ping-failed" in kv.get("trigger_reason", "")) else "medium",
                    score=82.0 if resets >= 10 else 50.0,
                    layer=3,
                    module=mod_name,
                    sub_tag=os.path.basename(bundle),
                    rel_path=fe.rel_path,
                    line_no=1,
                    count=1,
                    time_cst="",
                    title=f"嵌套诊断包异常: {', '.join(reasons)}",
                    reason="自动解包分析嵌套 *diagnostics*.tar.gz 内的 SUMMARY.txt",
                    sample=" | ".join(f"{k}={v}" for k, v in list(kv.items())[:8]),
                )
            )
    except OSError:
        pass
    return out


def _analyze_snapshot(mod: ModuleGroup, rules: _Rules) -> List[Anomaly]:
    anomalies: List[Anomaly] = []
    by_ts: Dict[str, List[LogFile]] = {}
    for fe in mod.files:
        m = _RE_SNAP_TS.search(fe.rel_path)
        if m:
            by_ts.setdefault(m.group(1), []).append(fe)
    prev_pids: Dict[str, Set[str]] = {}
    reboots = 0
    first_reboot_ref: Tuple[str, str] = ("", "")

    for ts in sorted(by_ts.keys()):
        cur_pids: Dict[str, Set[str]] = {}
        for fe in by_ts[ts]:
            base = os.path.basename(fe.rel_path).lower()
            try:
                with open(fe.abs_path, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            if base == "system.txt":
                for line in text.splitlines():
                    parts = line.split()
                    if len(parts) >= 6 and parts[4].endswith("%"):
                        mount = parts[5]
                        if mount in rules.ignore_mounts or any(mount.startswith(im + "/") for im in rules.ignore_mounts):
                            continue
                        try:
                            pct = float(parts[4].rstrip("%"))
                        except ValueError:
                            continue
                        if pct >= rules.disk_full:
                            anomalies.append(
                                Anomaly(
                                    severity="high",
                                    score=68.0,
                                    layer=3,
                                    module=mod.name,
                                    sub_tag="disk",
                                    rel_path=fe.rel_path,
                                    line_no=1,
                                    count=1,
                                    time_cst=ts,
                                    title=f"可写分区磁盘占用过高: {mount} ({pct:.0f}%)",
                                    reason="snapshot/system.txt 检测到可写分区超过阈值（已排除 /root-ro 只读盘）",
                                    sample=line.strip(),
                                )
                            )
            elif base == "cpu.txt":
                for ln_i, line in enumerate(text.splitlines()[1:6], 2):
                    parts = line.split()
                    if len(parts) >= 11:
                        try:
                            cpu = float(parts[2])
                        except ValueError:
                            continue
                        if cpu >= rules.cpu_spike:
                            anomalies.append(
                                Anomaly(
                                    severity="medium",
                                    score=42.0,
                                    layer=3,
                                    module=mod.name,
                                    sub_tag="cpu",
                                    rel_path=fe.rel_path,
                                    line_no=ln_i,
                                    count=1,
                                    time_cst=ts,
                                    title=f"进程 CPU 尖峰: {' '.join(parts[10:12])} ({cpu:.1f}%)",
                                    reason="snapshot/cpu.txt 检测到单进程 CPU 占用 >= 80%",
                                    sample=line.strip()[:220],
                                )
                            )
            elif base not in ("mem.txt", "network.txt"):
                pids = set(re.findall(r"\b(\d{2,6})\b", "\n".join(text.splitlines()[3:20])))
                if pids:
                    cur_pids[base] = pids

        if prev_pids and cur_pids:
            changed = [k for k in cur_pids if k in prev_pids and cur_pids[k] != prev_pids[k]]
            if len(changed) >= rules.reboot_min_pids:
                reboots += 1
                if not first_reboot_ref[0]:
                    first_reboot_ref = (by_ts[ts][0].rel_path, ts)
            elif 1 <= len(changed) <= 2:
                anomalies.append(
                    Anomaly(
                        severity="critical",
                        score=94.0,
                        layer=3,
                        module=mod.name,
                        sub_tag="pid_restart",
                        rel_path=by_ts[ts][0].rel_path,
                        line_no=1,
                        count=1,
                        time_cst=ts,
                        title=f"疑似单进程崩溃重启: {', '.join(changed)}",
                        reason="其余进程稳定，仅 1~2 个进程 PID 发生跳变",
                        sample=f"snapshot {ts} changed={changed}",
                    )
                )
        if cur_pids:
            prev_pids = cur_pids

    if reboots >= 1:
        anomalies.append(
            Anomaly(
                severity="high" if reboots >= 2 else "medium",
                score=86.0 if reboots >= 3 else 58.0,
                layer=3,
                module=mod.name,
                sub_tag="reboot",
                rel_path=first_reboot_ref[0],
                line_no=1,
                count=reboots,
                time_cst=first_reboot_ref[1],
                title=f"检测到整机重启 {reboots} 次" + (" (重启风暴)" if reboots >= 3 else ""),
                reason="多个监控进程在同一 snapshot 切片内同步变更 PID",
                sample=f"共检测到 {reboots} 次全板重启（首次切片 {first_reboot_ref[1]}）",
            )
        )
    return anomalies


def _analyze_canfd_files(mod: ModuleGroup, rules: _Rules) -> List[Anomaly]:
    anomalies: List[Anomaly] = []
    for fe in mod.files:
        if fe.kind != "canfd" or not fe.abs_path or not os.path.isfile(fe.abs_path):
            continue
        prev_ep: Optional[float] = None
        prev_seq: Optional[int] = None
        err_cnt = 0
        first_err: Tuple[int, str, str] = (0, "", "")
        drop_cnt = 0
        first_drop: Tuple[int, float, str] = (0, 0.0, "")
        try:
            with open(fe.abs_path, "r", encoding="utf-8", errors="replace") as fh:
                for ln, raw in enumerate(fh, 1):
                    if "错误帧" in raw or "error" in raw.lower():
                        err_cnt += 1
                        if not first_err[0]:
                            first_err = (ln, raw.strip()[:220], "")
                        continue
                    m = _RE_CANFD.match(raw)
                    if not m:
                        continue
                    seq = int(m.group(1))
                    dt = datetime.datetime(
                        int(m.group(2)), int(m.group(3)), int(m.group(4)),
                        int(m.group(5)), int(m.group(6)), int(m.group(7)),
                        int(m.group(8)) * 1000,
                        tzinfo=datetime.timezone.utc,
                    )
                    ep = dt.timestamp()
                    if prev_ep is not None and ep - prev_ep > rules.canfd_gap:
                        drop_cnt += 1
                        if not first_drop[0]:
                            first_drop = (ln, ep - prev_ep, raw.strip()[:220])
                    prev_ep = ep
                    prev_seq = seq
        except OSError:
            continue
        if err_cnt:
            anomalies.append(
                Anomaly(
                    severity="high",
                    score=76.0,
                    layer=3,
                    module=mod.name,
                    sub_tag="canfd_err",
                    rel_path=fe.rel_path,
                    line_no=first_err[0],
                    count=err_cnt,
                    time_cst="",
                    title=f"CANFD 错误帧 ×{err_cnt}",
                    reason="sr75_can 原始帧流中出现错误帧",
                    sample=first_err[1],
                )
            )
        if drop_cnt:
            anomalies.append(
                Anomaly(
                    severity="medium",
                    score=48.0,
                    layer=3,
                    module=mod.name,
                    sub_tag="canfd_drop",
                    rel_path=fe.rel_path,
                    line_no=first_drop[0],
                    count=drop_cnt,
                    time_cst="",
                    title=f"CANFD 时间戳断流 ×{drop_cnt} (最大间隔 >{first_drop[1]:.1f}s)",
                    reason=f"CANFD 帧流相邻间隔超过 {rules.canfd_gap}s",
                    sample=first_drop[2],
                )
            )
    return anomalies


def analyze_source(
    meta: SourceMeta,
    modules: List[ModuleGroup],
    rules_path: Optional[str] = None,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> AnalysisResult:
    """执行精简高效的 3 层异常检测，输出唯一排序好的异常清单。"""
    t0 = time.monotonic()
    raw_rules = load_rules(rules_path)
    rules = _Rules(raw_rules)

    all_anomalies: List[Anomaly] = []
    sub_tags_by_mod: Dict[str, List[str]] = {}
    mod_by_name = {m.name: m for m in modules}

    regular_mods = [m for m in modules if m.name != "snapshot"]
    use_mp = meta.total_text_bytes >= 8 * 1024 * 1024 and len(regular_mods) >= 2

    if use_mp:
        ctx = mp.get_context("spawn")
        max_w = min(max(2, (os.cpu_count() or 4) // 2), 6, len(regular_mods))
        with ProcessPoolExecutor(max_workers=max_w, mp_context=ctx) as ex:
            futs = {
                ex.submit(_analyze_regular_module, m.name, m.files, raw_rules): m.name
                for m in regular_mods
            }
            done = 0
            total = len(futs)
            for fut in as_completed(futs):
                if cancel_event is not None and cancel_event.is_set():
                    break
                mname = futs[fut]
                done += 1
                if progress_cb:
                    progress_cb(f"分析 {mname}", done, total)
                try:
                    anoms, f_err, f_warn, tags = fut.result()
                except Exception:
                    continue
                _apply_mod_stats(mod_by_name[mname], anoms, f_err, f_warn)
                all_anomalies.extend(anoms)
                if tags:
                    sub_tags_by_mod[mname] = tags
    else:
        total = len(regular_mods)
        for idx, m in enumerate(regular_mods, 1):
            if cancel_event is not None and cancel_event.is_set():
                break
            if progress_cb:
                progress_cb(f"分析 {m.name}", idx, total)
            anoms, f_err, f_warn, tags = _analyze_regular_module(m.name, m.files, raw_rules)
            _apply_mod_stats(m, anoms, f_err, f_warn)
            all_anomalies.extend(anoms)
            if tags:
                sub_tags_by_mod[m.name] = tags

    # Layer 3: snapshot 与 CANFD 专项检查
    for m in modules:
        if m.name == "snapshot":
            snap_anoms = _analyze_snapshot(m, rules)
            m.anomaly_count += len(snap_anoms)
            all_anomalies.extend(snap_anoms)
        elif any(f.kind == "canfd" for f in m.files):
            can_anoms = _analyze_canfd_files(m, rules)
            m.anomaly_count += len(can_anoms)
            all_anomalies.extend(can_anoms)

    all_anomalies.sort(key=lambda a: (-_SEV_RANK.get(a.severity, 0), -a.score, a.module, a.rel_path, a.line_no))
    elapsed = time.monotonic() - t0
    return AnalysisResult(
        meta=meta,
        modules=modules,
        anomalies=all_anomalies,
        sub_tags_by_module=sub_tags_by_mod,
        elapsed_sec=elapsed,
    )


def _apply_mod_stats(
    mod: ModuleGroup,
    anoms: List[Anomaly],
    f_err: Dict[str, int],
    f_warn: Dict[str, int],
) -> None:
    for fe in mod.files:
        if fe.rel_path in f_err:
            fe.error_count = f_err[fe.rel_path]
        if fe.rel_path in f_warn:
            fe.warn_count = f_warn[fe.rel_path]
    mod.error_count = sum(fe.error_count for fe in mod.files)
    mod.warn_count = sum(fe.warn_count for fe in mod.files)
    mod.anomaly_count = len(anoms)
