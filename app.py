from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

_ROOT = os.path.dirname(os.path.abspath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from core.analyzer import analyze_source
from core.loader import CacheManager, DEFAULT_CACHE_DIR, DEFAULT_MAX_CACHE_BYTES, discover_source
from core.search import load_rules, search_source


def _make_cm(cache_dir: Optional[str], max_mb: Optional[int]) -> CacheManager:
    limit = int(max_mb) * 1024 * 1024 if max_mb is not None else DEFAULT_MAX_CACHE_BYTES
    return CacheManager(cache_dir=cache_dir or DEFAULT_CACHE_DIR, max_bytes=limit)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="uav_log_inspector", description="UAV 日志查错工具 2.0 (klogg 极简架构 + grep + Drain3)")
    p.add_argument("path", nargs="?", help="启动 GUI 时直接打开的日志目录或 .zip")
    p.add_argument("--analyze", metavar="PATH", help="命令行分析目录或 .zip")
    p.add_argument("--search", metavar="PATH", help="命令行检索目录或 .zip")
    p.add_argument("--query", default="", help="搜索关键词 / 正则 / -排除词")
    p.add_argument("--module", action="append", help="限定模块名")
    p.add_argument("--regex", action="store_true", help="按正则搜索")
    p.add_argument("--cache-info", action="store_true", help="查看缓存统计")
    p.add_argument("--clear-cache", action="store_true", help="清空本地缓存")
    p.add_argument("--cache-dir", metavar="DIR", help="自定义缓存目录")
    p.add_argument("--cache-max-mb", type=int, help="自定义缓存上限 MB (默认 1024)")
    args = p.parse_args(argv)
    cm = _make_cm(args.cache_dir, args.cache_max_mb)

    if args.cache_info:
        st = cm.get_stats()
        print(f"缓存目录: {st['cache_dir']}")
        print(f"当前占用: {st['used_bytes'] / 1048576:.2f} MB / {st['max_bytes'] / 1048576:.2f} MB ({st['entry_count']} 项)")
        return 0
    if args.clear_cache:
        freed = cm.clear_all()
        print(f"已释放 {freed / 1048576:.2f} MB")
        return 0
    if args.analyze:
        meta, mods = discover_source(args.analyze, cache_manager=cm)
        res = analyze_source(meta, mods)
        print(f"=== {meta.display_name} | 模块 {len(mods)} | 文本 {meta.text_files} | 耗时 {res.elapsed_sec:.2f}s | 异常 {len(res.anomalies)} 项 ===")
        for i, a in enumerate(res.anomalies[:25], 1):
            print(f"  {i:2d}. [{a.severity.upper()}/L{a.layer}] {a.module} {a.rel_path}:{a.line_no} (×{a.count}) - {a.title}")
        return 0
    if args.search:
        meta, mods = discover_source(args.search, cache_manager=cm)
        hits = search_source(
            meta, mods, args.query, regex=args.regex,
            scope_modules=set(args.module) if args.module else None,
            rules=load_rules(),
        )
        print(f"命中 {len(hits)} 条:")
        for h in hits[:200]:
            print(f"  [{h.module}] {h.rel_path}:{h.line_no} {h.text[:160]}")
        return 0

    from PyQt5.QtCore import Qt
    from PyQt5.QtWidgets import QApplication

    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    app = QApplication(sys.argv)
    app.setApplicationName("UAV Log Inspector 2.0")
    from ui.main_window import MainWindow

    win = MainWindow(initial_path=args.path, cache_manager=cm)
    win.show()
    return int(app.exec_())


if __name__ == "__main__":
    sys.exit(main())
