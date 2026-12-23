"""UAV 日志查错 2.0 主窗口（参照 klogg 极简上下分栏 + lnav 快捷错行导航，零多余杂功能）。"""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set

from PyQt5.QtCore import QObject, QRect, QThread, QTimer, Qt, pyqtSignal
from PyQt5.QtGui import QBrush, QCloseEvent, QDragEnterEvent, QDropEvent, QFont, QFontMetrics, QKeySequence, QWheelEvent
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QShortcut,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QStatusBar,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QToolButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.analyzer import analyze_source
from core.loader import (
    DEFAULT_CACHE_DIR,
    DEFAULT_MAX_CACHE_BYTES,
    AnalysisResult,
    Anomaly,
    CacheManager,
    IndexPool,
    LogFile,
    ModuleGroup,
    SearchHit,
    SourceMeta,
    discover_source,
)
from core.search import load_rules, search_source

from .log_view import LogView
from .theme import build_qss, get_palette, severity_colors


PREFS_PATH = os.path.expanduser("~/.config/uav_log_inspector/v2_prefs.json")


def _fmt_size(n: int) -> str:
    if n <= 0:
        return "0 B"
    val = float(n)
    for u in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or u == "GB":
            return f"{int(val)} B" if u == "B" else f"{val:.1f} {u}"
        val /= 1024.0
    return f"{val:.1f} GB"


class _ZoomDetailEdit(QTextEdit):
    def __init__(self, on_zoom: Callable[[int], None], parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._on_zoom = on_zoom

    def wheelEvent(self, event: QWheelEvent) -> None:
        if event.modifiers() & Qt.ControlModifier:
            self._on_zoom(1 if event.angleDelta().y() > 0 else -1)
            event.accept()
            return
        super().wheelEvent(event)


class _TaskWorker(QObject):
    progress = pyqtSignal(str, int, int)
    done = pyqtSignal(int, object)
    failed = pyqtSignal(int, str)

    def __init__(self, gen: int, fn: Callable[[Callable[[str, int, int], None], threading.Event], Any], cancel: threading.Event) -> None:
        super().__init__()
        self._gen = gen
        self._fn = fn
        self._cancel = cancel

    def run(self) -> None:
        try:
            res = self._fn(lambda s, d, t: self.progress.emit(s, d, t), self._cancel)
            if not self._cancel.is_set():
                self.done.emit(self._gen, res)
        except Exception as exc:
            if not self._cancel.is_set():
                self.failed.emit(self._gen, str(exc))


class MainWindow(QMainWindow):
    error_occurred = pyqtSignal(str)
    ROLE_DATA = Qt.UserRole + 1

    def __init__(
        self,
        initial_path: Optional[str] = None,
        cache_dir: Optional[str] = None,
        cache_max_bytes: int = DEFAULT_MAX_CACHE_BYTES,
        cache_manager: Optional[CacheManager] = None,
        prefs_path: Optional[str] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("UAV 日志查错工具 2.0")
        self.setAcceptDrops(True)

        self._prefs_path = prefs_path or PREFS_PATH
        self._prefs = self._load_prefs()
        self._theme = str(self._prefs.get("theme", "light"))
        self._detail_pt = max(9, min(24, int(self._prefs.get("detail_font_pt", 13))))

        self._cm = cache_manager or CacheManager(cache_dir=cache_dir or DEFAULT_CACHE_DIR, max_bytes=cache_max_bytes)
        self._pool = IndexPool()
        self._rules = load_rules()

        self._meta: Optional[SourceMeta] = None
        self._modules: List[ModuleGroup] = []
        self._file_map: Dict[str, LogFile] = {}
        self._result: Optional[AnalysisResult] = None
        self._filtered_anoms: List[Anomaly] = []
        self._search_hits: List[SearchHit] = []
        self._anom_cursor = -1

        self._gen = 0
        self._thread: Optional[QThread] = None
        self._worker: Optional[_TaskWorker] = None
        self._cancel: Optional[threading.Event] = None

        self._init_geometry()
        self._build_ui()
        self._apply_theme(self._theme)
        self._refresh_cache_pill()
        self._rebuild_recent_menu()

        QShortcut(QKeySequence("Ctrl+F"), self, activated=lambda: (self._search_edit.setFocus(), self._search_edit.selectAll()))
        QShortcut(QKeySequence("Ctrl+G"), self, activated=self._log_view.prompt_goto)
        QShortcut(QKeySequence("F8"), self, activated=lambda: self._step_anomaly(1))
        QShortcut(QKeySequence("Shift+F8"), self, activated=lambda: self._step_anomaly(-1))

        if initial_path and os.path.exists(initial_path):
            QTimer.singleShot(0, lambda p=initial_path: self.load_source(p))

    def _init_geometry(self) -> None:
        scr = QApplication.primaryScreen()
        avail = scr.availableGeometry() if scr is not None else QRect(0, 0, 1280, 800)
        w = min(avail.width(), min(1320, max(900, int(avail.width() * 0.92))))
        h = min(avail.height(), min(840, max(600, int(avail.height() * 0.90))))
        self._init_w, self._init_h = w, h
        self.resize(w, h)
        self.move(avail.x() + max(0, (avail.width() - w) // 2), avail.y() + max(0, (avail.height() - h) // 2))

    # --- Prefs ---
    def _load_prefs(self) -> Dict[str, Any]:
        if os.path.isfile(self._prefs_path):
            try:
                with open(self._prefs_path, "r", encoding="utf-8") as fh:
                    d = json.load(fh)
                if isinstance(d, dict):
                    return d
            except Exception:
                pass
        return {"theme": "light", "detail_font_pt": 13, "recent": []}

    def _save_prefs(self) -> None:
        try:
            os.makedirs(os.path.dirname(self._prefs_path), exist_ok=True)
            with open(self._prefs_path + ".tmp", "w", encoding="utf-8") as fh:
                json.dump(self._prefs, fh, ensure_ascii=False, indent=2)
            os.replace(self._prefs_path + ".tmp", self._prefs_path)
        except Exception:
            pass

    def _record_recent(self, path: str) -> None:
        rec = [p for p in (self._prefs.get("recent") or []) if p != path and os.path.exists(p)]
        rec.insert(0, path)
        self._prefs["recent"] = rec[:10]
        self._save_prefs()
        self._rebuild_recent_menu()

    def _rebuild_recent_menu(self) -> None:
        self._recent_menu.clear()
        rec = [p for p in (self._prefs.get("recent") or []) if os.path.exists(p)]
        if not rec:
            act = self._recent_menu.addAction("（暂无记录）")
            act.setEnabled(False)
            return
        for p in rec:
            self._recent_menu.addAction(os.path.basename(p) or p, lambda _c=False, path=p: self.load_source(path))

    # --- Build UI (klogg 2+1 Minimal Layout) ---
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # 单行极简顶部工具栏
        top = QFrame()
        top.setObjectName("topBar")
        tl = QHBoxLayout(top)
        tl.setContentsMargins(8, 5, 8, 5)
        tl.setSpacing(5)

        btn_dir = QPushButton("打开目录")
        btn_dir.clicked.connect(self._pick_dir)
        tl.addWidget(btn_dir)

        btn_zip = QPushButton("打开.zip")
        btn_zip.clicked.connect(self._pick_zip)
        tl.addWidget(btn_zip)

        self._recent_btn = QToolButton()
        self._recent_btn.setText("最近")
        self._recent_btn.setPopupMode(QToolButton.InstantPopup)
        self._recent_menu = QMenu(self._recent_btn)
        self._recent_btn.setMenu(self._recent_menu)
        tl.addWidget(self._recent_btn)

        # 唯一统一搜索框
        self._search_edit = QLineEdit()
        self._search_edit.setPlaceholderText("统一搜索：关键词 / 正则 / -排除词 (Ctrl+F)...")
        self._search_edit.setMinimumWidth(140)
        self._search_edit.setClearButtonEnabled(True)
        self._search_edit.returnPressed.connect(lambda: self.run_search())
        tl.addWidget(self._search_edit, 1)

        self._scope_combo = QComboBox()
        self._scope_combo.addItem("全部模块", "all")
        self._scope_combo.addItem("勾选模块", "checked")
        self._scope_combo.addItem("当前文件", "current")
        tl.addWidget(self._scope_combo)

        self._regex_chk = QCheckBox("正则")
        tl.addWidget(self._regex_chk)

        self._noise_chk = QCheckBox("去噪")
        self._noise_chk.setChecked(True)
        self._noise_chk.setToolTip("自动过滤 err=0%、error=none、faultbits: 0x0 及常见无害刷屏")
        tl.addWidget(self._noise_chk)

        self._search_btn = QPushButton("查找")
        self._search_btn.setObjectName("searchBtn")
        self._search_btn.clicked.connect(lambda: self.run_search())
        tl.addWidget(self._search_btn)

        self._analyze_btn = QPushButton("检错")
        self._analyze_btn.setObjectName("primaryBtn")
        self._analyze_btn.clicked.connect(self.run_analyze)
        tl.addWidget(self._analyze_btn)

        self._theme_btn = QPushButton("深色")
        self._theme_btn.clicked.connect(self.toggle_theme)
        tl.addWidget(self._theme_btn)

        self._cache_lbl = QLabel("缓存: 0 B / 1.0 GB")
        self._cache_lbl.setObjectName("cachePill")
        tl.addWidget(self._cache_lbl)

        btn_clr = QPushButton("清理")
        btn_clr.clicked.connect(self.clear_cache)
        tl.addWidget(btn_clr)
        root.addWidget(top)

        # 中央切换：欢迎页 <-> klogg 工作区
        self._stack = QStackedWidget()
        self._stack.addWidget(self._build_welcome())
        self._stack.addWidget(self._build_workspace())
        root.addWidget(self._stack, 1)

        # 底部状态栏
        sb = QStatusBar()
        self.setStatusBar(sb)
        self._status_lbl = QLabel("就绪 — 直接拖入日志目录或 .zip 压缩包即可自动检错")
        self._status_lbl.setMinimumWidth(0)
        self._status_lbl.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        sb.addWidget(self._status_lbl, 1)

        self._prog = QProgressBar()
        self._prog.setMaximumWidth(180)
        self._prog.setVisible(False)
        sb.addPermanentWidget(self._prog)

        self._cancel_btn = QPushButton("取消")
        self._cancel_btn.setVisible(False)
        self._cancel_btn.clicked.connect(self._cancel_task)
        sb.addPermanentWidget(self._cancel_btn)

        self._toggle_sidebar_btn = QPushButton("隐藏模块")
        self._toggle_sidebar_btn.setCheckable(True)
        self._toggle_sidebar_btn.setChecked(True)
        self._toggle_sidebar_btn.toggled.connect(self._on_toggle_sidebar)
        sb.addPermanentWidget(self._toggle_sidebar_btn)

    def _build_welcome(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setAlignment(Qt.AlignCenter)
        card = QFrame()
        card.setObjectName("dropCard")
        card.setMinimumSize(460, 240)
        card.setMaximumWidth(640)
        cl = QVBoxLayout(card)
        cl.setContentsMargins(32, 28, 32, 28)
        cl.setSpacing(14)
        cl.setAlignment(Qt.AlignCenter)

        title = QLabel("拖入 UAV 日志文件夹或 .zip 压缩包")
        title.setAlignment(Qt.AlignCenter)
        title.setStyleSheet("font-size: 20px; font-weight: 700;")
        cl.addWidget(title)

        desc = QLabel(
            "极简 2.0 架构：复用 GNU grep + Drain3 开源内核，拖入后自动检出异常\n"
            "自动识别 app_brain / app_planner / app_fpv / 环视 / sr75_can 等动态模块，严格 1 GiB LRU 缓存"
        )
        desc.setAlignment(Qt.AlignCenter)
        desc.setWordWrap(True)
        cl.addWidget(desc)

        row = QHBoxLayout()
        row.setSpacing(12)
        b1 = QPushButton("选择文件夹...")
        b1.setObjectName("primaryBtn")
        b1.clicked.connect(self._pick_dir)
        b2 = QPushButton("选择 .zip 压缩包...")
        b2.clicked.connect(self._pick_zip)
        row.addWidget(b1)
        row.addWidget(b2)
        cl.addLayout(row)
        lay.addWidget(card)
        return page

    def _build_workspace(self) -> QWidget:
        ws = QWidget()
        wl = QVBoxLayout(ws)
        wl.setContentsMargins(4, 4, 4, 4)
        wl.setSpacing(0)

        self._h_split = QSplitter(Qt.Horizontal)

        # 左侧：精简模块清单（带勾选与报错角标）
        self._sidebar = QWidget()
        self._sidebar.setMinimumWidth(160)
        sl = QVBoxLayout(self._sidebar)
        sl.setContentsMargins(2, 2, 2, 2)
        sl.setSpacing(4)

        self._tree_filter = QLineEdit()
        self._tree_filter.setPlaceholderText("筛选模块/文件...")
        self._tree_filter.setMinimumWidth(80)
        self._tree_filter.setClearButtonEnabled(True)
        self._tree_filter.textChanged.connect(self._populate_tree)
        sl.addWidget(self._tree_filter)

        self._tree = QTreeWidget()
        self._tree.setHeaderLabels(["模块 / 文件", "报错"])
        self._tree.setUniformRowHeights(True)
        self._tree.setAlternatingRowColors(True)
        th = self._tree.header()
        th.setSectionResizeMode(0, QHeaderView.Stretch)
        th.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self._tree.itemClicked.connect(self._on_tree_clicked)
        sl.addWidget(self._tree, 1)
        self._h_split.addWidget(self._sidebar)

        # 右侧：klogg 上下分栏（上：原始日志上下文；下：唯一结果区 + 醒目大字详析条）
        self._v_split = QSplitter(Qt.Vertical)

        self._log_view = LogView()
        self._log_view.prev_anomaly_clicked.connect(lambda: self._step_anomaly(-1))
        self._log_view.next_anomaly_clicked.connect(lambda: self._step_anomaly(1))
        self._log_view.line_selected.connect(self._on_log_line_selected)
        self._v_split.addWidget(self._log_view)

        bottom = QWidget()
        bl = QVBoxLayout(bottom)
        bl.setContentsMargins(0, 2, 0, 0)
        bl.setSpacing(4)

        # 唯一结果切换条
        rbar = QHBoxLayout()
        rbar.setSpacing(5)
        self._mode_anom_btn = QPushButton("异常列表 (0)")
        self._mode_anom_btn.setObjectName("segBtn")
        self._mode_anom_btn.setCheckable(True)
        self._mode_anom_btn.setChecked(True)
        self._mode_anom_btn.clicked.connect(lambda: self._switch_result_mode(0))
        rbar.addWidget(self._mode_anom_btn)

        self._mode_search_btn = QPushButton("查找结果 (0)")
        self._mode_search_btn.setObjectName("segBtn")
        self._mode_search_btn.setCheckable(True)
        self._mode_search_btn.clicked.connect(lambda: self._switch_result_mode(1))
        rbar.addWidget(self._mode_search_btn)

        self._mod_filter = QComboBox()
        self._mod_filter.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self._mod_filter.setMinimumContentsLength(6)
        self._mod_filter.addItem("全部模块", "")
        self._mod_filter.currentIndexChanged.connect(self._on_mod_filter_changed)
        rbar.addWidget(self._mod_filter)

        self._tag_filter = QComboBox()
        self._tag_filter.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self._tag_filter.setMinimumContentsLength(6)
        self._tag_filter.addItem("全部子模块", "")
        self._tag_filter.currentIndexChanged.connect(lambda _i: self._refresh_result_table())
        rbar.addWidget(self._tag_filter)

        self._res_filter = QLineEdit()
        self._res_filter.setPlaceholderText("二次过滤...")
        self._res_filter.setMinimumWidth(80)
        self._res_filter.setClearButtonEnabled(True)
        self._res_filter.textChanged.connect(lambda _t: self._refresh_result_table())
        rbar.addWidget(self._res_filter, 1)
        bl.addLayout(rbar)

        self._res_split = QSplitter(Qt.Vertical)
        self._res_table = QTableWidget(0, 4)
        self._res_table.setAlternatingRowColors(True)
        self._res_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self._res_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self._res_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self._res_table.verticalHeader().setVisible(False)
        rh = self._res_table.horizontalHeader()
        rh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        rh.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        rh.setSectionResizeMode(2, QHeaderView.Interactive)
        self._res_table.setColumnWidth(2, 230)
        rh.setSectionResizeMode(3, QHeaderView.Stretch)
        self._res_table.itemSelectionChanged.connect(self._on_res_selected)
        self._res_table.itemDoubleClicked.connect(lambda _it: self._on_res_selected())
        self._res_split.addWidget(self._res_table)

        # 底部醒目大字详析条（默认 13pt + A-/A+ + Ctrl+滚轮）
        detail_wrap = QWidget()
        dl = QVBoxLayout(detail_wrap)
        dl.setContentsMargins(0, 2, 0, 0)
        dl.setSpacing(2)

        dh = QHBoxLayout()
        dh.setSpacing(5)
        self._detail_hdr = QLabel("异常/结果详情（点击上方任一条目即刻定位原文）")
        self._detail_hdr.setMinimumWidth(0)
        self._detail_hdr.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self._detail_hdr.setStyleSheet("font-weight: 700;")
        dh.addWidget(self._detail_hdr, 1)

        btn_dec = QPushButton("A-")
        btn_dec.setFixedWidth(28)
        btn_dec.clicked.connect(lambda: self.zoom_detail_font(-1))
        dh.addWidget(btn_dec)

        self._detail_pt_lbl = QLabel(f"{self._detail_pt}pt")
        self._detail_pt_lbl.setStyleSheet("font-size: 11px;")
        dh.addWidget(self._detail_pt_lbl)

        btn_inc = QPushButton("A+")
        btn_inc.setFixedWidth(28)
        btn_inc.clicked.connect(lambda: self.zoom_detail_font(1))
        dh.addWidget(btn_inc)
        dl.addLayout(dh)

        self._detail_text = _ZoomDetailEdit(self.zoom_detail_font)
        self._detail_text.setReadOnly(True)
        self._detail_text.setMinimumHeight(60)
        self._detail_text.setPlaceholderText("此处大字显示所选异常的判断原因、模板稀有度、所属模块与完整日志原文（Ctrl + 滚轮缩放）...")
        dl.addWidget(self._detail_text, 1)
        self._res_split.addWidget(detail_wrap)
        self._res_split.setSizes([200, 110])
        bl.addWidget(self._res_split, 1)

        self._v_split.addWidget(bottom)
        self._v_split.setSizes([max(260, int(self._init_h * 0.48)), max(220, int(self._init_h * 0.44))])
        self._h_split.addWidget(self._v_split)
        self._h_split.setStretchFactor(0, 0)
        self._h_split.setStretchFactor(1, 1)
        self._h_split.setSizes([max(185, int(self._init_w * 0.19)), max(620, int(self._init_w * 0.81))])
        wl.addWidget(self._h_split, 1)

        self._apply_detail_font(self._detail_pt)
        self._switch_result_mode(0)
        return ws

    # --- Theme & Detail Font ---
    def _apply_theme(self, theme: str) -> None:
        self._theme = "dark" if theme == "dark" else "light"
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(build_qss(self._theme))
        self._theme_btn.setText("浅色" if self._theme == "dark" else "深色")
        self._log_view.set_theme(self._theme)
        self._refresh_result_table()
        self._prefs["theme"] = self._theme
        self._save_prefs()

    def toggle_theme(self) -> str:
        nxt = "dark" if self._theme == "light" else "light"
        self._apply_theme(nxt)
        return nxt

    def _apply_detail_font(self, pt: int) -> int:
        clamped = max(9, min(24, int(pt)))
        self._detail_pt = clamped
        f = QFont(self._detail_text.font())
        f.setPointSize(clamped)
        self._detail_text.setFont(f)
        self._detail_text.setStyleSheet(f"font-size: {clamped}pt;")
        self._detail_pt_lbl.setText(f"{clamped}pt")
        return clamped

    def zoom_detail_font(self, delta: int) -> int:
        pt = self._apply_detail_font(self._detail_pt + int(delta))
        self._prefs["detail_font_pt"] = pt
        self._save_prefs()
        return pt

    # --- Cache ---
    def _refresh_cache_pill(self) -> None:
        try:
            st = self._cm.get_stats()
            self._cache_lbl.setText(f"缓存: {_fmt_size(st['used_bytes'])} / {_fmt_size(st['max_bytes'])}")
            self._cache_lbl.setToolTip(f"缓存目录: {st['cache_dir']}\n条目数: {st['entry_count']}")
        except Exception:
            self._cache_lbl.setText("缓存: -")

    def clear_cache(self) -> None:
        if self.is_busy():
            return
        freed = self._cm.clear_all()
        self._pool.clear()
        self._refresh_cache_pill()
        self._status_lbl.setText(f"已清理缓存，释放 {_fmt_size(freed)}")

    # --- Drag & Drop / Pickers ---
    def _drop_path(self, event) -> Optional[str]:
        mime = event.mimeData()
        if mime and mime.hasUrls():
            for u in mime.urls():
                lp = u.toLocalFile()
                if lp and (os.path.isdir(lp) or lp.lower().endswith(".zip")):
                    return lp
        return None

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        event.acceptProposedAction() if self._drop_path(event) else event.ignore()

    def dragMoveEvent(self, event) -> None:
        event.acceptProposedAction() if self._drop_path(event) else event.ignore()

    def dropEvent(self, event: QDropEvent) -> None:
        p = self._drop_path(event)
        if p:
            event.acceptProposedAction()
            self.load_source(p)
        else:
            event.ignore()

    def _pick_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "选择 UAV 日志目录")
        if d:
            self.load_source(d)

    def _pick_zip(self) -> None:
        f, _ = QFileDialog.getOpenFileName(self, "选择 UAV 日志压缩包", "", "Zip 压缩包 (*.zip)")
        if f:
            self.load_source(f)

    # --- Background Worker ---
    def is_busy(self) -> bool:
        try:
            return self._thread is not None and self._thread.isRunning()
        except RuntimeError:
            return False

    def wait_for_idle(self, timeout_ms: int = 30000) -> bool:
        end = time.monotonic() + timeout_ms / 1000.0
        app = QApplication.instance()
        while self.is_busy() and time.monotonic() < end:
            if app:
                app.processEvents()
            time.sleep(0.02)
        if app:
            app.processEvents()
        return not self.is_busy()

    def _cancel_task(self) -> None:
        if self._cancel:
            self._cancel.set()
        if self._thread:
            try:
                if self._thread.isRunning():
                    self._thread.quit()
                    self._thread.wait(1500)
            except RuntimeError:
                pass
        self._thread = None
        self._worker = None
        self._cancel = None
        self._prog.setVisible(False)
        self._cancel_btn.setVisible(False)

    def _run_bg(
        self,
        label: str,
        fn: Callable[[Callable[[str, int, int], None], threading.Event], Any],
        on_done: Callable[[Any], None],
    ) -> None:
        self._cancel_task()
        self._gen += 1
        gen = self._gen
        cancel = threading.Event()
        worker = _TaskWorker(gen, fn, cancel)
        thread = QThread(self)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.progress.connect(self._on_prog)

        def _finish(g: int, res: Any) -> None:
            if g != self._gen:
                return
            self._thread = None
            self._worker = None
            self._cancel = None
            self._prog.setVisible(False)
            self._cancel_btn.setVisible(False)
            on_done(res)

        def _fail(g: int, err: str) -> None:
            if g != self._gen:
                return
            self._thread = None
            self._worker = None
            self._cancel = None
            self._prog.setVisible(False)
            self._cancel_btn.setVisible(False)
            self._status_lbl.setText(f"失败: {err}")
            self.error_occurred.emit(err)
            if os.environ.get("QT_QPA_PLATFORM") != "offscreen":
                QMessageBox.warning(self, "执行失败", err)

        worker.done.connect(_finish)
        worker.failed.connect(_fail)
        worker.done.connect(thread.quit)
        worker.failed.connect(thread.quit)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        self._thread = thread
        self._worker = worker
        self._cancel = cancel
        self._prog.setRange(0, 0)
        self._prog.setVisible(True)
        self._cancel_btn.setVisible(True)
        self._status_lbl.setText(label)
        thread.start()

    def _on_prog(self, stage: str, done: int, total: int) -> None:
        if total > 0:
            self._prog.setRange(0, total)
            self._prog.setValue(min(done, total))
            self._status_lbl.setText(f"{stage} ({done}/{total})")
        else:
            self._status_lbl.setText(stage)

    # --- Core Workflows ---
    def load_source(self, path: str, auto_analyze: bool = True) -> None:
        abs_p = os.path.abspath(os.path.expanduser(path))
        if not os.path.exists(abs_p):
            return

        def task(prog, cancel):
            return discover_source(abs_p, cache_manager=self._cm, progress_cb=prog, cancel_event=cancel)

        def done(res) -> None:
            meta, modules = res
            self._meta = meta
            self._modules = modules
            self._file_map = {f.rel_path: f for m in modules for f in m.files}
            self._result = None
            self._search_hits = []
            self._anom_cursor = -1
            self._pool.clear()
            self._stack.setCurrentIndex(1)
            self._populate_tree()
            self._rebuild_mod_combo()
            self._refresh_cache_pill()
            self._record_recent(meta.source_path)
            self.setWindowTitle(f"{meta.display_name} — UAV 日志查错工具 2.0")
            # 打开首个文本文件
            for m in modules:
                for f in m.files:
                    if f.kind in ("text", "nested_diag", "canfd") and f.size_bytes > 0:
                        self._log_view.open_file(f, self._pool, 1)
                        break
                else:
                    continue
                break
            self._status_lbl.setText(f"已加载 {meta.display_name} | 模块 {len(modules)} | 文本 {meta.text_files} ({_fmt_size(meta.total_text_bytes)})")
            if auto_analyze and meta.text_files > 0:
                self.run_analyze()

        self._run_bg(f"扫描/解压: {os.path.basename(abs_p)}...", task, done)

    def run_analyze(self) -> None:
        if self._meta is None or not self._modules:
            return
        meta, mods = self._meta, self._modules

        def task(prog, cancel):
            return analyze_source(meta, mods, progress_cb=prog, cancel_event=cancel)

        def done(res: AnalysisResult) -> None:
            self._result = res
            self._modules = res.modules
            amap: Dict[str, Dict[int, str]] = {}
            rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
            for a in res.anomalies:
                if a.rel_path and a.line_no > 0:
                    fm = amap.setdefault(a.rel_path, {})
                    if rank.get(a.severity, 0) > rank.get(fm.get(a.line_no, ""), 0):
                        fm[a.line_no] = a.severity
            self._log_view.set_anomaly_map(amap)
            self._populate_tree()
            self._rebuild_mod_combo()
            self._rebuild_tag_combo()
            self._mode_anom_btn.setText(f"异常列表 ({len(res.anomalies)})")
            self._switch_result_mode(0)
            crit = sum(1 for a in res.anomalies if a.severity == "critical")
            high = sum(1 for a in res.anomalies if a.severity == "high")
            self._status_lbl.setText(
                f"检错完成 ({res.elapsed_sec:.2f}s) | 异常 {len(res.anomalies)} 项 (严重 {crit} / 高危 {high})"
            )
            if res.anomalies:
                self._anom_cursor = 0
                self._res_table.selectRow(0)
                self._jump_anomaly(res.anomalies[0])

        self._run_bg("正在检错（规则 + Drain3 稀有模板 + 结构检测）...", task, done)

    def run_search(self, query: Optional[str] = None) -> None:
        if self._meta is None or not self._modules:
            return
        q = (self._search_edit.text() if query is None else query).strip()
        if not q:
            return
        scope = self._scope_combo.currentData()
        scope_mods: Optional[Set[str]] = None
        scope_file: Optional[str] = None
        if scope == "checked":
            scope_mods = self._checked_modules()
        elif scope == "current" and self._log_view.current_file() is not None:
            scope_file = self._log_view.current_file().rel_path
        is_rx = self._regex_chk.isChecked()
        no_noise = self._noise_chk.isChecked()
        meta, mods, rules = self._meta, self._modules, self._rules

        def task(_prog, cancel):
            return search_source(
                meta, mods, q, regex=is_rx, suppress_noise=no_noise,
                scope_modules=scope_mods, scope_file=scope_file,
                rules=rules, cancel_event=cancel,
            )

        def done(hits: List[SearchHit]) -> None:
            self._search_hits = hits
            self._mode_search_btn.setText(f"查找结果 ({len(hits)})")
            self._switch_result_mode(1)
            self._status_lbl.setText(f"查找完成: 命中 {len(hits)} 条")
            if hits:
                self._res_table.selectRow(0)

        self._run_bg(f"正在检索: {q}...", task, done)

    # --- Sidebar Tree ---
    def _populate_tree(self) -> None:
        filt = self._tree_filter.text().strip().lower()
        self._tree.clear()
        p = get_palette(self._theme)
        for mod in self._modules:
            matched_files = [
                f for f in mod.files
                if not filt or filt in mod.name.lower() or filt in f.rel_path.lower()
            ]
            if not matched_files:
                continue
            badge = f"{mod.anomaly_count}" if mod.anomaly_count else ""
            mitem = QTreeWidgetItem([mod.name, badge])
            mitem.setCheckState(0, Qt.Checked)
            mitem.setData(0, self.ROLE_DATA, mod)
            if mod.anomaly_count:
                mitem.setForeground(1, QBrush(severity_colors("high", self._theme)["fg"]))
            elif mod.priority:
                mitem.setForeground(0, QBrush(severity_colors("info", self._theme)["fg"]))
            for fe in matched_files:
                fbadge = str(fe.error_count) if fe.error_count else ("bin" if fe.kind == "binary" else ("0B" if fe.kind == "zero" else ""))
                fi = QTreeWidgetItem([os.path.basename(fe.rel_path), fbadge])
                fi.setData(0, self.ROLE_DATA, fe)
                fi.setToolTip(0, fe.rel_path)
                if fe.kind in ("binary", "zero"):
                    fi.setForeground(0, QBrush(severity_colors("low", self._theme)["fg"]))
                mitem.addChild(fi)
            self._tree.addTopLevelItem(mitem)
            if mod.anomaly_count > 0 or (filt and matched_files):
                mitem.setExpanded(True)

    def _checked_modules(self) -> Set[str]:
        out: Set[str] = set()
        for i in range(self._tree.topLevelItemCount()):
            it = self._tree.topLevelItem(i)
            if it.checkState(0) == Qt.Checked:
                data = it.data(0, self.ROLE_DATA)
                if isinstance(data, ModuleGroup):
                    out.add(data.name)
        return out

    def _on_tree_clicked(self, item: QTreeWidgetItem, _col: int) -> None:
        data = item.data(0, self.ROLE_DATA)
        if isinstance(data, LogFile) and data.kind in ("text", "nested_diag", "canfd") and data.abs_path:
            self._log_view.open_file(data, self._pool, 1)

    def _on_toggle_sidebar(self, vis: bool) -> None:
        self._sidebar.setVisible(vis)
        self._toggle_sidebar_btn.setText("隐藏模块" if vis else "显示模块")

    # --- Unified Results Panel ---
    def _rebuild_mod_combo(self) -> None:
        cur = self._mod_filter.currentData() or ""
        self._mod_filter.blockSignals(True)
        self._mod_filter.clear()
        self._mod_filter.addItem("全部模块", "")
        for m in self._modules:
            if m.anomaly_count or any(f.kind in ("text", "canfd", "nested_diag") for f in m.files):
                lbl = f"{m.name} ({m.anomaly_count})" if m.anomaly_count else m.name
                self._mod_filter.addItem(lbl, m.name)
        idx = self._mod_filter.findData(cur)
        self._mod_filter.setCurrentIndex(idx if idx >= 0 else 0)
        self._mod_filter.blockSignals(False)

    def _on_mod_filter_changed(self, _idx: int) -> None:
        self._rebuild_tag_combo()
        self._refresh_result_table()

    def _rebuild_tag_combo(self) -> None:
        sel_mod = self._mod_filter.currentData() or ""
        self._tag_filter.blockSignals(True)
        self._tag_filter.clear()
        self._tag_filter.addItem("全部子模块", "")
        if self._result is not None:
            tags: Set[str] = set()
            for mn, tlist in self._result.sub_tags_by_module.items():
                if not sel_mod or mn == sel_mod:
                    tags.update(tlist)
            for t in sorted(tags):
                self._tag_filter.addItem(f"[{t}]", t)
        self._tag_filter.blockSignals(False)

    def _switch_result_mode(self, mode: int) -> None:
        self._res_mode = mode
        self._mode_anom_btn.setChecked(mode == 0)
        self._mode_search_btn.setChecked(mode == 1)
        self._tag_filter.setVisible(mode == 0)
        headers = ["严重度", "模块", "文件:行号", "核心内容"] if mode == 0 else ["模块", "文件:行号", "级别", "匹配内容"]
        self._res_table.setHorizontalHeaderLabels(headers)
        self._refresh_result_table()

    def _refresh_result_table(self) -> None:
        mod_f = self._mod_filter.currentData() or ""
        tag_f = self._tag_filter.currentData() or ""
        txt_f = self._res_filter.text().strip().lower()
        fm = QFontMetrics(self._res_table.font())
        self._res_table.verticalHeader().setDefaultSectionSize(max(22, fm.height() + 6))
        self._res_table.setRowCount(0)

        if self._res_mode == 0:
            anoms = self._result.anomalies if self._result is not None else []
            shown = [
                a for a in anoms
                if (not mod_f or a.module == mod_f)
                and (not tag_f or a.sub_tag == tag_f)
                and (not txt_f or txt_f in a.title.lower() or txt_f in a.sample.lower() or txt_f in a.rel_path.lower())
            ]
            self._filtered_anoms = shown
            self._res_table.setRowCount(len(shown))
            for r, a in enumerate(shown):
                c = severity_colors(a.severity, self._theme)
                s_item = QTableWidgetItem(f"{a.severity.upper()}" + (f" ×{a.count}" if a.count > 1 else ""))
                s_item.setForeground(QBrush(c["fg"]))
                s_item.setBackground(QBrush(c["bg"]))
                s_item.setData(self.ROLE_DATA, a)
                loc = f"{a.rel_path}:{a.line_no}" if a.line_no > 0 else a.rel_path
                self._res_table.setItem(r, 0, s_item)
                self._res_table.setItem(r, 1, QTableWidgetItem(a.module))
                self._res_table.setItem(r, 2, QTableWidgetItem(loc))
                self._res_table.setItem(r, 3, QTableWidgetItem(a.title))
        else:
            shown_h = [
                h for h in self._search_hits
                if (not mod_f or h.module == mod_f)
                and (not txt_f or txt_f in h.text.lower() or txt_f in h.rel_path.lower())
            ]
            self._res_table.setRowCount(len(shown_h))
            for r, h in enumerate(shown_h):
                m_item = QTableWidgetItem(h.module)
                m_item.setData(self.ROLE_DATA, h)
                self._res_table.setItem(r, 0, m_item)
                self._res_table.setItem(r, 1, QTableWidgetItem(f"{h.rel_path}:{h.line_no}"))
                l_item = QTableWidgetItem(h.level)
                if h.level in ("ERROR", "FATAL"):
                    l_item.setForeground(QBrush(severity_colors("high", self._theme)["fg"]))
                elif h.level == "WARN":
                    l_item.setForeground(QBrush(severity_colors("medium", self._theme)["fg"]))
                self._res_table.setItem(r, 2, l_item)
                self._res_table.setItem(r, 3, QTableWidgetItem(h.text))

    def _on_res_selected(self) -> None:
        row = self._res_table.currentRow()
        if row < 0:
            return
        it = self._res_table.item(row, 0)
        obj = it.data(self.ROLE_DATA) if it is not None else None
        if isinstance(obj, Anomaly):
            self._anom_cursor = row
            self._jump_anomaly(obj)
        elif isinstance(obj, SearchHit):
            fe = self._file_map.get(obj.rel_path)
            if fe is not None:
                self._log_view.open_file(fe, self._pool, obj.line_no)
            self._detail_hdr.setText(f"[{obj.module}] {obj.rel_path}:{obj.line_no}")
            self._detail_text.setPlainText(obj.text)

    def _jump_anomaly(self, a: Anomaly) -> None:
        fe = self._file_map.get(a.rel_path)
        if fe is not None and a.line_no > 0:
            cur = self._log_view.current_file()
            if cur is not None and cur.rel_path == fe.rel_path:
                self._log_view.jump_to(a.line_no)
            else:
                self._log_view.open_file(fe, self._pool, a.line_no)
        tag_s = f" [{a.sub_tag}]" if a.sub_tag else ""
        self._detail_hdr.setText(f"[{a.severity.upper()} L{a.layer}] {a.module}{tag_s} · {a.rel_path}:{a.line_no}")
        lines = [f"判定原因: {a.reason}"]
        if a.time_cst:
            lines.append(f"时间 (CST): {a.time_cst}" + (" [Pre-NTP]" if a.is_pre_ntp else ""))
        if a.template:
            lines.append(f"归类模板: {a.template}")
        lines.append(f"日志原文: {a.sample}")
        self._detail_text.setPlainText("\n".join(lines))

    def _step_anomaly(self, delta: int) -> None:
        if not self._filtered_anoms:
            return
        self._switch_result_mode(0)
        n = len(self._filtered_anoms)
        self._anom_cursor = (self._anom_cursor + delta) % n
        self._res_table.selectRow(self._anom_cursor)
        self._jump_anomaly(self._filtered_anoms[self._anom_cursor])

    def _on_log_line_selected(self, ln: int, text: str, fe: LogFile) -> None:
        self._detail_hdr.setText(f"[{fe.module}] {fe.rel_path}:{ln}")
        self._detail_text.setPlainText(text)

    def closeEvent(self, event: QCloseEvent) -> None:
        self._cancel_task()
        self._log_view.clear()
        super().closeEvent(event)
