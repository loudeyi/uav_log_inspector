"""仿 klogg 的虚拟化原始日志上下文视图（极简 4 列：行号 | 模块 | 级别 | 日志原文）。"""

from __future__ import annotations

from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, Tuple

from PyQt5.QtCore import QAbstractTableModel, QModelIndex, Qt, pyqtSignal
from PyQt5.QtGui import QBrush, QColor, QFont, QFontMetrics, QWheelEvent
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QMenu,
    QPushButton,
    QSizePolicy,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from core.analyzer import parse_line_fast
from core.loader import IndexPool, LogFile, SparseLineIndex

from .theme import get_palette


class _LogTableModel(QAbstractTableModel):
    COLUMNS = ["行号", "模块", "级别", "日志原文"]
    COL_LINE = 0
    COL_MOD = 1
    COL_LEVEL = 2
    COL_TEXT = 3

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._file: Optional[LogFile] = None
        self._idx: Optional[SparseLineIndex] = None
        self._cache: "OrderedDict[int, Tuple[str, str, str]]" = OrderedDict()
        self._theme = "light"
        self._mono_font = QFont("Monospace", 10)
        self._mono_font.setStyleHint(QFont.Monospace)
        self._anom_lines: Dict[int, str] = {}
        self._highlight_line: Optional[int] = None

    def set_source(self, fe: Optional[LogFile], idx: Optional[SparseLineIndex]) -> None:
        self.beginResetModel()
        self._file = fe
        self._idx = idx
        self._cache.clear()
        self._highlight_line = None
        self.endResetModel()

    def set_theme(self, theme: str) -> None:
        self._theme = theme
        if self.rowCount() > 0:
            self.dataChanged.emit(self.index(0, 0), self.index(self.rowCount() - 1, 3))

    def set_mono_pt(self, pt: int) -> int:
        clamped = max(8, min(20, int(pt)))
        self._mono_font = QFont("Monospace", clamped)
        self._mono_font.setStyleHint(QFont.Monospace)
        if self.rowCount() > 0:
            self.dataChanged.emit(self.index(0, 0), self.index(self.rowCount() - 1, 3))
        return clamped

    def set_anomaly_lines(self, mapping: Dict[int, str]) -> None:
        self._anom_lines = dict(mapping)
        if self.rowCount() > 0:
            self.dataChanged.emit(self.index(0, 0), self.index(self.rowCount() - 1, 3))

    def set_highlight_line(self, line_no: Optional[int]) -> None:
        self._highlight_line = line_no
        if self.rowCount() > 0:
            self.dataChanged.emit(self.index(0, 0), self.index(self.rowCount() - 1, 3))

    @property
    def mono_font(self) -> QFont:
        return self._mono_font

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid() or self._idx is None:
            return 0
        return self._idx.line_count

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.DisplayRole) -> Any:
        if orientation == Qt.Horizontal and role == Qt.DisplayRole and 0 <= section < len(self.COLUMNS):
            return self.COLUMNS[section]
        return None

    def get_row(self, line_no: int) -> Tuple[str, str, str]:
        if self._idx is None or self._file is None or line_no < 1:
            return "", "", ""
        cached = self._cache.get(line_no)
        if cached is not None:
            self._cache.move_to_end(line_no)
            return cached
        start = max(1, line_no - 8)
        for cur, text in self._idx.read_range(start, 64):
            if cur not in self._cache:
                lvl, _st, _msg, _cst, _pre = parse_line_fast(text, self._file.rel_path, self._file.module)
                self._cache[cur] = (lvl, text, _st)
        while len(self._cache) > 2000:
            self._cache.popitem(last=False)
        return self._cache.get(line_no, ("", "", ""))

    def data(self, index: QModelIndex, role: int = Qt.DisplayRole) -> Any:
        if not index.isValid() or self._file is None:
            return None
        ln = index.row() + 1
        col = index.column()
        lvl, text, _st = self.get_row(ln)
        p = get_palette(self._theme)

        if role == Qt.FontRole and col in (self.COL_LINE, self.COL_TEXT):
            return self._mono_font

        if role == Qt.TextAlignmentRole:
            if col == self.COL_LINE:
                return int(Qt.AlignRight | Qt.AlignVCenter)
            return int(Qt.AlignLeft | Qt.AlignVCenter)

        if role == Qt.DisplayRole:
            if col == self.COL_LINE:
                mark = "!" if self._anom_lines.get(ln) in ("critical", "high") else ("▲" if self._anom_lines.get(ln) == "medium" else "")
                return f"{mark} {ln}" if mark else str(ln)
            if col == self.COL_MOD:
                return self._file.module
            if col == self.COL_LEVEL:
                return lvl
            return text

        if role == Qt.BackgroundRole:
            if ln == self._highlight_line:
                return QBrush(QColor(p["match_bg"]))
            sev = self._anom_lines.get(ln, "")
            if sev == "critical" or lvl == "FATAL":
                return QBrush(QColor(p["critical_bg"]))
            if sev == "high" or lvl in ("ERROR", "ERR"):
                return QBrush(QColor(p["high_bg"]))
            if sev == "medium" or lvl == "WARN":
                return QBrush(QColor(p["medium_bg"]))
            return None

        if role == Qt.ForegroundRole:
            if ln == self._highlight_line:
                return QBrush(QColor(p["match_fg"]))
            if col == self.COL_LINE:
                return QBrush(QColor(p["high_fg"] if self._anom_lines.get(ln) in ("critical", "high") else p["text_muted"]))
            if col == self.COL_MOD:
                return QBrush(QColor(p["accent"]))
            if col == self.COL_LEVEL:
                if lvl in ("FATAL", "ERROR", "ERR"):
                    return QBrush(QColor(p["high_fg"]))
                if lvl == "WARN":
                    return QBrush(QColor(p["medium_fg"]))
            return QBrush(QColor(p["text_primary"]))
        return None


class _ZoomTableView(QTableView):
    def __init__(self, on_zoom: Callable[[int], None], parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._on_zoom = on_zoom

    def wheelEvent(self, event: QWheelEvent) -> None:
        if event.modifiers() & Qt.ControlModifier:
            self._on_zoom(1 if event.angleDelta().y() > 0 else -1)
            event.accept()
            return
        super().wheelEvent(event)


class LogView(QWidget):
    """顶部原始日志上下文浏览面板，附带 lnav 风格「上一处/下一处异常」快捷跳转。"""

    line_selected = pyqtSignal(int, str, object)  # line_no, raw_text, LogFile
    prev_anomaly_clicked = pyqtSignal()
    next_anomaly_clicked = pyqtSignal()

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._file: Optional[LogFile] = None
        self._font_pt = 10
        self._anom_map: Dict[str, Dict[int, str]] = {}
        self._model = _LogTableModel(self)
        self._build_ui()

    def _build_ui(self) -> None:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)

        bar = QFrame()
        bar.setObjectName("subBar")
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(8, 4, 8, 4)
        bl.setSpacing(6)

        self._title_lbl = QLabel("未打开文件（从左侧选择，或双击下方异常/查找结果自动定位）")
        self._title_lbl.setMinimumWidth(0)
        self._title_lbl.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self._title_lbl.setStyleSheet("font-weight: 600;")
        bl.addWidget(self._title_lbl, 1)

        prev_btn = QPushButton("↑ 上一处异常")
        prev_btn.clicked.connect(self.prev_anomaly_clicked.emit)
        bl.addWidget(prev_btn)

        next_btn = QPushButton("↓ 下一处异常")
        next_btn.clicked.connect(self.next_anomaly_clicked.emit)
        bl.addWidget(next_btn)

        goto_btn = QPushButton("跳行")
        goto_btn.clicked.connect(self.prompt_goto)
        bl.addWidget(goto_btn)

        zm_out = QPushButton("A-")
        zm_out.setFixedWidth(28)
        zm_out.clicked.connect(lambda: self.zoom(-1))
        bl.addWidget(zm_out)

        zm_in = QPushButton("A+")
        zm_in.setFixedWidth(28)
        zm_in.clicked.connect(lambda: self.zoom(1))
        bl.addWidget(zm_in)
        lay.addWidget(bar)

        self._table = _ZoomTableView(self.zoom)
        self._table.setModel(self._model)
        self._table.setAlternatingRowColors(True)
        self._table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SingleSelection)
        self._table.setWordWrap(False)
        self._table.setShowGrid(False)
        self._table.setContextMenuPolicy(Qt.CustomContextMenu)
        self._table.customContextMenuRequested.connect(self._show_menu)
        self._table.verticalHeader().setVisible(False)
        self._table.horizontalHeader().setStretchLastSection(True)
        self._table.selectionModel().currentRowChanged.connect(self._on_row_changed)
        self._apply_font_metrics(10)
        lay.addWidget(self._table, 1)

    def _apply_font_metrics(self, pt: int) -> None:
        self._font_pt = self._model.set_mono_pt(pt)
        fm = QFontMetrics(self._model.mono_font)
        vh = self._table.verticalHeader()
        vh.setMinimumSectionSize(18)
        vh.setDefaultSectionSize(max(22, fm.height() + 6))
        hh = self._table.horizontalHeader()
        hh.resizeSection(_LogTableModel.COL_LINE, max(66, fm.horizontalAdvance("! 9999999") + 10))
        hh.resizeSection(_LogTableModel.COL_MOD, max(95, fm.horizontalAdvance("app_forward_video") + 14))
        hh.resizeSection(_LogTableModel.COL_LEVEL, max(54, fm.horizontalAdvance("ERROR") + 14))

    def zoom(self, delta: int) -> int:
        self._apply_font_metrics(self._font_pt + int(delta))
        return self._font_pt

    def set_theme(self, theme: str) -> None:
        self._model.set_theme(theme)
        self._apply_font_metrics(self._font_pt)

    def set_anomaly_map(self, mapping: Dict[str, Dict[int, str]]) -> None:
        self._anom_map = mapping
        if self._file is not None:
            self._model.set_anomaly_lines(mapping.get(self._file.rel_path, {}))

    def clear(self) -> None:
        self._file = None
        self._title_lbl.setText("未打开文件")
        self._model.set_source(None, None)

    def current_file(self) -> Optional[LogFile]:
        return self._file

    def open_file(self, fe: LogFile, pool: IndexPool, line_no: int = 1) -> None:
        if not fe.abs_path or fe.kind == "binary":
            return
        idx = pool.get(fe.abs_path)
        self._file = fe
        self._model.set_source(fe, idx)
        self._model.set_anomaly_lines(self._anom_map.get(fe.rel_path, {}))
        self._title_lbl.setText(f"[{fe.module}] {fe.rel_path}  （共 {idx.line_count:,} 行）")
        self.jump_to(line_no)

    def jump_to(self, line_no: int) -> None:
        if self._model.rowCount() <= 0:
            return
        row = max(0, min(self._model.rowCount() - 1, int(line_no) - 1))
        self._model.set_highlight_line(row + 1)
        idx = self._model.index(row, _LogTableModel.COL_TEXT)
        self._table.setCurrentIndex(idx)
        self._table.scrollTo(idx, QAbstractItemView.PositionAtCenter)

    def prompt_goto(self) -> None:
        total = self._model.rowCount()
        if total <= 0:
            return
        cur = self._table.currentIndex().row() + 1 if self._table.currentIndex().isValid() else 1
        ln, ok = QInputDialog.getInt(self, "跳转行号", f"输入行号 (1 ~ {total:,}):", cur, 1, total)
        if ok:
            self.jump_to(ln)

    def _on_row_changed(self, current: QModelIndex, _prev: QModelIndex) -> None:
        if not current.isValid() or self._file is None:
            return
        ln = current.row() + 1
        _lvl, text, _st = self._model.get_row(ln)
        self.line_selected.emit(ln, text, self._file)

    def _show_menu(self, pos) -> None:
        idx = self._table.indexAt(pos)
        if not idx.isValid() or self._file is None:
            return
        _lvl, text, _st = self._model.get_row(idx.row() + 1)
        menu = QMenu(self)
        copy_act = menu.addAction("复制整行")
        if menu.exec_(self._table.viewport().mapToGlobal(pos)) == copy_act:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(text)
