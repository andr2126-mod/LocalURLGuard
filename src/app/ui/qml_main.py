"""Qt Quick/QML desktop UI for Local URL Guard."""
from __future__ import annotations

from dataclasses import asdict
import os
from pathlib import Path
import sys
import ctypes
from ctypes import wintypes

os.environ.setdefault("QT_QUICK_CONTROLS_STYLE", "Basic")

if getattr(sys, "frozen", False):
    _bundle_root = Path(sys._MEIPASS)
    _dll_dirs = (
        _bundle_root,
        _bundle_root / "PySide6",
        _bundle_root / "shiboken6",
        _bundle_root / "_internal",
        _bundle_root / "_internal" / "PySide6",
        _bundle_root / "_internal" / "shiboken6",
    )
    for _dll_dir in _dll_dirs:
        if _dll_dir.exists():
            os.environ["PATH"] = str(_dll_dir) + os.pathsep + os.environ.get("PATH", "")
            try:
                os.add_dll_directory(str(_dll_dir))
            except AttributeError:
                pass

from PySide6.QtCore import (
    QAbstractNativeEventFilter,
    QObject,
    Property,
    QThread,
    Signal,
    Slot,
    QUrl,
)
from PySide6.QtQml import QQmlApplicationEngine
from PySide6.QtWidgets import QApplication, QFileDialog
from PySide6.QtGui import QGuiApplication

from app.application.analyze_batch import BatchItem, analyze_batch, read_input_file
from app.application.report_service import write_report
from app.domain.analyzer import analyze_url
from app.domain.config import AnalyzerConfig, load_config
from app.ui.localization import localize_reason


class _WindowsFileDropFilter(QAbstractNativeEventFilter):
    """Accept files dragged from Windows Explorer into the Qt window."""

    WM_DROPFILES = 0x0233

    def __init__(self, window, controller):
        super().__init__()
        self.controller = controller
        self._shell32 = None
        self._user32 = None
        if sys.platform == "win32":
            self._shell32 = ctypes.WinDLL("shell32", use_last_error=True)
            self._shell32.DragAcceptFiles.argtypes = [wintypes.HWND, wintypes.BOOL]
            self._shell32.DragAcceptFiles.restype = None
            self._shell32.DragQueryFileW.argtypes = [
                wintypes.HANDLE,
                wintypes.UINT,
                wintypes.LPWSTR,
                wintypes.UINT,
            ]
            self._shell32.DragQueryFileW.restype = wintypes.UINT
            self._shell32.DragFinish.argtypes = [wintypes.HANDLE]
            self._shell32.DragFinish.restype = None
            self._user32 = ctypes.WinDLL("user32", use_last_error=True)
            self._user32.ChangeWindowMessageFilterEx.argtypes = [
                wintypes.HWND,
                wintypes.UINT,
                wintypes.DWORD,
                ctypes.c_void_p,
            ]
            self._user32.ChangeWindowMessageFilterEx.restype = wintypes.BOOL
            hwnd = wintypes.HWND(int(window.winId()))
            self._shell32.DragAcceptFiles(
                hwnd, True
            )
            # Permit Explorer's drop message when the application was started
            # with elevated privileges.
            try:
                self._user32.ChangeWindowMessageFilterEx(
                    hwnd, self.WM_DROPFILES, 1, None
                )
            except AttributeError:
                pass

    def nativeEventFilter(self, event_type, message):
        if sys.platform != "win32" or self._shell32 is None:
            return False, 0
        try:
            native_message = ctypes.cast(
                int(message), ctypes.POINTER(wintypes.MSG)
            ).contents
            if native_message.message != self.WM_DROPFILES:
                return False, 0

            hdrop = wintypes.HANDLE(native_message.wParam)
            count = self._shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0)
            if count:
                buffer_length = self._shell32.DragQueryFileW(hdrop, 0, None, 0)
                if buffer_length:
                    buffer = ctypes.create_unicode_buffer(buffer_length + 1)
                    self._shell32.DragQueryFileW(
                        hdrop, 0, buffer, len(buffer)
                    )
                else:
                    buffer = None
                if buffer is not None:
                    self.controller.showBatch()
                    self.controller.startBatch(buffer.value)
            self._shell32.DragFinish(hdrop)
            return True, 0
        except (AttributeError, OSError, TypeError, ValueError):
            return False, 0


class BatchWorker(QObject):
    progress = Signal(int, int)
    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, values: list[str], config: AnalyzerConfig):
        super().__init__()
        self.values = values
        self.config = config
        self.cancelled = False

    @Slot()
    def run(self):
        try:
            items = analyze_batch(self.values, self.config, self.progress.emit, lambda: self.cancelled)
            self.finished.emit(items)
        except Exception as exc:
            self.failed.emit(str(exc))

    @Slot()
    def cancel(self):
        self.cancelled = True

class Controller(QObject):
    stateChanged = Signal()
    batchChanged = Signal()
    historyChanged = Signal()
    errorRaised = Signal(str)
    toastChanged = Signal(str)

    def __init__(self):
        super().__init__()
        self.config = load_config()
        self._verdict = "READY"
        self._mode = "single"
        self._risk = "Готово к проверке"
        self._score = 0
        self._probability = 0.0
        self._engine = "fraudurl-offline"
        self._database_status = (
            f"{len(self.config.popular_domains):,} популярных доменов\n"
            f"{len(self.config.blocked_hosts):,} threat hosts · "
            f"{len(self.config.blocked_urls):,} threat URLs"
        )
        self._summary = "Вставьте URL или выберите быстрый сценарий"
        self._details = ""
        self._duration = ""
        self._history: list[dict] = []
        self._batch: list[dict] = []
        self._batch_items: list[BatchItem] = []
        self._batch_total = 0
        self._cancel_requested = False
        self._progress = 0
        self._busy = False
        self._thread = None
        self._worker = None

    def _get(self, name):
        return getattr(self, name)

    verdict = Property(str, lambda self: self._verdict, notify=stateChanged)
    mode = Property(str, lambda self: self._mode, notify=stateChanged)
    riskText = Property(str, lambda self: self._risk, notify=stateChanged)
    score = Property(int, lambda self: self._score, notify=stateChanged)
    probability = Property(float, lambda self: self._probability, notify=stateChanged)
    engine = Property(str, lambda self: self._engine, notify=stateChanged)
    databaseStatus = Property(str, lambda self: self._database_status, notify=stateChanged)
    summary = Property(str, lambda self: self._summary, notify=stateChanged)
    details = Property(str, lambda self: self._details, notify=stateChanged)
    duration = Property(str, lambda self: self._duration, notify=stateChanged)
    progress = Property(int, lambda self: self._progress, notify=batchChanged)
    busy = Property(bool, lambda self: self._busy, notify=batchChanged)
    history = Property('QVariantList', lambda self: self._history, notify=historyChanged)
    batch = Property('QVariantList', lambda self: self._batch, notify=batchChanged)

    @Slot()
    def showSingle(self):
        self._mode = "single"
        self.stateChanged.emit()

    @Slot()
    def showBatch(self):
        self._mode = "batch"
        self.stateChanged.emit()

    @Slot(str)
    def analyze(self, value: str):
        try:
            result = analyze_url(value, self.config)
        except Exception as exc:
            self.errorRaised.emit(str(exc))
            return
        self._verdict = result.verdict
        self._risk = result.risk_level
        self._score = result.score
        self._probability = result.probability if result.probability is not None else result.score / 100
        self._engine = result.engine
        self._summary = "Признаки риска не обнаружены" if not result.triggered_rules else "Обнаружены признаки, требующие осторожности"
        reasons = "\n".join(
            f"• {localize_reason(rule.explanation)}" if not rule.contribution
            else f"• {rule.title}  +{rule.contribution}\n  {localize_reason(rule.explanation)}"
            for rule in result.triggered_rules
        ) or "Признаки риска не обнаружены."
        c = result.components
        self._details = (
            f"Исходный URL\n{result.original_url}\n\nНормализованный URL\n{result.normalized_url}\n\n"
            f"Схема: {c.scheme}    Хост: {c.host}\nДомен: {c.domain}    Поддомены: {c.subdomain or '—'}\n"
            f"TLD: {c.tld or '—'}    Порт: {c.port or '—'}\nПуть: {c.path or '/'}    Параметры: {c.query or '—'}\n\n"
            f"{reasons}"
        )
        self._duration = f"{result.duration_ms:.2f} мс"
        self._history = [{"verdict": result.verdict, "score": result.score, "url": result.original_url}] + [item for item in self._history if item["url"] != result.original_url]
        self._history = self._history[:8]
        self.stateChanged.emit()
        self.historyChanged.emit()

    @Slot()
    def paste(self):
        self.toastChanged.emit(QGuiApplication.clipboard().text())

    @Slot(result=str)
    def clipboardText(self) -> str:
        return QGuiApplication.clipboard().text()

    @Slot(result=None)
    def copyDetails(self):
        QGuiApplication.clipboard().setText(self._details)
        self.toastChanged.emit("Разбор скопирован")

    @Slot(result=None)
    def chooseBatch(self):
        path, _ = QFileDialog.getOpenFileName(None, "Выберите TXT или CSV", "", "URL (*.txt *.csv)")
        if path:
            self.startBatch(path)

    @Slot(str)
    def startBatch(self, path: str):
        if self._busy or self._thread is not None:
            self.errorRaised.emit("Дождитесь окончания текущей проверки или отмените её")
            return
        try:
            values = read_input_file(path, self.config)
        except Exception as exc:
            self.errorRaised.emit(str(exc))
            return
        self._batch = []
        self._batch_items = []
        self._batch_total = len(values)
        self._cancel_requested = False
        self._progress = 0
        self._busy = True
        self.batchChanged.emit()
        self._thread = QThread()
        self._worker = BatchWorker(values, self.config)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.progress.connect(self._on_progress)
        self._worker.finished.connect(self._on_batch_finished)
        self._worker.failed.connect(self._on_batch_failed)
        self._worker.finished.connect(self._thread.quit)
        self._worker.failed.connect(self._thread.quit)
        self._thread.finished.connect(self._cleanup_thread)
        self._thread.start()

    @Slot(int, int)
    def _on_progress(self, done: int, total: int):
        self._progress = round(done / total * 100) if total else 0
        self.batchChanged.emit()

    @Slot(object)
    def _on_batch_finished(self, items: list[BatchItem]):
        self._batch_items = items
        self._batch = [
            {
                "index": item.line_number,
                "url": item.url,
                "verdict": item.result.verdict if item.result else "ERROR",
                "score": item.result.score if item.result else 0,
                "reason": "; ".join(localize_reason(rule.explanation) for rule in item.result.triggered_rules) if item.result else item.error,
            }
            for item in items
        ]
        self._busy = False
        self._progress = (
            0 if not self._batch_total
            else min(100, round(len(items) / self._batch_total * 100))
        )
        if not self._cancel_requested and len(items) == self._batch_total:
            self._progress = 100
        if self._cancel_requested:
            self._summary = f"Обработка отменена после {len(items)} из {self._batch_total} URL"
        self.batchChanged.emit()

    @Slot(str)
    def _on_batch_failed(self, message: str):
        self._busy = False
        self.batchChanged.emit()
        self.errorRaised.emit(message)

    @Slot()
    def cancelBatch(self):
        if self._worker:
            self._worker.cancel()
            self._cancel_requested = True
            self._summary = "Отмена запрошена"
            self.stateChanged.emit()

    @Slot(str)
    def exportBatch(self, fmt: str):
        if not self._batch:
            self.errorRaised.emit("Сначала обработайте файл")
            return
        path, _ = QFileDialog.getSaveFileName(None, "Сохранить отчёт", f"report.{fmt}", f"{fmt.upper()} (*.{fmt})")
        if not path:
            return
        try:
            write_report(self._batch_items, Path(path), fmt, self.config)
            self.toastChanged.emit(f"Экспортировано: {path}")
        except Exception as exc:
            self.errorRaised.emit(str(exc))

    @Slot()
    def _cleanup_thread(self):
        if self._worker:
            self._worker.deleteLater()
        if self._thread:
            self._thread.deleteLater()
        self._worker = None
        self._thread = None

def run_qml() -> int:
    app = QApplication([])
    engine = QQmlApplicationEngine()
    controller = Controller()
    controller.setParent(app)
    # Keep a Python reference for the lifetime of the QML engine. This matters
    # in embedded/portable Python runtimes where context properties may
    # otherwise be collected before the first binding evaluation.
    engine._controller = controller
    engine.rootContext().setContextProperty("backend", controller)

    def report_qml_warnings(errors):
        for error in errors:
            print(error.toString(), file=sys.stderr, flush=True)

    engine.warnings.connect(report_qml_warnings)
    if getattr(sys, "frozen", False):
        qml_path = Path(sys._MEIPASS) / "app" / "ui" / "main.qml"
    else:
        qml_path = Path(__file__).with_name("main.qml")
    engine.load(QUrl.fromLocalFile(str(qml_path)))
    if not engine.rootObjects():
        print(f"Не удалось загрузить QML-интерфейс: {qml_path}", file=sys.stderr, flush=True)
        return 1
    drop_filter = _WindowsFileDropFilter(engine.rootObjects()[0], controller)
    app.installNativeEventFilter(drop_filter)
    engine._drop_filter = drop_filter
    return app.exec()

if __name__ == "__main__":
    raise SystemExit(run_qml())
