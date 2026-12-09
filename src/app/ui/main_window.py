"""GUI entry point: Qt Quick when available, Tkinter otherwise."""
from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

from app.domain.analyzer import analyze_url
from app.domain.config import load_config
from app.ui.localization import localize_reason

def _enable_windows_glass(root) -> None:
    """Enable a native Windows 11 backdrop when the platform supports it."""
    if sys.platform != "win32":
        return
    try:
        root.update_idletasks()
        hwnd = wintypes.HWND(root.winfo_id())
        dwm = ctypes.windll.dwmapi
        user32 = ctypes.windll.user32
        class AccentPolicy(ctypes.Structure):
            _fields_ = [
                ("AccentState", wintypes.DWORD),
                ("AccentFlags", wintypes.DWORD),
                ("GradientColor", wintypes.DWORD),
                ("AnimationId", wintypes.DWORD),
            ]
        class WindowCompositionAttributeData(ctypes.Structure):
            _fields_ = [
                ("Attribute", wintypes.DWORD),
                ("Data", ctypes.POINTER(AccentPolicy)),
                ("SizeOfData", ctypes.c_size_t),
            ]
        class DwmBlurBehind(ctypes.Structure):
            _fields_ = [
                ("dwFlags", wintypes.DWORD),
                ("fEnable", wintypes.BOOL),
                ("hRgnBlur", ctypes.c_void_p),
                ("fTransitionOnMaximized", wintypes.BOOL),
            ]
        dark_mode = ctypes.c_int(1)
        backdrop = ctypes.c_int(3)  # transient acrylic backdrop
        corner = ctypes.c_int(2)  # rounded window corners
        blur = DwmBlurBehind(1, True, None, False)
        dwm.DwmEnableBlurBehindWindow(hwnd, ctypes.byref(blur))
        # Strong opaque tint keeps desktop text from showing through the UI
        # while the DWM backdrop still supplies the soft blur underneath.
        acrylic = AccentPolicy(4, 2, 0xE0333333, 0)
        composition = WindowCompositionAttributeData(19, ctypes.pointer(acrylic), ctypes.sizeof(acrylic))
        user32.SetWindowCompositionAttribute(hwnd, ctypes.byref(composition))
        dwm.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(dark_mode), ctypes.sizeof(dark_mode))
        dwm.DwmSetWindowAttribute(hwnd, 38, ctypes.byref(backdrop), ctypes.sizeof(backdrop))
        dwm.DwmSetWindowAttribute(hwnd, 33, ctypes.byref(corner), ctypes.sizeof(corner))
    except (AttributeError, OSError):
        pass

def _report_startup_error(message: str) -> int:
    """pythonw has no console, so show the problem in a window on Windows."""
    if sys.platform == "win32":
        ctypes.windll.user32.MessageBoxW(None, message, "Local URL Guard", 0x10)
    else:
        print(message, file=sys.stderr)
    return 1

def run_gui() -> int:
    try:
        from app.ui.qml_main import run_qml
    except ImportError as exc:
        return _run_tk(exc)
    return run_qml()

def _run_tk(qt_error: ImportError) -> int:
    """Simplified fallback interface for a Python without PySide6."""
    try:
        import tkinter as tk
        from tkinter import messagebox, ttk
    except ImportError:
        return _report_startup_error(f"Не удалось загрузить интерфейс: {qt_error}")

    root = tk.Tk()
    root.title("Local URL Guard")
    root.geometry("1040x760")
    root.minsize(820, 560)
    try:
        root.attributes("-alpha", 0.98)
    except tk.TclError:
        pass
    root.configure(bg="#151515")
    _enable_windows_glass(root)

    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("App.TFrame", background="#151515")
    style.configure("Card.TFrame", background="#292929")
    style.configure("Title.TLabel", background="#252525", foreground="#f4f4f4", font=("Segoe UI", 22, "bold"))
    style.configure("Subtitle.TLabel", background="#252525", foreground="#bdbdbd", font=("Segoe UI", 10))
    style.configure("Section.TLabel", background="#292929", foreground="#f1f1f1", font=("Segoe UI", 11, "bold"))
    style.configure("Muted.TLabel", background="#292929", foreground="#b8b8b8", font=("Segoe UI", 9))
    style.configure("Dark.TEntry", fieldbackground="#202020", foreground="#f1f1f1", bordercolor="#4a4a4a")
    style.configure("Action.TButton", font=("Segoe UI", 10, "bold"), padding=(18, 10))

    shell = ttk.Frame(root, style="App.TFrame", padding=16)
    shell.pack(fill="both", expand=True)
    header = tk.Frame(shell, bg="#252525", padx=22, pady=14)
    header.pack(fill="x")
    ttk.Label(header, text="Local URL Guard", style="Title.TLabel").pack(anchor="w")
    ttk.Label(header, text="Локальная проверка URL без сети и внешних API", style="Subtitle.TLabel").pack(anchor="w", pady=(4, 0))

    input_card = ttk.Frame(shell, style="Card.TFrame", padding=12)
    input_card.pack(fill="x", pady=(18, 12))
    ttk.Label(input_card, text="Проверка адреса", style="Section.TLabel").pack(anchor="w")
    ttk.Label(input_card, text="Вставьте URL. Ctrl+Enter запускает анализ.", style="Muted.TLabel").pack(anchor="w", pady=(3, 10))
    entry_row = ttk.Frame(input_card, style="Card.TFrame")
    entry_row.pack(fill="x")
    entry = ttk.Entry(entry_row, style="Dark.TEntry", font=("Segoe UI", 11))
    entry.pack(side="left", fill="x", expand=True, ipady=8)

    def paste_from_clipboard(_event=None):
        try:
            value = root.clipboard_get()
        except tk.TclError:
            return "break"
        entry.delete(0, tk.END)
        entry.insert(0, value)
        entry.focus_set()
        return "break"

    def paste_control_key(event):
        # Keycode 86 is the physical V key on Windows, independent of layout.
        if getattr(event, "keycode", None) == 86:
            return paste_from_clipboard(event)
        return None

    entry.bind("<Control-v>", paste_from_clipboard)
    entry.bind("<Control-V>", paste_from_clipboard)
    entry.bind("<Shift-Insert>", paste_from_clipboard)
    entry.bind("<<Paste>>", paste_from_clipboard, add="+")
    root.bind_all("<Control-KeyPress-v>", paste_from_clipboard, add="+")
    root.bind_all("<Control-KeyPress-V>", paste_from_clipboard, add="+")
    root.bind_all("<Control-KeyPress-Insert>", paste_from_clipboard, add="+")
    root.bind_all("<<Paste>>", paste_from_clipboard, add="+")
    root.bind_all("<Control-KeyPress>", paste_control_key, add="+")

    quick_row = ttk.Frame(input_card, style="Card.TFrame")
    quick_row.pack(fill="x", pady=(8, 0))
    ttk.Label(quick_row, text="Быстрые сценарии", style="Muted.TLabel").pack(side="left", padx=(0, 10))
    quick_examples = (
        ("Безопасный", "https://example.com"),
        ("Опечатка бренда", "https://gogle.com/login"),
        ("Redirect", "https://login.example.com/auth?redirect=https%3A%2F%2Fexample.net"),
    )
    def set_url(value: str) -> None:
        entry.delete(0, tk.END)
        entry.insert(0, value)
        entry.focus_set()
    for label, value in quick_examples:
        ttk.Button(quick_row, text=label, command=lambda sample=value: set_url(sample)).pack(side="left", padx=(0, 6))

    status_card = tk.Frame(shell, bg="#292929", padx=22, pady=12)
    status_card.pack(fill="x", pady=(0, 12))
    status_title = tk.Label(status_card, text="Ожидает проверки", bg="#292929", fg="#b8b8b8", font=("Segoe UI", 18, "bold"))
    status_title.pack(anchor="w")
    score_label = tk.Label(status_card, text="Score —", bg="#292929", fg="#b8b8b8", font=("Segoe UI", 11))
    score_label.pack(anchor="w", pady=(4, 0))
    summary_label = tk.Label(status_card, text="Введите адрес, чтобы увидеть вердикт и объяснение.", bg="#292929", fg="#b8b8b8", font=("Segoe UI", 10), justify="left", wraplength=920)
    summary_label.pack(anchor="w", pady=(6, 0))

    history_card = ttk.Frame(shell, style="Card.TFrame", padding=10)
    history_card.pack(fill="x", pady=(0, 12))
    history_header = ttk.Frame(history_card, style="Card.TFrame")
    history_header.pack(fill="x")
    ttk.Label(history_header, text="Последние проверки", style="Section.TLabel").pack(side="left")
    ttk.Label(history_header, text="Двойной клик возвращает URL", style="Muted.TLabel").pack(side="right")
    history = tk.Listbox(history_card, height=2, bg="#202020", fg="#ededed", relief="flat", borderwidth=0, font=("Segoe UI", 9), activestyle="none")
    history.pack(fill="x", pady=(8, 0))
    history_values: list[str] = []
    def restore_history(_event=None) -> None:
        selection = history.curselection()
        if selection:
            set_url(history_values[selection[0]])
    history.bind("<Double-Button-1>", restore_history)

    details_card = ttk.Frame(shell, style="Card.TFrame", padding=12)
    details_card.pack(fill="both", expand=True)
    ttk.Label(details_card, text="Подробности анализа", style="Section.TLabel").pack(anchor="w")
    details = tk.Text(details_card, height=9, bg="#202020", fg="#ededed", relief="flat", borderwidth=0, padx=12, pady=10, font=("Consolas", 10), wrap="word")
    details.pack(fill="both", expand=True, pady=(10, 0))
    details.configure(state="disabled")

    def set_details(text: str) -> None:
        details.configure(state="normal")
        details.delete("1.0", tk.END)
        details.insert(tk.END, text)
        details.configure(state="disabled")

    def check() -> None:
        try:
            result = analyze_url(entry.get(), load_config())
        except Exception as exc:
            messagebox.showerror("Ошибка ввода", str(exc))
            return
        colors = {"SAFE": ("#15803d", "#dcfce7"), "SUSPICIOUS": ("#b45309", "#fef3c7"), "PHISHING": ("#b91c1c", "#fee2e2")}
        foreground, background = colors.get(result.verdict, ("#475569", "#e2e8f0"))
        status_card.configure(bg=background)
        status_title.configure(text=f"{result.verdict}  ·  {result.risk_level}", fg=foreground, bg=background)
        probability = f"  ·  вероятность {result.probability:.0%}" if result.probability is not None else ""
        score_label.configure(text=f"Risk {result.score}/100{probability}  ·  {result.engine}", fg=foreground, bg=background)
        summary = "Риск не обнаружен по локальным эвристикам." if not result.triggered_rules else "Обнаружены признаки, требующие осторожности."
        summary_label.configure(text=summary, fg=foreground, bg=background)
        reasons = "\n".join(f"• {rule.title}  +{rule.contribution}\n  {localize_reason(rule.explanation)}" for rule in result.triggered_rules) or "Признаки риска не обнаружены."
        components = result.components
        component_text = (
            f"Схема: {components.scheme}    Хост: {components.host}\n"
            f"Домен: {components.domain}    Поддомены: {components.subdomain or '—'}\n"
            f"TLD: {components.tld or '—'}    Порт: {components.port or '—'}\n"
            f"Путь: {components.path or '/'}    Параметры: {components.query or '—'}\n"
        )
        set_details(f"Исходный URL: {result.original_url}\nНормализованный URL: {result.normalized_url}\nДвижок: {result.engine}\n\n{component_text}\n{reasons}\n\nОбработано за {result.duration_ms:.2f} мс")
        if result.original_url not in history_values:
            history_values.insert(0, result.original_url)
            history.insert(0, f"{result.verdict:<11} {result.score:>3}  {result.original_url}")
            if history.size() > 5:
                history.delete(5, tk.END)

    def copy_details() -> None:
        root.clipboard_clear()
        root.clipboard_append(details.get("1.0", tk.END).strip())
        root.update()

    button = ttk.Button(entry_row, text="Проверить URL", style="Action.TButton", command=check)
    button.pack(side="left", padx=(12, 0))
    ttk.Button(entry_row, text="Вставить", command=paste_from_clipboard).pack(side="left", padx=(8, 0))
    ttk.Button(entry_row, text="Копировать разбор", command=copy_details).pack(side="left", padx=(8, 0))
    entry.focus_set()
    root.bind("<Control-Return>", lambda _event: check())
    root.mainloop()
    return 0

if __name__ == '__main__':
    raise SystemExit(run_gui())
