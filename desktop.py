# -*- coding: utf-8 -*-
"""ZapTune: нативное окно приложения (pywebview + WebView2) вместо вкладки браузера.

* окно — обычное desktop-приложение (заголовок, иконка, размеры), без адресной строки и вкладок;
* закрытие окна сворачивает ZapTune в трей (окно скрывается, приложение продолжает работать);
* «Выход» в трее закрывает окно по-настоящему и завершает сервер/движок.
Если pywebview/WebView2 недоступны, server.py откатывается на окно Edge/Chrome --app или браузер.
"""
from __future__ import annotations

import os
from pathlib import Path

# Флаги WebView2: интерфейсу ZapTune не нужен отдельный GPU-процесс и фоновая
# активность браузера. --in-process-gpu + --disable-gpu убирают процесс GPU
# (экономия ~40–60 МБ ОЗУ), остальные флаги отключают лишние фоновые службы.
WEBVIEW2_FLAGS = (
    "--in-process-gpu --disable-gpu "
    "--disable-background-networking --disable-component-update --disable-sync "
    "--disable-default-apps --disable-extensions --no-first-run "
    "--disable-features=Translate,ElasticOverscroll,AutofillServerCommunication,"
    "MediaRouter,OptimizationHints"
)


def _prepare_webview2_env():
    try:
        cur = (os.environ.get("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS") or "").strip()
    except Exception:
        cur = ""
    if "--in-process-gpu" in cur:
        return
    try:
        os.environ["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = (cur + " " + WEBVIEW2_FLAGS).strip()
    except Exception:
        pass


class DesktopApp:
    def __init__(self, url: str, title: str = "ZapTune",
                 width: int = 1400, height: int = 900, can_hide=None, log_cb=None,
                 storage_path=None):
        self.url = url
        self.title = title
        self.width = width
        self.height = height
        self.can_hide = can_hide or (lambda: False)
        self.log_cb = log_cb or (lambda level, msg: None)
        self.storage_path = Path(storage_path) if storage_path else None
        self.window = None
        self.available = False
        self.error = ""
        self._closing = False

    def run(self, hidden: bool = False) -> bool:
        # Постоянный профиль WebView2 (data\webview): второй и следующие запуски
        # открываются быстрее, и в %TEMP% не остаются временные папки EBWebView.
        start_kw = {"gui": "edgechromium", "debug": False}
        if self.storage_path is not None:
            try:
                self.storage_path.mkdir(parents=True, exist_ok=True)
                start_kw["private_mode"] = False
                start_kw["storage_path"] = str(self.storage_path)
            except Exception:
                pass
        _prepare_webview2_env()
        try:
            import webview
        except Exception as e:  # noqa: BLE001
            self.error = f"pywebview недоступен: {e}"
            return False
        try:
            self.window = webview.create_window(
                self.title, self.url, width=self.width, height=self.height,
                min_size=(1024, 680), hidden=bool(hidden), background_color="#070b12",
                text_select=True, confirm_close=False,
            )
            self.window.events.closing += self._on_closing
            self.available = True
            webview.start(**start_kw)
            return True
        except Exception as e:  # noqa: BLE001
            self.error = f"{type(e).__name__}: {e}"
            self.available = False
            return False
        finally:
            self.available = False
            self.window = None

    def _on_closing(self):
        """Клик по крестику окна: сворачиваем в трей, если трей доступен."""
        if self._closing:
            return True
        try:
            if self.can_hide():
                w = self.window
                if w is not None:
                    w.hide()
                return False  # отменяем закрытие окна
        except Exception:
            pass
        return True

    def show(self) -> bool:
        w = self.window
        if w is None:
            return False
        try:
            w.show()
            try:
                w.restore()
            except Exception:
                pass
            return True
        except Exception:
            return False

    def hide(self):
        try:
            if self.window is not None:
                self.window.hide()
        except Exception:
            pass

    def close(self):
        """Настоящее закрытие окна (при выходе из приложения)."""
        self._closing = True
        try:
            if self.window is not None:
                self.window.destroy()
        except Exception:
            pass
